"""
The signed release index (protocol "Release index").

The manager never signs it: it exports a draft (the entries of the current
index, the stored releases not in it, serial + 1, expiry in
INDEX_VALIDITY_DAYS; with a release promoted to stable or withdrawn when
asked), the operator signs it offline (madmin scripts/sign-release.sh
--index adds a new release to it, scripts/sign-index.sh signs it as it is)
and uploads index.json + index.json.sig, with the release or alone. The
upload is refused unless one of the settings' release keys verifies it, its
serial is higher than the current one and it is not expired. The instances
check it again with their own keys: the manager is a mirror.

Once there is an index, it says the channel of a release: the upload copies
it to Release.channel, and the channel changes only through a new index.
"""
import base64
import json
from datetime import datetime, timedelta, timezone
from typing import Optional

from cryptography.exceptions import InvalidSignature
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlmodel import select

from manager.agents import protocol
from manager.models import Release, ReleaseIndex
from . import service

# A release is supported this long after its upload unless the index says otherwise
DEFAULT_SUPPORT = timedelta(days=182)
SIG_MAX = 1024


class IndexRefused(ValueError):
    pass


def _utc_iso(d: datetime) -> str:
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone.utc)
    return d.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


async def current(session: AsyncSession) -> Optional[ReleaseIndex]:
    return (await session.execute(
        select(ReleaseIndex).order_by(ReleaseIndex.serial.desc()).limit(1))).scalars().first()


def parsed(row: ReleaseIndex) -> dict:
    return protocol.parse_index(row.data.encode())


def check_upload(raw: bytes, sig: bytes, keys_pem: str, current_serial: int) -> tuple[dict, str]:
    """(index, key id). Raises IndexRefused."""
    if len(sig) > SIG_MAX or len(raw) > protocol.INDEX_MAX:
        raise IndexRefused("file troppo grande")
    try:
        raw.decode("utf-8")
    except UnicodeDecodeError:
        raise IndexRefused("index.json non è testo UTF-8")
    try:
        keys = service.load_keys(keys_pem)
    except ValueError as e:
        raise IndexRefused(str(e))
    if not keys:
        raise IndexRefused("nessuna chiave di release configurata (Impostazioni > Release): "
                          "senza, l'indice non si può verificare")
    signer = ""
    for key_id, key in keys:
        try:
            key.verify(sig, raw)
        except InvalidSignature:
            continue
        signer = key_id
        break
    if not signer:
        raise IndexRefused("firma non valida per nessuna delle chiavi configurate")
    try:
        index = protocol.parse_index(raw)
    except protocol.ReleaseIndexError as e:
        raise IndexRefused(str(e))
    if protocol.index_expired(index):
        raise IndexRefused(f"indice scaduto ({index['expires']})")
    if index["serial"] <= current_serial:
        raise IndexRefused(f"serial {index['serial']} non superiore a quello attuale ({current_serial})")
    return index, signer


async def upload(session: AsyncSession, raw: bytes, sig: bytes, keys_pem: str, by: str) -> ReleaseIndex:
    cur = await current(session)
    index, signer = check_upload(raw, sig, keys_pem, cur.serial if cur else 0)
    row = ReleaseIndex(serial=index["serial"], data=raw.decode("utf-8"), sig_b64=base64.b64encode(sig).decode(),
                       signed_by=signer, uploaded_by=by,
                       expires=datetime.fromtimestamp(protocol.iso_time(index["expires"]), timezone.utc)
                       .replace(tzinfo=None))
    session.add(row)
    # The index decides the channel of the releases it lists
    channels = {e["release_id"]: e["channel"] for e in index["releases"]}
    for rel in (await session.execute(select(Release).where(Release.id.in_(list(channels))))).scalars():
        if rel.channel != channels[rel.id]:
            rel.channel = channels[rel.id]
            session.add(rel)
    try:
        await session.commit()
    except IntegrityError:
        await session.rollback()
        raise IndexRefused(f"serial {index['serial']} già caricato")
    return row


async def draft(session: AsyncSession, promote: Optional[str] = None, withdraw: Optional[str] = None) -> dict:
    """The next index to sign: the current entries, then the stored releases
    not listed yet (candidate); `promote` made stable, `withdraw` withdrawn."""
    cur = await current(session)
    previous = parsed(cur)["releases"] if cur else []
    rows = {r.id: r for r in (await session.execute(select(Release))).scalars().all()}
    entries = []
    for e in previous:
        rows.pop(e["release_id"], None)
        entries.append(e)
    for r in sorted(rows.values(), key=lambda r: r.uploaded_at):
        if not service.stored(r.id) or not r.id.startswith(r.version):
            continue
        entries.append({
            "release_id": r.id, "version": r.version, "file_sha256": r.sha256, "file_size": r.size,
            # as set here before the first index; candidate for an upload since
            "channel": r.channel, "security": "none", "fixes": [], "published_at": _utc_iso(r.uploaded_at),
            "supported_until": (r.uploaded_at + DEFAULT_SUPPORT).date().isoformat(), "withdrawn": False,
        })
    for wanted, change in ((promote, {"channel": "stable"}), (withdraw, {"withdrawn": True})):
        if not wanted:
            continue
        found = [i for i, e in enumerate(entries) if e["release_id"] == wanted]
        if not found:
            raise IndexRefused(f"release {wanted} non presente: caricarla prima")
        entries[found[0]] = {**entries[found[0]], **change}
    now = datetime.now(timezone.utc)
    return {"format": protocol.INDEX_FORMAT, "serial": (cur.serial if cur else 0) + 1,
            "issued_at": _utc_iso(now), "expires": _utc_iso(now + timedelta(days=protocol.INDEX_VALIDITY_DAYS)),
            "releases": entries[-protocol.INDEX_RELEASES_MAX:]}


# Days left at which an e-mail reminds to sign a new index (the check is daily)
EXPIRY_WARN = (30, 14, 7, 3, 1)


async def check_expiry(session: AsyncSession) -> Optional[int]:
    """Days left of the current index when an e-mail is due (certwatch), else None."""
    row = await current(session)
    if row is None:
        return None
    left = int((protocol.iso_time(parsed(row)["expires"]) - datetime.now(timezone.utc).timestamp()) // 86400)
    return left if left in EXPIRY_WARN or left <= 0 else None


def newest_stable(row: Optional[ReleaseIndex]) -> Optional[str]:
    """The release the instances update to: the newest stable the index
    lists and has not withdrawn."""
    if row is None:
        return None
    best = None
    for e in parsed(row)["releases"]:
        if e["channel"] == "stable" and not e["withdrawn"]:
            key = (service.semver(e["version"]), e["published_at"])
            if best is None or key > best[0]:
                best = (key, e["release_id"])
    return best[1] if best else None


def summary(row: Optional[ReleaseIndex]) -> Optional[dict]:
    if row is None:
        return None
    index = parsed(row)
    for e in index["releases"]:
        # the file is still on this manager (deleted: listed, not installable)
        e["stored"] = bool(_stored(e["release_id"]))
    return {"serial": row.serial, "issued_at": index["issued_at"], "expires": index["expires"],
            "expired": protocol.index_expired(index), "signed_by": row.signed_by, "uploaded_by": row.uploaded_by,
            "uploaded_at": row.uploaded_at, "releases": index["releases"]}


def _stored(release_id: str) -> Optional[str]:
    try:
        return service.stored(release_id)
    except service.ReleaseError:
        return None


async def refusal(session: AsyncSession, release_id: str) -> str:
    """Why an instance would refuse this release from the manager because of
    the index ("" = it would not): once an index exists, the updater takes
    only what it lists and has not withdrawn."""
    row = await current(session)
    if row is None or listed(row, release_id) is not None:
        return ""
    if protocol.index_entry(parsed(row), release_id) is not None:
        return "release ritirata nell'indice firmato"
    return "release non presente nell'indice firmato: esportare, firmare e caricare un nuovo indice"


def listed(row: Optional[ReleaseIndex], release_id: str) -> Optional[dict]:
    """The release's entry when the index offers it (listed, not withdrawn)."""
    if row is None:
        return None
    entry = protocol.index_entry(parsed(row), release_id)
    return entry if entry is not None and not entry["withdrawn"] else None
