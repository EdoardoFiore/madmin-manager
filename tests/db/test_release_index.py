"""The signed release index with rows behind it: upload (highest serial
served), the draft, the refusal of releases it does not list, and the two
places it is served: /agent/index.json (full certificate) and the /repo/
repository (full or repo certificate; releases only when listed)."""
import base64
import hashlib
import json
import os
import uuid
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from manager.agents import protocol
from manager.models import AgentCertificate, Release
from manager.releases import index as release_index, service as releases
from sqlmodel import select

from dbhelpers import cert_headers, enrolled, new_csr

KEY = ed25519.Ed25519PrivateKey.generate()
KEYS = KEY.public_key().public_bytes(serialization.Encoding.PEM,
                                     serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def iso(days: float) -> str:
    return (datetime.now(timezone.utc) + timedelta(days=days)).isoformat(timespec="seconds")


def entry(release_id: str, data: bytes, **over) -> dict:
    e = {"release_id": release_id, "version": release_id.split("+")[0],
         "file_sha256": hashlib.sha256(data).hexdigest(), "file_size": len(data), "channel": "stable",
         "security": "none", "fixes": [], "published_at": iso(-1), "supported_until": iso(180)[:10],
         "withdrawn": False}
    e.update(over)
    return e


async def store_release(session, data: bytes) -> Release:
    rid = f"2.{uuid.uuid4().int % 900 + 100}.0+{uuid.uuid4().hex[:7]}"
    with open(releases.release_path(rid), "wb") as f:
        f.write(data)
    row = Release(id=rid, version=rid.split("+")[0], build=rid.split("+")[1], size=len(data),
                  sha256=hashlib.sha256(data).hexdigest(), channel="candidate")
    session.add(row)
    await session.commit()
    return row


async def upload(session, *entries, serial=None):
    cur = await release_index.current(session)
    serial = serial or (cur.serial if cur else 0) + 1
    raw = json.dumps({"format": 1, "serial": serial, "issued_at": iso(-0.01), "expires": iso(120),
                      "releases": list(entries)}).encode()
    return await release_index.upload(session, raw, KEY.sign(raw), KEYS, "tester"), raw


@pytest.fixture
async def client(db):
    from main import app
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://manager") as c:
        yield c


async def test_upload_serial_and_draft(session):
    rel = await store_release(session, b"release one")
    row, raw = await upload(session, entry(rel.id, b"release one", security="high"))
    assert (await release_index.current(session)).serial == row.serial
    assert row.data.encode() == raw and base64.b64decode(row.sig_b64) == KEY.sign(raw)
    with pytest.raises(release_index.IndexRefused, match="non superiore"):
        await upload(session, entry(rel.id, b"release one"), serial=row.serial)

    # the index decides the channel
    assert (await fresh_release(session, rel.id)).channel == "stable"

    rel2 = await store_release(session, b"release two")
    draft = await release_index.draft(session)
    assert draft["serial"] == row.serial + 1
    by_id = {e["release_id"]: e for e in draft["releases"]}
    # kept as signed; the new one with defaults
    assert by_id[rel.id]["security"] == "high" and by_id[rel.id]["channel"] == "stable"
    assert by_id[rel2.id]["file_size"] == len(b"release two") and by_id[rel2.id]["channel"] == "candidate"
    protocol.parse_index(json.dumps(draft).encode())
    # promotion and withdrawal of a stored release; one the manager does not hold is refused
    with pytest.raises(release_index.IndexRefused, match="caricarla prima"):
        await release_index.draft(session, promote="9.9.9+nope")
    _, raw = await upload(session, *by_id.values())
    promoted = await release_index.draft(session, promote=rel2.id)
    assert next(e for e in promoted["releases"] if e["release_id"] == rel2.id)["channel"] == "stable"
    gone = await release_index.draft(session, withdraw=rel.id)
    assert next(e for e in gone["releases"] if e["release_id"] == rel.id)["withdrawn"] is True
    assert await release_index.check_expiry(session) is None      # 120 days left


async def fresh_release(session, rid):
    stmt = select(Release).where(Release.id == rid).execution_options(populate_existing=True)
    return (await session.execute(stmt)).scalar_one()


async def test_channel_changes_only_through_the_index(session):
    from manager.releases.router import ReleasePatch, patch_release
    from fastapi import HTTPException
    rel = await store_release(session, b"patch me")
    await upload(session, entry(rel.id, b"patch me"))
    with pytest.raises(HTTPException) as e:
        await patch_release(rel.id, ReleasePatch(channel="candidate"), session=session, user=None)
    assert e.value.status_code == 409


async def test_releases_outside_the_index_are_refused(session):
    rel = await store_release(session, b"listed")
    gone = await store_release(session, b"withdrawn")
    other = await store_release(session, b"not listed")
    await upload(session, entry(rel.id, b"listed"), entry(gone.id, b"withdrawn", withdrawn=True))
    assert await release_index.refusal(session, rel.id) == ""
    assert "ritirata" in await release_index.refusal(session, gone.id)
    assert "non presente" in await release_index.refusal(session, other.id)


async def test_served_to_agents_and_repository(client, session):
    rel = await store_release(session, b"served")
    unlisted = await store_release(session, b"unlisted")
    _, raw = await upload(session, entry(rel.id, b"served"))
    inst, pem, row = await enrolled(session)
    full = cert_headers(pem)

    r = await client.get("/agent/index.json", headers=full)
    assert r.status_code == 200 and r.content == raw
    r = await client.get("/agent/index.json.sig", headers=full)
    assert r.content == KEY.sign(raw)
    assert (await client.get("/agent/index.json", headers=cert_headers(pem, "NONE"))).status_code == 403

    # an enrolled instance may use the repository too, a listed release only
    assert (await client.get("/repo/index.json", headers=full)).content == raw
    r = await client.get(f"/repo/releases/{rel.id}.release", headers=full)
    assert r.status_code == 200 and r.content == b"served"
    assert (await client.get(f"/repo/releases/{unlisted.id}.release", headers=full)).status_code == 404
    assert (await client.get(f"/repo/releases/{rel.id}", headers=full)).status_code == 404
    assert (await client.post("/repo/renew", json={"csr": new_csr()}, headers=full)).status_code == 403

    # left keeping the repository: repo certificate, /repo/ only
    row.scope = protocol.CERT_SCOPE_REPO
    inst.status = "disconnected"
    session.add_all([row, inst])
    await session.commit()
    assert (await client.get("/agent/index.json", headers=full)).status_code == 403
    assert (await client.get("/repo/index.json.sig", headers=full)).content == KEY.sign(raw)
    r = await client.post("/repo/renew", json={"csr": new_csr()}, headers=full)
    assert r.status_code == 200 and "BEGIN CERTIFICATE" in r.json()["cert_pem"]
    scopes = (await session.execute(select(AgentCertificate.scope)
                                    .where(AgentCertificate.instance_id == inst.id))).scalars().all()
    assert sorted(scopes) == ["repo", "repo"]


async def test_no_index_yet_is_404(client, session, monkeypatch):
    async def none(_session):
        return None
    monkeypatch.setattr(release_index, "current", none)
    _, pem, _ = await enrolled(session)
    assert (await client.get("/agent/index.json", headers=cert_headers(pem))).status_code == 404
    assert os.path.isdir(releases.releases_dir())


async def test_delete_keeps_the_entry_but_not_the_newest_stable(session):
    from fastapi import HTTPException
    from manager.releases.router import delete_release
    old = await store_release(session, b"old stable")
    new = await store_release(session, b"new stable")
    versions = sorted([old, new], key=lambda r: releases.semver(r.version))
    old, new = versions
    # same version possible (random ids): the later publication wins then
    await upload(session, entry(old.id, b"old stable"), entry(new.id, b"new stable", published_at=iso(-0.5)))
    row = await release_index.current(session)
    assert release_index.newest_stable(row) == new.id
    with pytest.raises(HTTPException) as e:
        await delete_release(new.id, session=session, user=None)
    assert e.value.status_code == 409
    await delete_release(old.id, session=session, user=None)
    listed = {e["release_id"]: e for e in release_index.summary(row)["releases"]}
    assert listed[old.id]["stored"] is False and listed[new.id]["stored"] is True
    assert await release_index.refusal(session, old.id) == ""      # listed: the 404 comes from the missing file


async def test_public_repository(client, session):
    """repo_access = public: index and listed releases without a certificate;
    registered (default): 403. Renewal always needs the repo certificate."""
    from core.settings.router import get_system_settings
    rel = await store_release(session, b"public release")
    _, raw = await upload(session, entry(rel.id, b"public release"))
    anonymous = {"x-ssl-client-verify": "NONE"}
    settings = await get_system_settings(session)
    assert settings.repo_access == "registered"
    assert (await client.get("/repo/index.json", headers=anonymous)).status_code == 403
    assert (await client.get(f"/repo/releases/{rel.id}.release")).status_code == 403

    settings.repo_access = "public"
    session.add(settings)
    await session.commit()
    try:
        assert (await client.get("/repo/index.json", headers=anonymous)).content == raw
        assert (await client.get("/repo/index.json.sig")).content == KEY.sign(raw)
        r = await client.get(f"/repo/releases/{rel.id}.release", headers=anonymous)
        assert r.status_code == 200 and r.content == b"public release"
        assert (await client.post("/repo/renew", json={"csr": new_csr()}, headers=anonymous)).status_code == 403
        # a certificate that is not valid here is not taken as anonymous
        inst, pem, row = await enrolled(session)
        row.revoked = True
        session.add(row)
        await session.commit()
        assert (await client.get("/repo/index.json", headers=cert_headers(pem))).status_code == 403
    finally:
        settings.repo_access = "registered"
        session.add(settings)
        await session.commit()


async def test_draft_suggests_the_venv_fixes_and_upload_refuses_them(session):
    from manager.models import Advisory, Finding
    from dbhelpers import make_instance
    a, b = await make_instance(session), await make_instance(session)
    tag = uuid.uuid4().hex[:8].upper()
    cve_high, ghsa = f"CVE-2026-{tag}", f"GHSA-{tag.lower()}-aaaa-bbbb"
    session.add(Advisory(id=f"PYSEC-{tag}", aliases_json=json.dumps([cve_high]), severity="high"))
    session.add(Advisory(id=ghsa, aliases_json="[]", severity="critical"))
    session.add(Advisory(id=f"UBUNTU-{tag}", aliases_json="[]", severity="critical"))
    for inst, fixed in ((a, "44.0.1"), (b, "44.0.2")):
        session.add(Finding(instance_id=inst.id, advisory_id=f"PYSEC-{tag}", kind="python", package="Cryptography",
                            installed_version="43.0.0", fixed_version=fixed, severity="high", status="release"))
    session.add(Finding(instance_id=a.id, advisory_id=ghsa, kind="python", package="jinja2",
                        installed_version="3.1.0", fixed_version="3.2", severity="critical", status="release"))
    # an OS finding is fixed by Ubuntu, not by a release
    session.add(Finding(instance_id=a.id, advisory_id=f"UBUNTU-{tag}", kind="os", package="openssl",
                        installed_version="3.0", fixed_version="3.1", severity="critical", status="fixed"))
    await session.commit()

    mine = {s["id"]: s for s in await release_index.suggested_fixes(session) if tag.lower() in s["id"].lower()}
    assert mine == {
        cve_high: {"id": cve_high, "component": "python:cryptography", "severity": "high", "fixed_version": "44.0.2",
                   "instances": 2},
        ghsa: {"id": ghsa, "component": "python:jinja2", "severity": "critical", "fixed_version": "3.2",
               "instances": 1}}

    # a stored release not listed yet gets the fixes its venv carries
    rel = await store_release(session, b"fixed venv")
    rel.manifest_json = json.dumps({"python": {"cryptography": "44.0.2", "jinja2": "3.1.6"}})
    session.add(rel)
    await session.commit()
    draft = await release_index.draft(session)
    assert cve_high in {s["id"] for s in draft[protocol.DRAFT_SUGGESTED]}
    e = next(e for e in draft["releases"] if e["release_id"] == rel.id)
    assert e["security"] == "high" and [f["id"] for f in e["fixes"]] == [cve_high]
    protocol.parse_index(json.dumps(draft).encode())

    # signed with the list still in it: refused, the fleet's findings stay here
    raw = json.dumps({**draft, "issued_at": iso(-0.01)}).encode()
    with pytest.raises(release_index.IndexRefused, match=protocol.DRAFT_SUGGESTED):
        release_index.check_upload(raw, KEY.sign(raw), KEYS, 0)
