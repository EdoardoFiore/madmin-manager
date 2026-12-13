"""
The two agent channels (docs/PROTOCOL.md): POST /agent/report and WSS /agent/session.

A report is one short HTTPS request: the instance's state in, the commands
queued for it out. Most reports touch one row (stats, last seen): the
capabilities and the facts come only when their digest changes, the state is
reconciled only when it changes (or every RECONCILE_EVERY), and the Command
table is read only for instances that have commands not finished yet.

The answer sets when the next report comes (next_in): the configured interval,
FAST_NEXT_IN while something is going on for the instance (commands, a page
about it open, a session wanted), WANT_NEXT_IN when the manager asked for
something it lacks.

The session is opened by the instance when an answer asks for it, and closed
by the manager when nothing needs it any more (support listeners, a request
waiting, a recent ask).

A presence-only instance (report.mode) sends its version and hostname, its
licenses and the results of the commands it still runs (licenses): no stats,
no support, no session. Its next report comes after presence_interval. When an
instance goes presence-only, what only a managed instance shares is dropped
(instances.service.forget_managed_data).
"""
import asyncio
import hashlib
import json
import logging
import re
import time
from datetime import datetime
from typing import Optional

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from fastapi import APIRouter, Depends, Request, WebSocket
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.websockets import WebSocketDisconnect

from config import MANAGER_VERSION
from core.database import async_session_maker, get_session
from core.http import get_client_ip

from manager import pki
from manager.instances.service import apply_facts, close_support_sessions, forget_managed_data, record_addresses
from . import dispatcher, protocol
from .auth import authenticate
from .reconcile import reconcile
from .registry import AgentSession, registry, tls_group

logger = logging.getLogger("madmin_manager.agents")

router = APIRouter()

# Abilities of this manager that are not commands (answer.features)
FEATURES: list = []

FAST_NEXT_IN = 10
WANT_NEXT_IN = 5
RECONCILE_EVERY = 600
SESSION_IDLE = 60
SESSION_SWEEP = 30
_MAX_RESULTS = 200
_MAX_PROGRESS = 50
_CONFIG_TTL = 30

_config_cache: tuple = (0.0, {})
_rollout_cache: tuple = (0.0, None)


def _refuse(status: int, code: str, detail: str = "", headers: Optional[dict] = None) -> JSONResponse:
    return JSONResponse({"code": code, "detail": detail}, status_code=status, headers=headers)


async def _config(session) -> dict:
    """The agent settings, read at most every _CONFIG_TTL seconds."""
    global _config_cache
    at, cfg = _config_cache
    if time.monotonic() - at < _CONFIG_TTL and cfg:
        return cfg
    from core.settings.router import get_system_settings
    s = await get_system_settings(session)
    cfg = {
        "report_interval": s.agent_report_interval,
        "facts_interval": s.agent_facts_interval,
        "backoff_max": s.agent_backoff_max,
        "presence_interval": protocol.CONFIG_LIMITS["presence_interval"][2],
    }
    _config_cache = (time.monotonic(), cfg)
    return cfg


def invalidate_config() -> None:
    global _config_cache, _rollout_cache
    _config_cache = (0.0, {})
    _rollout_cache = (0.0, None)


async def _rollout(session) -> dict:
    """{rings, hold}: the settings' rings and the releases on hold
    ("Sospendi diffusione"), read at most every _CONFIG_TTL seconds."""
    global _rollout_cache
    at, cached = _rollout_cache
    if time.monotonic() - at < _CONFIG_TTL and cached is not None:
        return cached
    from core.settings.router import get_system_settings
    from manager.models import Release
    rings = (await get_system_settings(session)).update_rings
    now = datetime.utcnow()
    hold = (await session.execute(select(Release.id).where(Release.hold_until > now))).scalars().all()
    cached = {"rings": rings, "hold": sorted(hold)[:protocol.INDEX_RELEASES_MAX]}
    _rollout_cache = (time.monotonic(), cached)
    return cached


_AUTO_PLANNED = ("release_id", "reason", "at")
_AUTO_LAST = ("release_id", "reason", "at", "result")


def _autoupdate(raw) -> Optional[dict]:
    """report.state.autoupdate, only the documented fields, short strings."""
    if not isinstance(raw, dict):
        return None
    out = {}
    for key, fields in (("planned", _AUTO_PLANNED), ("last", _AUTO_LAST)):
        v = raw.get(key)
        out[key] = {f: (v.get(f) if isinstance(v.get(f), int) and not isinstance(v.get(f), bool)
                        else str(v.get(f, ""))[:80]) for f in fields} if isinstance(v, dict) else None
    return out


def is_canary(instance) -> bool:
    """The label canary (protocol.is_canary): ring 0, first in a rollout."""
    return canary_label(instance.labels_json)


def canary_label(labels_json: str) -> bool:
    try:
        labels = json.loads(labels_json or "{}")
    except ValueError:
        return False
    return protocol.is_canary(labels.get("canary") if isinstance(labels, dict) else None)


async def updates_for(session, instance) -> dict:
    """answer.updates: the instance's ring and the releases on hold."""
    r = await _rollout(session)
    return {"ring": protocol.update_ring(instance.id, r["rings"], is_canary(instance)), "hold": r["hold"]}


def _capabilities(raw) -> dict:
    """{command: version}; malformed entries are dropped."""
    if not isinstance(raw, dict):
        return {}
    caps = {}
    for name, version in list(raw.items())[:200]:
        if isinstance(version, int) and not isinstance(version, bool) and version >= 1:
            caps[str(name)[:50]] = version
    return caps


def _features(raw) -> set:
    return {str(f)[:50] for f in raw[:200]} if isinstance(raw, list) else set()


def _numeric_stats(stats: dict) -> dict:
    """Stats are numbers (cpu_percent, mem_percent, disk_percent): anything
    else is dropped, so an instance cannot put markup or bulk in what the UI
    shows for it."""
    return {str(k)[:40]: v for k, v in list(stats.items())[:20]
            if isinstance(v, (int, float)) and not isinstance(v, bool)}


_TS_RE = re.compile(r"^[0-9T:.+\- Z]{10,40}$")
_IFACE_RE = re.compile(r"^[A-Za-z0-9._:@-]{1,50}$")
_HISTORY_POINTS = 300


def _num(v) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def _series(raw, keys) -> Optional[dict]:
    if not isinstance(raw, dict):
        return None
    t = raw.get("t")
    if not isinstance(t, list) or len(t) > _HISTORY_POINTS \
            or not all(isinstance(x, str) and _TS_RE.match(x) for x in t):
        return None
    out = {"t": t}
    for k in keys:
        v = raw.get(k)
        if not isinstance(v, list) or len(v) != len(t) or not all(_num(x) for x in v):
            return None
        out[k] = v
    return out


def clean_history(raw) -> Optional[dict]:
    """A stats history (stats_history, stats_detail), numbers and timestamps only."""
    if not isinstance(raw, dict):
        return None
    hours = raw.get("hours")
    if not isinstance(hours, int) or isinstance(hours, bool) or not 1 <= hours <= 24:
        return None
    system = _series(raw.get("system"), ("cpu", "ram", "disk"))
    if system is None:
        return None
    for k in ("ram_total", "disk_total"):
        v = (raw.get("system") or {}).get(k)
        system[k] = v if _num(v) else 0
    network = {}
    nets = raw.get("network")
    for name, series in (list(nets.items())[:32] if isinstance(nets, dict) else []):
        s = _series(series, ("rx", "tx")) if isinstance(name, str) and _IFACE_RE.match(name) else None
        if s is not None:
            network[name] = s
    return {"hours": hours, "system": system, "network": network}


def _notify_failures(name: str, instance_id: str, update, kernel) -> None:
    """A failed update or kernel trial reported by the instance (throttled per key)."""
    from manager.notify import notify
    if isinstance(update, dict) and update.get("result") in ("rolled_back", "failed"):
        notify("update", f"{instance_id}:{update.get('update_id')}",
               f"{name}: aggiornamento {'annullato' if update['result'] == 'rolled_back' else 'fallito'}",
               f"L'aggiornamento di {name} a {update.get('release_id')} è terminato con {update['result']} "
               f"(passo {update.get('step')}): {update.get('detail', '')}\nDettagli e log nella pagina dell'istanza.")
    if isinstance(kernel, dict) and kernel.get("result") == "failed":
        notify("kernel", f"{instance_id}:{kernel.get('started_at')}", f"{name}: kernel {kernel.get('kernel')} non adottato",
               f"Il kernel {kernel.get('kernel')} provato su {name} non è stato confermato: {kernel.get('detail', '')}\n"
               f"L'istanza usa di nuovo {kernel.get('previous')}.")


def _bundle_needed(trusted) -> Optional[str]:
    """The CA bundle of a rotation, unless the instance already trusts its CA."""
    bundle = pki.ca_bundle()
    if not bundle:
        return None
    try:
        first = x509.load_pem_x509_certificates(bundle.encode())[0]
    except (ValueError, IndexError):
        return None
    fp = hashlib.sha256(first.public_bytes(serialization.Encoding.DER)).hexdigest()
    return None if isinstance(trusted, list) and fp in trusted else bundle


def _consent(support: dict) -> dict:
    """What state.support says the customer allows, kept on the instance row
    (support/service.allowed_minutes): {consent: {ui, ssh, until, reason} |
    None, standing: {ui, ssh}}."""
    out = {"consent": None, "standing": {"ui": False, "ssh": False}}
    consent = support.get("consent")
    if isinstance(consent, dict):
        until = consent.get("until")
        if isinstance(until, (int, float)) and not isinstance(until, bool):
            reason = consent.get("reason")
            out["consent"] = {"ui": consent.get("ui") is True, "ssh": consent.get("ssh") is True,
                              "until": int(until),
                              "reason": reason[:protocol.SUPPORT_REASON_MAX] if isinstance(reason, str) else ""}
    standing = support.get("standing")
    if isinstance(standing, dict):
        out["standing"] = {"ui": standing.get("ui") is True, "ssh": standing.get("ssh") is True}
    return out


def _session_wanted(instance_id: str, now: float) -> bool:
    from manager.support.tunnels import has_listener
    st = registry.known(instance_id)
    return (st is not None and st.session_wanted_until > now) or has_listener(instance_id) \
        or registry.has_waiters(instance_id)


@router.post("/report")
async def report(request: Request, session: AsyncSession = Depends(get_session)):
    found = await authenticate(session, request, allow_suspended=True)
    if found is None:
        return _refuse(403, protocol.REFUSED_REVOKED, "certificato non valido o istanza revocata")
    instance, _ = found
    if instance.status == "suspended":
        return _refuse(403, protocol.REFUSED_SUSPENDED, "istanza sospesa")
    raw = await request.body()
    try:
        body = protocol.parse_report(raw)
    except protocol.ProtocolError as e:
        return _refuse(400, protocol.REFUSED_PROTOCOL, str(e))
    if body.get("instance_id") != instance.id:
        return _refuse(400, protocol.REFUSED_PROTOCOL, "instance_id diverso da quello del certificato")
    revision = protocol.negotiate_revision(body.get("revision_min"), body.get("revision_max"))
    if revision is None:
        return _refuse(400, protocol.REFUSED_PROTOCOL,
                       f"nessuna revisione comune (manager {protocol.PROTOCOL_REVISION_MIN}-{protocol.PROTOCOL_REVISION})")

    now = time.monotonic()
    utcnow = datetime.utcnow()
    source_ip = get_client_ip(request)
    st = registry.state(instance.id)
    if not st.reporting(now):
        st.connected_at = utcnow
        logger.info("Instance %s (%s) reporting from %s", instance.name, instance.id, source_ip)
    st.revision = revision
    st.tls_group = tls_group(request.headers.get("x-ssl-group", ""))
    if instance.protocol != protocol.PROTOCOL_VERSION or instance.protocol_revision != revision:
        instance.protocol = protocol.PROTOCOL_VERSION
        instance.protocol_revision = revision
    mode = st.mode = protocol.report_mode(body)
    presence = mode == protocol.MODE_PRESENCE
    if instance.link_mode != mode:
        logger.info("Instance %s (%s): link mode %s -> %s", instance.name, instance.id, instance.link_mode, mode)
        instance.link_mode = mode
        if presence:
            await forget_managed_data(session, instance)
            await close_support_sessions(session, instance.id, "instance")
        else:
            instance.facts_digest = ""   # back to managed: the whole facts again
    want: dict = {}

    # Capabilities: the lists only when the digest changed
    claimed = str(body.get("caps_digest") or "")[:64]
    if isinstance(body.get("capabilities"), dict):
        st.capabilities = _capabilities(body["capabilities"])
        st.features = _features(body.get("features"))
        st.caps_digest = claimed or protocol.caps_digest(st.capabilities, st.features)
        caps_json = json.dumps(st.capabilities, sort_keys=True)
        if instance.capabilities_json != caps_json:
            instance.capabilities_json = caps_json
            instance.features_json = json.dumps(sorted(st.features))
    elif claimed != st.caps_digest:
        # Not known since this manager started: the stored lists, if they are the same
        try:
            caps = _capabilities(json.loads(instance.capabilities_json or "{}"))
            features = _features(json.loads(instance.features_json or "[]"))
        except ValueError:
            caps, features = {}, set()
        if claimed and protocol.caps_digest(caps, features) == claimed:
            st.capabilities, st.features, st.caps_digest = caps, features, claimed
        else:
            if not st.capabilities:
                st.capabilities, st.features = caps, features   # until the current ones come
            want[protocol.WANT_CAPABILITIES] = True

    # Facts: only when the digest changed
    facts = body.get("facts") if isinstance(body.get("facts"), dict) else None
    if facts is not None and presence:
        facts = protocol.presence_facts(facts)
    facts_digest = str(body.get("facts_digest") or "")[:64]
    if facts is not None:
        apply_facts(instance, facts)
        instance.facts_digest = facts_digest
        await record_addresses(session, instance, source_ip, None if presence else facts)
        st.source_ip = source_ip
    elif facts_digest and facts_digest != instance.facts_digest:
        want[protocol.WANT_FACTS] = True
    if st.source_ip != source_ip:
        await record_addresses(session, instance, source_ip, None)
        st.source_ip = source_ip

    instance.last_seen_at = utcnow
    if not presence:
        stats = body.get("stats")
        if isinstance(stats, dict):
            instance.stats_json = json.dumps(_numeric_stats(stats))
        history = clean_history(body.get("stats_history"))
        if history is not None:
            instance.stats_history_json = json.dumps(history)
        detail = clean_history(body.get("stats_detail"))
        if detail is not None:
            st.stats_detail = (now, detail["hours"], detail)

    # Commands: progress, results, then what is still to deliver
    for p in (body.get("progress") if isinstance(body.get("progress"), list) else [])[:_MAX_PROGRESS]:
        if isinstance(p, dict) and isinstance(p.get("id"), str) and len(p["id"]) <= 64:
            await dispatcher.handle_progress(instance.id, p["id"], p.get("progress"), session)
    acked = []
    for r in (body.get("results") if isinstance(body.get("results"), list) else [])[:_MAX_RESULTS]:
        if isinstance(r, dict) and isinstance(r.get("id"), str) and len(r["id"]) <= 64 \
                and isinstance(r.get("result"), dict):
            await dispatcher.handle_result(instance.id, r["id"], r["result"], session)
            acked.append(r["id"])
    state = body.get("state") if isinstance(body.get("state"), dict) else {}
    cmds = state.get("commands") if isinstance(state.get("commands"), dict) else {}
    running = [str(x)[:64] for x in (cmds.get("running") if isinstance(cmds.get("running"), list) else [])[:1000]]
    await session.flush()
    commands = await dispatcher.deliver(session, instance.id, running, acked)

    # State: what the manager must not lose track of, compared when it changes
    state_digest = hashlib.sha256(json.dumps(state, sort_keys=True).encode()).hexdigest()
    reconcile_due = state_digest != st.state_digest or now - st.reconciled_at > RECONCILE_EVERY
    update = state.get("update") if isinstance(state.get("update"), dict) else None
    kernel = state.get("kernel") if isinstance(state.get("kernel"), dict) else None
    auto_failed = None
    if reconcile_due:
        trusted = state.get("ca")
        if isinstance(trusted, list):
            instance.trusted_ca_json = json.dumps(sorted(str(f)[:64] for f in trusted[:10]))
        support = state.get("support") if isinstance(state.get("support"), dict) else None
        if support is not None and not presence:
            consent_json = json.dumps(_consent(support), sort_keys=True)
            if consent_json != instance.support_consent_json:
                instance.support_consent_json = consent_json
        auto = _autoupdate(state.get("autoupdate"))
        if auto is not None:
            auto_json = json.dumps(auto, sort_keys=True)
            if auto_json != instance.autoupdate_json:
                instance.autoupdate_json = auto_json
                from manager.releases.autohold import failed_release
                auto_failed = failed_release(auto)
        if update is not None:
            update_json = json.dumps(update)[:8000]
            if update_json != instance.update_json:
                instance.update_json = update_json
                logger.info("Instance %s: update %s %s", instance.id, update.get("release_id"), update.get("result"))
    session.add(instance)
    await session.commit()

    if reconcile_due:
        try:
            _notify_failures(instance.name, instance.id, update, kernel)
            await reconcile(instance.id, state)
            st.state_digest, st.reconciled_at = state_digest, now
        except Exception:
            logger.exception("Instance %s: state not reconciled", instance.id)
    if auto_failed:
        try:
            from manager.releases import autohold
            await autohold.check(session, auto_failed)
        except Exception:
            logger.exception("Release %s: automatic suspension not checked", auto_failed)
    if facts is not None and not presence:
        await _facts_arrived(session, instance, facts)

    config = await _config(session)
    answer = {
        "v": protocol.PROTOCOL_VERSION,
        "revision": revision,
        "server_time": int(time.time()),
        "manager_version": MANAGER_VERSION,
        "features": FEATURES,
        "config": config,
        "ack": {"results": acked},
        "commands": commands,
    }
    # An instance that reports after an update confirms it: the updater's
    # health gate waits for this before committing
    if update is not None and update.get("result") == "verifying" and update.get("release_id"):
        answer["update_confirm"] = str(update["release_id"])[:80]
    # Same for a kernel booted on trial: it came up and reached the manager
    if kernel is not None and kernel.get("result") == "pending" and kernel.get("kernel"):
        try:
            running_kernel = json.loads(instance.facts_json or "{}").get("kernel")
        except ValueError:
            running_kernel = None
        if running_kernel == kernel.get("kernel"):
            answer["kernel_confirm"] = str(kernel["kernel"])[:100]
    bundle = _bundle_needed(state.get("ca"))
    if bundle:
        answer["ca_bundle"] = bundle
    want.update(st.want)
    st.want = {}
    if presence:
        want.pop(protocol.WANT_STATS_DETAIL, None)   # not shared
    if want:
        answer["want"] = want
    answer["updates"] = await updates_for(session, instance)
    if not presence:
        if st.session is None and _session_wanted(instance.id, now):
            answer["open_session"] = True
        if st.support_request and st.support_request["expires_at"] > time.time():
            answer["support_request"] = st.support_request
    if want:
        next_in = WANT_NEXT_IN
    elif commands or dispatcher.has_pending(instance.id) or answer.get("open_session") \
            or answer.get("support_request") or (st.watched_until > now and not presence):
        next_in = FAST_NEXT_IN
    else:
        next_in = config["presence_interval" if presence else "report_interval"]
    answer["next_in"] = st.next_in = next_in
    st.last_report = time.monotonic()
    return JSONResponse(answer)


async def _facts_arrived(session, instance, facts: dict) -> None:
    """New facts: heavy sections to fetch, a kernel trial that failed, the
    automatic updates' time."""
    st = registry.known(instance.id)
    try:
        if st is not None and st.supports(protocol.CMD_INVENTORY_GET):
            from manager.inventory import service as inventory_service
            await inventory_service.sections_announced(session, instance.id, facts.get("sections"))
        if isinstance(facts.get("os_status"), dict):
            _notify_failures(instance.name, instance.id, None, facts["os_status"].get("kernel_trial"))
        from manager.osactions.service import reconcile as autoupdate_reconcile
        await autoupdate_reconcile(session, instance)
    except Exception:
        logger.exception("Instance %s: facts not followed up", instance.id)


# --- Session channel ---

async def _writer(sess: AgentSession) -> None:
    while True:
        await sess.ws.send_text(await sess.outbox.get())


@router.websocket("/session")
async def session_channel(ws: WebSocket):
    source_ip = get_client_ip(ws)
    async with async_session_maker() as session:
        found = await authenticate(session, ws, allow_suspended=True)
    await ws.accept()
    if found is None:
        await ws.close(code=protocol.CLOSE_REVOKED, reason="revoked")
        return
    instance, _ = found
    if instance.status == "suspended":
        await ws.close(code=protocol.CLOSE_SUSPENDED, reason="suspended")
        return
    if instance.link_mode == protocol.MODE_PRESENCE:
        await ws.close(code=protocol.CLOSE_DONE, reason="presence")
        return
    sess = AgentSession(instance_id=instance.id, ws=ws, source_ip=source_ip)
    await registry.register_session(sess)
    writer = asyncio.create_task(_writer(sess))
    logger.info("Instance %s (%s): session open from %s", instance.name, instance.id, source_ip)
    try:
        while True:
            raw = await ws.receive_text()
            try:
                msg = protocol.parse(raw)
            except protocol.ProtocolError as e:
                logger.warning("Instance %s: bad frame on the session (%s)", instance.id, e)
                continue  # one bad frame does not drop the session
            try:
                if msg["type"] == protocol.CMD_RESULT:
                    await dispatcher.handle_result(instance.id, msg["id"], msg["payload"])
                elif msg["type"] == protocol.CMD_PROGRESS:
                    await dispatcher.handle_progress(instance.id, msg["id"], msg["payload"])
                else:
                    logger.debug("Instance %s: ignored frame %s", instance.id, msg["type"])
            except Exception:
                logger.exception("Instance %s: error handling %s", instance.id, msg["type"])
    except WebSocketDisconnect:
        pass
    finally:
        writer.cancel()
        registry.unregister_session(sess)
        logger.info("Instance %s: session closed", instance.id)


async def session_sweeper() -> None:
    """Sessions nothing needs any more are closed (the instance opens a new
    one when an answer asks for it)."""
    while True:
        await asyncio.sleep(SESSION_SWEEP)
        try:
            now = time.monotonic()
            for sess in registry.sessions():
                if not _session_wanted(sess.instance_id, now) and now - sess.last_used > SESSION_IDLE:
                    logger.info("Instance %s: session no longer needed, closed", sess.instance_id)
                    registry.unregister_session(sess)
                    await sess.close(protocol.CLOSE_DONE, "done")
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("Session sweeper error")
