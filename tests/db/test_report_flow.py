"""POST /agent/report through the app (no nginx: the certificate headers as
nginx's agent server sets them). The manager side of docs/PROTOCOL.md:
digests and wants, commands in the answer, results until acknowledged,
next_in, the refusals. tests/e2e repeats the main path through nginx."""
import json

import httpx
import pytest

from manager.agents import dispatcher, protocol
from manager.agents.registry import registry
from manager.models import Command, Instance
from sqlmodel import select

from dbhelpers import cert_headers, enrolled, fresh

CAPS = {protocol.CMD_PING: 1, protocol.CMD_BACKUP_RUN: 1}
FEATURES: list = []
DIGEST = protocol.caps_digest(CAPS, FEATURES)
FACTS = {"hostname": "fw-report", "version": "2.43.0", "build": "abc1234", "layout": 1, "os": "Ubuntu 26.04",
         "machine_id": "m" * 32, "interfaces": [{"name": "eth0", "ipv4": ["10.9.0.1/24"]}]}


@pytest.fixture
async def client(db):
    from main import app
    from core.audit.writer import audit_writer
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://manager") as c:
        yield c
    # /api/ requests are audited by a task of this event loop: done before the engine goes
    await audit_writer.stop()


@pytest.fixture
async def agent(session):
    inst, pem, row = await enrolled(session)
    yield inst, pem, row
    registry.forget(inst.id)


def body(inst, **kw):
    b = {"v": 1, "instance_id": inst.id, "revision_min": 1, "revision_max": 1, "seq": 1,
         "caps_digest": DIGEST, "facts_digest": "facts-1",
         "stats": {"cpu_percent": 3.5, "mem_percent": 20, "disk_percent": 50}, "state": {}}
    b.update(kw)
    return b


async def post(client, pem, payload, verify="SUCCESS", raw=None):
    headers = {**cert_headers(pem, verify), "x-real-ip": "198.51.100.7", "content-type": "application/json"}
    return await client.post("/agent/report", content=raw if raw is not None else json.dumps(payload),
                             headers=headers)


async def _instance(session, iid):
    return await fresh(session, Instance, iid)


async def test_first_report_wants_lists_then_quiet(client, session, agent):
    inst, pem, _ = agent
    r = await post(client, pem, body(inst))
    assert r.status_code == 200, r.text
    a = r.json()
    assert a["v"] == 1 and a["revision"] == 1 and a["commands"] == [] and a["ack"] == {"results": []}
    assert a["want"] == {protocol.WANT_CAPABILITIES: True, protocol.WANT_FACTS: True}
    assert a["next_in"] == 5
    assert set(a["config"]) == {"report_interval", "facts_interval", "backoff_max", "presence_interval"}
    assert registry.is_online(inst.id)

    r = await post(client, pem, body(inst, capabilities=CAPS, features=FEATURES, facts=FACTS))
    a = r.json()
    assert "want" not in a and a["next_in"] == a["config"]["report_interval"]
    row = await _instance(session, inst.id)
    assert row.hostname == "fw-report" and row.madmin_version == "2.43.0" and row.facts_digest == "facts-1"
    assert json.loads(row.capabilities_json) == CAPS
    assert json.loads(row.stats_json)["cpu_percent"] == 3.5
    assert row.last_ip == "198.51.100.7" and row.last_seen_at is not None

    # Same digests: nothing wanted, one row touched
    r = await post(client, pem, body(inst))
    assert "want" not in r.json()

    # Facts changed: the next report must carry them
    r = await post(client, pem, body(inst, facts_digest="facts-2"))
    assert r.json()["want"] == {protocol.WANT_FACTS: True}


async def test_command_delivered_answered_acknowledged(client, session, agent):
    inst, pem, _ = agent
    await post(client, pem, body(inst, capabilities=CAPS, features=FEATURES, facts=FACTS))
    cmd = await dispatcher.queue_command(session, inst.id, protocol.CMD_BACKUP_RUN, {}, operator="op")

    a = (await post(client, pem, body(inst))).json()
    assert [c["id"] for c in a["commands"]] == [cmd.id]
    assert a["commands"][0]["name"] == protocol.CMD_BACKUP_RUN and a["next_in"] == 10

    # Started: listed as running, not sent again
    a = (await post(client, pem, body(inst, state={"commands": {"running": [cmd.id]}},
                                      progress=[{"id": cmd.id, "progress": {"state": "upload", "percent": 50}}]))).json()
    assert a["commands"] == []

    # Finished: the result is acknowledged and stored
    a = (await post(client, pem, body(inst, results=[{"id": cmd.id, "result": {"ok": True, "data": {"size": 1}}}]))).json()
    assert a["ack"] == {"results": [cmd.id]} and a["commands"] == []
    row = await fresh(session, Command, cmd.id)
    assert row.status == "done" and json.loads(row.result_json) == {"size": 1}

    # Sent again by an agent that missed the ack: acknowledged again, stored once
    a = (await post(client, pem, body(inst, results=[{"id": cmd.id, "result": {"ok": False}}]))).json()
    assert a["ack"] == {"results": [cmd.id]}
    assert (await fresh(session, Command, cmd.id)).status == "done"


async def test_watched_instance_reports_faster(client, agent):
    inst, pem, _ = agent
    await post(client, pem, body(inst, capabilities=CAPS, features=FEATURES, facts=FACTS))
    registry.watch(inst.id)
    assert (await post(client, pem, body(inst))).json()["next_in"] == 10


async def test_session_asked_in_the_answer(client, agent):
    inst, pem, _ = agent
    await post(client, pem, body(inst, capabilities=CAPS, features=FEATURES, facts=FACTS))
    registry.want_session(inst.id)
    a = (await post(client, pem, body(inst))).json()
    assert a["open_session"] is True and a["next_in"] == 10


async def test_stats_detail_asked_and_kept_in_memory(client, agent):
    inst, pem, _ = agent
    await post(client, pem, body(inst, capabilities=CAPS, features=FEATURES, facts=FACTS))
    registry.want(inst.id, protocol.WANT_STATS_DETAIL, {"hours": 2})
    a = (await post(client, pem, body(inst))).json()
    assert a["want"] == {protocol.WANT_STATS_DETAIL: {"hours": 2}}
    detail = {"hours": 2, "system": {"t": ["2026-12-12T10:00:00Z"], "cpu": [1], "ram": [2], "disk": [3]},
              "network": {}}
    await post(client, pem, body(inst, stats_detail=detail))
    assert registry.known(inst.id).stats_detail[1] == 2


async def test_markup_in_stats_is_dropped(client, session, agent):
    inst, pem, _ = agent
    await post(client, pem, body(inst, stats={"cpu_percent": "<script>alert(1)</script>", "mem_percent": 5}))
    assert json.loads((await _instance(session, inst.id)).stats_json) == {"mem_percent": 5}


async def test_update_on_trial_is_confirmed(client, agent):
    inst, pem, _ = agent
    state = {"update": {"update_id": "u1", "release_id": "2.43.0+abc", "result": "verifying", "step": "health"}}
    a = (await post(client, pem, body(inst, state=state))).json()
    assert a["update_confirm"] == "2.43.0+abc"


# --- refusals ---

async def test_no_verified_certificate_is_revoked(client, agent):
    inst, pem, _ = agent
    r = await post(client, pem, body(inst), verify="NONE")
    assert r.status_code == 403 and r.json()["code"] == protocol.REFUSED_REVOKED


async def test_revoked_certificate(client, session, agent):
    inst, pem, row = agent
    row.revoked = True
    session.add(row)
    await session.commit()
    r = await post(client, pem, body(inst))
    assert r.status_code == 403 and r.json()["code"] == protocol.REFUSED_REVOKED


async def test_suspended(client, session, agent):
    inst, pem, _ = agent
    row = await _instance(session, inst.id)
    row.status = "suspended"
    session.add(row)
    await session.commit()
    r = await post(client, pem, body(inst))
    assert r.status_code == 403 and r.json()["code"] == protocol.REFUSED_SUSPENDED


async def test_another_instance_id_in_the_body(client, agent):
    inst, pem, _ = agent
    r = await post(client, pem, {**body(inst), "instance_id": "11111111-2222-3333-4444-555555555555"})
    assert r.status_code == 400 and r.json()["code"] == protocol.REFUSED_PROTOCOL


@pytest.mark.parametrize("raw", ["not json", "[]", '{"v": 2}'])
async def test_malformed_report(client, agent, raw):
    _, pem, _ = agent
    r = await post(client, pem, None, raw=raw)
    assert r.status_code == 400 and r.json()["code"] == protocol.REFUSED_PROTOCOL


async def test_no_common_revision(client, agent):
    inst, pem, _ = agent
    r = await post(client, pem, body(inst, revision_min=7, revision_max=9))
    assert r.status_code == 400 and r.json()["code"] == protocol.REFUSED_PROTOCOL


async def test_ui_routes_refuse_the_agent_certificate(client, agent):
    """A client certificate is never a UI credential."""
    _, pem, _ = agent
    r = await client.get("/api/instances", headers=cert_headers(pem))
    assert r.status_code == 401


# --- support: consent and requests (support/service.py) ---

async def test_consent_kept_and_request_answered(client, session, agent):
    import time
    from manager.models import SupportRequest
    from manager.support import service as support
    inst, pem, _ = agent
    await post(client, pem, body(inst, capabilities=CAPS, features=FEATURES, facts=FACTS))

    row = await _instance(session, inst.id)
    req = await support.open_request(session, row, "op", ["ui", "ssh"], "db test")
    with pytest.raises(Exception) as e:
        await support.open_request(session, row, "op2", ["ui"], "second")
    assert getattr(e.value, "status_code", None) == 409

    a = (await post(client, pem, body(inst))).json()
    assert a["support_request"]["id"] == req.id and a["support_request"]["kinds"] == ["ui", "ssh"]
    assert a["next_in"] == 10

    # a consent for the UI only does not answer a request for both
    until = int(time.time()) + 3600
    state = {"support": {"consent": {"ui": True, "ssh": False, "until": until}, "standing": {"ui": False, "ssh": False},
                         "rejected": []}}
    a = (await post(client, pem, body(inst, state=state))).json()
    assert "support_request" in a
    assert json.loads((await _instance(session, inst.id)).support_consent_json)["consent"]["until"] == until
    assert (await fresh(session, SupportRequest, req.id)).status == "open"

    # the consent that names it does
    state["support"]["consent"]["request_id"] = req.id
    a = (await post(client, pem, body(inst, state=state))).json()
    assert "support_request" not in a
    got = await fresh(session, SupportRequest, req.id)
    assert got.status == "allowed" and got.closed_at is not None

    # refused: listed in rejected
    req2 = await support.open_request(session, await _instance(session, inst.id), "op", ["ssh"], "db test 2")
    state = {"support": {"consent": None, "standing": {"ui": False, "ssh": False}, "rejected": [req2.id]}}
    a = (await post(client, pem, body(inst, state=state))).json()
    assert "support_request" not in a and (await fresh(session, SupportRequest, req2.id)).status == "rejected"
    assert json.loads((await _instance(session, inst.id)).support_consent_json)["consent"] is None


async def test_request_expired_and_reloaded(session, agent):
    from datetime import datetime, timedelta
    from manager.models import SupportRequest
    from manager.support import service as support
    inst, _, _ = agent
    live = SupportRequest(instance_id=inst.id, operator="op", reason="r", kinds="ui",
                          expires_at=datetime.utcnow() + timedelta(minutes=30))
    session.add(live)
    await session.commit()
    registry.forget(inst.id)
    await support.load_requests()
    assert registry.known(inst.id).support_request["id"] == live.id

    live.expires_at = datetime.utcnow() - timedelta(seconds=1)
    session.add(live)
    await session.commit()
    await support.load_requests()
    assert (await fresh(session, SupportRequest, live.id)).status == "expired"
    assert registry.known(inst.id).support_request is None


# --- Link modes ---

async def test_presence_keeps_only_what_is_shared(client, session, agent):
    from manager.models import Finding, InstanceAddress, InstanceInventory
    inst, pem, _ = agent
    await post(client, pem, body(inst, capabilities=CAPS, features=FEATURES, facts=FACTS))
    session.add(InstanceInventory(instance_id=inst.id, section="packages", digest="d", items_json="[]"))
    session.add(Finding(instance_id=inst.id, advisory_id="CVE-1", kind="os", package="p"))
    await session.commit()
    stale = await dispatcher.queue_command(session, inst.id, protocol.CMD_BACKUP_RUN, {}, operator="op")
    from datetime import datetime, timedelta
    from manager.models import SupportRequest
    req = SupportRequest(instance_id=inst.id, operator="op", reason="r", kinds="ui",
                         expires_at=datetime.utcnow() + timedelta(minutes=30))
    session.add(req)
    await session.commit()

    facts = {**FACTS, "version": "2.46.0"}
    r = await post(client, pem, body(inst, mode=protocol.MODE_PRESENCE, facts_digest="facts-2", facts=facts,
                                     stats_history={"hours": 24}))
    a = r.json()
    assert r.status_code == 200 and a["commands"] == []
    assert "open_session" not in a and "support_request" not in a
    row = await _instance(session, inst.id)
    assert row.link_mode == protocol.MODE_PRESENCE and row.madmin_version == "2.46.0"
    assert set(json.loads(row.facts_json)) <= set(protocol.PRESENCE_FACTS)
    assert row.machine_id == "" and row.stats_json == "{}"
    assert (await session.execute(select(InstanceInventory).where(InstanceInventory.instance_id == inst.id))).first() is None
    assert (await session.execute(select(Finding).where(Finding.instance_id == inst.id))).first() is None
    kinds = {r.kind for r in (await session.execute(
        select(InstanceAddress).where(InstanceAddress.instance_id == inst.id))).scalars()}
    assert kinds == {"source"}
    # A command queued before the change is not sent: it fails at once
    got = await fresh(session, Command, stale.id)
    assert got.status == "failed" and got.error_code == protocol.ERR_PRECONDITION
    assert (await fresh(session, SupportRequest, req.id)).status == "cancelled"

    # Nothing pending any more: the presence interval
    a = (await post(client, pem, body(inst, mode=protocol.MODE_PRESENCE, facts_digest="facts-2"))).json()
    assert a["next_in"] == a["config"]["presence_interval"]


async def test_presence_refuses_commands_but_licenses(session, agent):
    from fastapi import HTTPException
    inst, _, _ = agent
    st = registry.state(inst.id)
    st.mode = protocol.MODE_PRESENCE
    with pytest.raises(HTTPException) as e:
        dispatcher.check_capability(inst.id, protocol.CMD_BACKUP_RUN)
    assert e.value.status_code == 409
    dispatcher.check_capability(inst.id, protocol.CMD_LICENSE_INSTALL)
    # From the stored mode too (no report since the manager started)
    registry.forget(inst.id)
    row = await _instance(session, inst.id)
    row.link_mode = protocol.MODE_PRESENCE
    with pytest.raises(HTTPException):
        dispatcher.check_capability(row, protocol.CMD_OS_REBOOT)
    dispatcher.check_capability(row, protocol.CMD_MANAGER_RELOCATE)


async def test_back_to_managed_wants_the_facts(client, session, agent):
    inst, pem, _ = agent
    await post(client, pem, body(inst, mode=protocol.MODE_PRESENCE, capabilities=CAPS, features=FEATURES,
                                 facts=FACTS))
    a = (await post(client, pem, body(inst, facts_digest="facts-1"))).json()
    assert a["want"].get(protocol.WANT_FACTS) is True
    assert (await _instance(session, inst.id)).link_mode == protocol.MODE_MANAGED


async def test_unenroll_keeping_the_repository(client, session, agent):
    from manager.agents.auth import authenticate
    from manager.models import AgentCertificate, License
    from dbhelpers import new_csr
    inst, pem, row = agent
    session.add(License(instance_id=inst.id, feature="x"))
    await session.commit()
    headers = {**cert_headers(pem), "content-type": "application/json"}
    r = await client.post("/agent/unenroll", content=json.dumps({"keep_repo": True, "csr": new_csr()}),
                          headers=headers)
    assert r.status_code == 200, r.text
    repo_pem = r.json()["cert_pem"]
    got = await _instance(session, inst.id)
    assert got.status == "disconnected" and got.left_at is not None
    assert (await fresh(session, AgentCertificate, row.id)).revoked
    lic = (await session.execute(select(License).where(License.instance_id == inst.id))).scalar_one()
    assert lic.active is False and lic.revoked_at is not None
    # The repository certificate opens nothing under /agent/
    r = await post(client, repo_pem, body(inst))
    assert r.status_code == 403 and r.json()["code"] == protocol.REFUSED_REVOKED
    stored = (await session.execute(select(AgentCertificate).where(
        AgentCertificate.instance_id == inst.id, AgentCertificate.revoked == False))).scalar_one()  # noqa: E712
    assert stored.scope == protocol.CERT_SCOPE_REPO
    from starlette.requests import Request
    req = Request({"type": "http", "method": "GET", "path": "/repo/index.json",
                   "headers": [(k.encode(), v.encode()) for k, v in cert_headers(repo_pem).items()]})
    found = await authenticate(session, req, scopes=(protocol.CERT_SCOPE_REPO,))
    assert found is not None and found[0].id == inst.id


async def test_unenroll_without_body_decommissions(client, session, agent):
    inst, pem, _ = agent
    r = await client.post("/agent/unenroll", headers=cert_headers(pem))
    assert r.status_code == 200 and r.json() == {}
    assert (await _instance(session, inst.id)).status == "decommissioned"


async def test_rings_and_hold_in_the_answer(client, session, agent):
    """answer.updates: the ring (0 with the canary label) and the releases on
    hold; state.autoupdate kept on the instance."""
    from datetime import datetime, timedelta
    from manager.agents import report
    from manager.models import Release
    inst, pem, _ = agent
    report.invalidate_config()
    a = (await post(client, pem, body(inst))).json()
    assert a["updates"]["ring"] == protocol.update_ring(inst.id, 4) and a["updates"]["ring"] > 0

    row = await _instance(session, inst.id)
    row.labels_json = json.dumps({"canary": "si"})
    session.add(row)
    now = datetime.utcnow()
    session.add(Release(id="9.1.0+held", version="9.1.0", build="held", sha256="0" * 64,
                        hold_until=now + timedelta(days=2), hold_by="ann"))
    session.add(Release(id="9.0.0+over", version="9.0.0", build="over", sha256="0" * 64,
                        hold_until=now - timedelta(minutes=1)))
    await session.commit()
    report.invalidate_config()
    planned = {"release_id": "9.1.0+held", "reason": "security", "at": "2026-12-14T03:12:00+00:00"}
    a = (await post(client, pem, body(inst, state={"autoupdate": {"planned": planned, "last": None}}))).json()
    assert a["updates"] == {"ring": 0, "hold": ["9.1.0+held"]}
    row = await _instance(session, inst.id)
    assert json.loads(row.autoupdate_json) == {"planned": planned, "last": None}
    for rid in ("9.1.0+held", "9.0.0+over"):
        await session.delete(await session.get(Release, rid))
    await session.commit()
    report.invalidate_config()


async def test_failures_in_the_first_rings_hold_the_release(client, session, agent):
    """A canary whose automatic update rolled back holds the release
    (hold_by auto, once): the next answers carry it in updates.hold."""
    from manager.agents import report
    from manager.models import Release
    inst, pem, _ = agent
    row = await _instance(session, inst.id)
    row.labels_json = json.dumps({"canary": "1"})
    session.add(row)
    session.add(Release(id="9.2.0+bad", version="9.2.0", build="bad", sha256="0" * 64))
    await session.commit()
    report.invalidate_config()
    last = {"release_id": "9.2.0+bad", "reason": "security", "at": 1765000000, "result": "started"}
    await post(client, pem, body(inst, state={"autoupdate": {"planned": None, "last": last}}))
    assert (await session.get(Release, "9.2.0+bad")).hold_until is None

    last = {**last, "result": "rolled_back"}
    await post(client, pem, body(inst, state={"autoupdate": {"planned": None, "last": last}}))
    session.expire_all()
    rel = await session.get(Release, "9.2.0+bad")
    assert rel.hold_by == "auto" and rel.hold_until is not None and rel.auto_hold_at is not None
    a = (await post(client, pem, body(inst, state={"autoupdate": {"planned": None, "last": last}}))).json()
    assert a["updates"]["hold"] == ["9.2.0+bad"]

    # resumed by an operator: not held again
    rel.hold_until, rel.hold_by = None, ""
    session.add(rel)
    await session.commit()
    last = {**last, "at": 1765000100, "result": "failed"}
    await post(client, pem, body(inst, state={"autoupdate": {"planned": None, "last": last}}))
    session.expire_all()
    assert (await session.get(Release, "9.2.0+bad")).hold_until is None
    await session.delete(await session.get(Release, "9.2.0+bad"))
    row = await _instance(session, inst.id)
    row.labels_json = "{}"
    session.add(row)
    await session.commit()
    report.invalidate_config()
