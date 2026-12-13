"""The agent protocol through nginx (docs/PROTOCOL.md), with a fake agent:
enrollment pinned by the token, reports over mTLS, commands in the
answers, the session channel only when asked, the refusals."""
import asyncio
import ssl
import time

import pytest

from manager_client import FACTS, FakeAgent, api, enroll_agent, request, wait_for


def _instance(admin, agent):
    return api("GET", f"/api/instances/{agent.instance_id}", admin, expect=200)[1]


def _commands(admin, agent):
    return {c["id"]: c for c in api("GET", f"/api/instances/{agent.instance_id}/commands", admin, expect=200)[1]}


# --- enrollment ---

def test_enrolled_with_the_token_fields(admin, tree, agent):
    inst = _instance(admin, agent)
    assert inst["name"] == "fw-e2e" and inst["hostname"] == "fw-e2e"
    assert inst["group_id"] == tree["c1"]["id"] and inst["labels"] == {"env": "ci"}
    assert inst["online"] and inst["status"] == "active" and inst["protocol"] == 1
    assert inst["capabilities"] == FakeAgent.CAPS
    assert inst["madmin_version"] == "2.43.0" and inst["last_ip"] == "127.0.0.1"
    assert agent.enrollment["backup_passphrase"] and agent.enrollment["ssh_ca_pub"].startswith("ssh-ed25519 ")


def test_token_is_single_use(admin, agent, tmp_path):
    again = FakeAgent(agent.token, tmp_path, FACTS)
    status, out = again.enroll()
    assert status == 401, out


def test_wrong_secret_and_protocol(admin, tmp_path):
    _, tok = api("POST", "/api/enrollment/tokens", admin, {"description": "e2e wrong"}, expect=201)
    a = FakeAgent(tok["token"], tmp_path, FACTS)
    assert a.enroll(secret="not-the-secret")[0] == 401
    assert a.enroll(protocol=2)[0] == 400
    # still usable with the right secret: failures do not consume it
    assert a.enroll()[0] == 200


def test_ca_pinning_refuses_another_ca(admin, tmp_path):
    import base64
    import json
    _, tok = api("POST", "/api/enrollment/tokens", admin, {"description": "e2e pin"}, expect=201)
    body = json.loads(base64.urlsafe_b64decode(tok["token"][6:] + "=" * (-len(tok["token"][6:]) % 4)))
    body["f"] = "0" * 64
    forged = "MMGR1-" + base64.urlsafe_b64encode(json.dumps(body).encode()).rstrip(b"=").decode()
    with pytest.raises(AssertionError, match="fingerprint"):
        FakeAgent(forged, tmp_path, FACTS)


# --- reports ---

def test_quiet_report(agent):
    status, out, _ = agent.report()
    assert status == 200, out
    assert out["v"] == 1 and out["revision"] == 1 and "want" not in out and out["commands"] == []
    assert 5 <= out["next_in"] <= 600
    assert set(out["config"]) >= {"report_interval", "facts_interval", "backoff_max"}


def test_tls_group_of_the_channel(admin, agent):
    # nginx passes the negotiated group ($ssl_curve): hybrid post-quantum
    # where the runner's OpenSSL (shared with nginx) is 3.5+ (Ubuntu 26.04)
    assert agent.report()[0] == 200
    tls = _instance(admin, agent)["tls"]
    assert tls and tls["group"], tls
    assert tls["pq"] == (ssl.OPENSSL_VERSION_INFO >= (3, 5)), (ssl.OPENSSL_VERSION, tls)


def test_changed_facts_are_wanted(agent):
    agent.facts = dict(agent.facts, kernel="6.17.0-6-generic")
    status, out, _ = agent.report()
    assert out["want"] == {"facts": True} and out["next_in"] == 5
    status, out, _ = agent.report(facts=agent.facts)
    assert "want" not in out


def test_page_open_makes_reports_faster(admin, agent):
    _instance(admin, agent)                     # GET of the detail: watched
    assert agent.report()[1]["next_in"] == 10


def test_refresh_asks_for_the_facts(admin, agent):
    status, out = api("POST", f"/api/instances/{agent.instance_id}/refresh", admin, expect=200)
    assert out["requested"] is True
    assert agent.report()[1]["want"] == {"facts": True}
    agent.report(facts=agent.facts)


def test_stats_history_and_detail(admin, agent):
    t = [f"2026-12-12T{h:02d}:00:00Z" for h in range(10, 14)]
    hist = {"hours": 24, "system": {"t": t, "cpu": [1, 2, 3, 4], "ram": [5, 6, 7, 8], "disk": [40] * 4,
                                    "ram_total": 4096, "disk_total": 50000},
            "network": {"eth0": {"t": t, "rx": [1, 2, 3, 4], "tx": [4, 3, 2, 1]}}}
    agent.report(stats_history=hist)
    status, out = api("GET", f"/api/instances/{agent.instance_id}/stats?hours=2", admin, expect=200)
    # the detail is asked for; meanwhile the coarse history (or pending)
    assert out.get("coarse") or out.get("reason") == "pending"
    want = agent.report()[1]["want"]
    assert want == {"stats_detail": {"hours": 2}}
    detail = dict(hist, hours=2)
    agent.report(stats_detail=detail)
    status, out = api("GET", f"/api/instances/{agent.instance_id}/stats?hours=2", admin, expect=200)
    assert out["available"] and not out.get("coarse") and out["system"]["cpu"] == [1, 2, 3, 4]


def test_command_round_trip(admin, agent):
    status, out = api("POST", f"/api/instances/{agent.instance_id}/backups", admin, expect=202)
    cmd_id = out["command_id"]
    status, ans, _ = agent.report()
    sent = [c for c in ans["commands"] if c["id"] == cmd_id]
    assert sent and sent[0]["name"] == "backup.run" and sent[0]["exp"] > time.time()
    assert ans["next_in"] == 10
    assert _commands(admin, agent)[cmd_id]["status"] == "sent"

    # The answer was "lost": the next report neither runs nor answers it -> sent again
    status, ans, _ = agent.report()
    assert cmd_id in [c["id"] for c in ans["commands"]]

    agent.running = [cmd_id]
    status, ans, _ = agent.report(progress=[{"id": cmd_id, "progress": {"state": "upload", "percent": 10}}])
    assert cmd_id not in [c["id"] for c in ans["commands"]]
    assert _commands(admin, agent)[cmd_id]["status"] == "running"

    agent.running = []
    agent.answer(cmd_id, {"ok": True, "data": {"backup_id": None}})
    status, ans, _ = agent.report()
    assert cmd_id in ans["ack"]["results"] and agent.results == []
    assert _commands(admin, agent)[cmd_id]["status"] == "done"


def test_unadvertised_command_is_refused(admin, agent):
    status, out = api("POST", f"/api/instances/{agent.instance_id}/os/upgrade", admin, {"scope": "security"})
    assert status == 409, out


def test_scope_of_the_instance(tree, agent):
    t = tree["tokens"]
    path = f"/api/instances/{agent.instance_id}"
    assert api("GET", path, t["partner"])[0] == 200          # its customer's instance
    assert api("GET", path, t["cust_a"])[0] == 200           # its own
    assert api("GET", path, t["cust_b_rw"])[0] == 404        # a sibling customer: as if missing
    assert api("GET", path, t["other"])[0] == 404
    ids = lambda tok: {i["id"] for i in api("GET", "/api/instances", tok, expect=200)[1]}  # noqa: E731
    assert agent.instance_id in ids(t["partner"]) and agent.instance_id not in ids(t["other"])
    # read-only customer: no commands; partner rw: yes; out of scope: 404
    assert api("POST", f"{path}/backups", t["cust_a"])[0] == 403
    assert api("POST", f"{path}/backups", t["other"])[0] == 404
    status, out = api("POST", f"{path}/backups", t["partner"], expect=202)
    agent.report()     # delivered
    agent.answer(out["command_id"], {"ok": True, "data": {}})
    agent.report()
    # manager operations stay with superusers
    assert api("POST", f"{path}/revoke", t["partner"])[0] == 403
    assert api("POST", f"{path}/support/prepare", t["partner"])[0] == 403


def test_partner_cannot_change_the_external_ref(tree, agent):
    status, out = api("PATCH", f"/api/instances/{agent.instance_id}", tree["tokens"]["partner"],
                      {"external_ref": "STOLEN"})
    assert status == 403, out


# --- session channel ---

async def test_session_only_when_asked(admin, agent):
    assert "open_session" not in agent.report()[1]
    api("POST", f"/api/instances/{agent.instance_id}/support/prepare", admin, expect=200)
    status, ans, _ = agent.report()
    assert ans.get("open_session") is True and ans["next_in"] == 10

    ws = await agent.open_session()
    try:
        # registered right after the handshake
        wait_for(lambda: api("POST", f"/api/instances/{agent.instance_id}/support/prepare", admin,
                             expect=200)[1]["session"], 10, 0.5, "session registered")
        assert "open_session" not in agent.report()[1]      # already open

        # Newest session wins: the first one is closed with 4409
        ws2 = await agent.open_session()
        await asyncio.wait_for(ws.wait_closed(), 15)
        assert ws.close_code == 4409
        await ws2.close()
    finally:
        await ws.close()


async def test_session_refused_without_a_certificate(agent):
    import ssl
    from websockets.asyncio.client import connect
    from websockets.exceptions import InvalidStatus
    ctx = ssl.create_default_context(cafile=str(agent.ca_path))
    with pytest.raises(InvalidStatus) as e:
        await connect(agent.session_url(), ssl=ctx, open_timeout=15)
    assert e.value.response.status_code == 403


async def test_unused_session_is_closed_by_the_manager(admin, agent):
    """No socket stays open: once nothing needs it (support asked 180 s ago,
    idle 60 s) the sweeper closes it with 4000."""
    api("POST", f"/api/instances/{agent.instance_id}/support/prepare", admin, expect=200)
    agent.report()
    ws = await agent.open_session()
    try:
        await asyncio.wait_for(ws.wait_closed(), 330)
        assert ws.close_code == 4000
    finally:
        await ws.close()


# --- support: the customer's consent ---

def _requests(admin, agent):
    return {r["id"]: r for r in api("GET", f"/api/instances/{agent.instance_id}/support/requests", admin,
                                    expect=200)[1]}


def test_support_refused_without_consent(admin, agent):
    agent.report()
    assert _instance(admin, agent)["support"]["allowed"] == {"ui": None, "ssh": None}
    status, out = api("POST", f"/api/instances/{agent.instance_id}/support/ui", admin,
                      {"minutes": 30, "reason": "e2e no consent", "totp": "000000"})
    # refused before the 2FA code is checked (no code spent, no failed attempt)
    assert status == 409 and "non consentita" in out["detail"], out
    assert not [s for s in api("GET", f"/api/instances/{agent.instance_id}/support", admin, expect=200)[1]
                if s["status"] == "open"]


def test_support_request_rejected_then_allowed(admin, agent):
    path = f"/api/instances/{agent.instance_id}/support/requests"
    _, req = api("POST", path, admin, {"kinds": ["ui"], "reason": "e2e request"}, expect=201)
    assert req["status"] == "open" and req["kinds"] == ["ui"]
    assert api("POST", path, admin, {"kinds": ["ssh"], "reason": "e2e second"})[0] == 409   # one open
    assert api("POST", path, admin, {"kinds": ["rdp"], "reason": "e2e bad kind"})[0] == 422

    _, ans, _ = agent.report()
    sent = ans["support_request"]
    assert sent["id"] == req["id"] and sent["kinds"] == ["ui"] and sent["operator"]
    assert sent["expires_at"] > time.time() and ans["next_in"] <= 10
    assert _instance(admin, agent)["support"]["request"]["id"] == req["id"]

    # refused on the instance: listed in state.support.rejected
    agent.support["rejected"] = [req["id"]]
    _, ans, _ = agent.report()
    assert _requests(admin, agent)[req["id"]]["status"] == "rejected"
    assert "support_request" not in agent.report()[1]

    # a new request answered by a consent
    _, req2 = api("POST", path, admin, {"kinds": ["ui", "ssh"], "reason": "e2e again"}, expect=201)
    assert agent.report()[1]["support_request"]["id"] == req2["id"]
    until = int(time.time()) + 3600
    agent.support["consent"] = {"ui": True, "ssh": False, "until": until, "request_id": req2["id"],
                                "reason": "e2e again"}
    agent.report()
    assert _requests(admin, agent)[req2["id"]]["status"] == "allowed"
    support = _instance(admin, agent)["support"]
    assert support["allowed"] == {"ui": until, "ssh": None} and support["reason"] == "e2e again"

    # standing: always allowed, but no reason: the operator gives one
    agent.support["standing"] = {"ui": False, "ssh": True}
    agent.report()
    assert _instance(admin, agent)["support"]["allowed"]["ssh"] == "standing"
    agent.support.update(consent=None, standing={"ui": True, "ssh": True})
    agent.report()
    status, out = api("POST", f"/api/instances/{agent.instance_id}/support/ui", admin,
                      {"minutes": 30, "totp": "000000"})
    assert status == 422 and "motivo" in str(out), out      # before the 2FA code

    # withdrawn
    agent.support.update(consent=None, standing={"ui": False, "ssh": False})
    agent.report()
    assert _instance(admin, agent)["support"]["allowed"] == {"ui": None, "ssh": None}


def test_support_request_cancelled(admin, agent):
    _, req = api("POST", f"/api/instances/{agent.instance_id}/support/requests", admin,
                 {"kinds": ["ssh"], "reason": "e2e cancel"}, expect=201)
    assert agent.report()[1]["support_request"]["id"] == req["id"]
    assert api("POST", f"/api/support/requests/{req['id']}/cancel", admin, expect=200)[1]["status"] == "cancelled"
    assert api("POST", f"/api/support/requests/{req['id']}/cancel", admin)[0] == 409
    assert "support_request" not in agent.report()[1]
    assert req["id"] not in {r["id"] for r in api("GET", "/api/support/requests?status=open", admin, expect=200)[1]}


def test_support_request_only_for_superusers(tree, agent):
    path = f"/api/instances/{agent.instance_id}/support/requests"
    assert api("POST", path, tree["tokens"]["partner"], {"kinds": ["ui"], "reason": "e2e partner"})[0] == 403
    assert api("POST", "/api/support/requests/x/cancel", tree["tokens"]["partner"])[0] == 403


# --- suspension, rate limit, revocation (a second instance: its own rate bucket) ---

@pytest.fixture(scope="module")
def second(admin, tree, tmp_path_factory):
    return enroll_agent(admin, tmp_path_factory, "fw-e2e-2", tree["c2"]["id"])


def test_suspended_keeps_everything(admin, second):
    api("POST", f"/api/instances/{second.instance_id}/suspend", admin, expect=200)
    status, out, _ = second.report()
    assert status == 403 and out["code"] == "suspended"
    api("POST", f"/api/instances/{second.instance_id}/resume", admin, expect=200)
    assert second.report()[0] == 200


def test_reports_are_rate_limited_per_certificate(agent, second):
    time.sleep(25)                              # the bucket refills (30 per minute)
    statuses = [second.report(wait_429=False)[0] for _ in range(16)]
    assert 429 in statuses and statuses[0] == 200, statuses
    # another instance is not affected
    assert agent.report(wait_429=False)[0] == 200


def test_wrong_instance_id_in_the_body(second):
    time.sleep(25)
    status, out, _ = second.report(instance_id=None)
    assert status == 400 and out["code"] == "protocol"


def test_revoked_stops_the_agent(admin, second):
    time.sleep(5)
    api("POST", f"/api/instances/{second.instance_id}/revoke", admin, expect=200)
    status, out, _ = second.report()
    assert status == 403 and out["code"] == "revoked"
    inst = api("GET", f"/api/instances/{second.instance_id}", admin, expect=200)[1]
    assert inst["status"] == "revoked" and not inst["online"]


def test_dashboard_counts(admin, agent):
    assert agent.report()[0] == 200
    status, out = api("GET", "/api/dashboard", admin, expect=200)
    assert out["online"] >= 1 and out["revoked"] >= 1


# --- link modes ---

@pytest.fixture(scope="module")
def presence(admin, tmp_path_factory):
    return enroll_agent(admin, tmp_path_factory, "fw-e2e-presence")


def test_presence_only(admin, presence):
    status, out, _ = presence.report(lists=True, mode="presence")
    assert status == 200, out
    assert "open_session" not in out and "support_request" not in out
    inst = _instance(admin, presence)
    assert inst["link_mode"] == "presence" and inst["madmin_version"] == FACTS["version"]
    assert set(inst["facts"]) <= {"hostname", "version", "build", "layout", "os", "os_id", "kernel"}
    assert inst["stats"] == {}
    # Only licenses (and relocation): the rest is refused before it is queued
    api("POST", f"/api/instances/{presence.instance_id}/backups", admin, {}, expect=409)
    api("POST", f"/api/instances/{presence.instance_id}/support/requests", admin,
        {"kinds": ["ui"], "reason": "e2e presence"}, expect=409)
    # Nothing to do: the next report after the presence interval
    status, out, _ = presence.report(mode="presence")
    assert out["next_in"] == out["config"]["presence_interval"]


def test_disconnect_keeping_the_repository(admin, presence):
    status, out, _ = presence.post("/agent/unenroll", {"keep_repo": True, "csr": presence.csr()})
    assert status == 200 and "BEGIN CERTIFICATE" in out["cert_pem"], out
    repo_pem = out["cert_pem"]
    inst = _instance(admin, presence)
    assert inst["status"] == "disconnected" and inst["left_at"]
    # The old certificate is revoked, the repository one opens nothing under /agent/
    status, out, _ = presence.report(mode="presence")
    assert status == 403 and out["code"] == "revoked"
    (presence.dir / "cert.pem").write_text(repo_pem)
    status, out, _ = presence.report(mode="presence")
    assert status == 403 and out["code"] == "revoked"
    status, _, _ = presence.post("/agent/renew", {"csr": presence.csr()})
    assert status == 403
    # The release repository is open to it (no index uploaded here: 404, not 403)
    status, _, _ = presence.get("/repo/index.json")
    assert status == 404
    status, out, _ = presence.post("/repo/renew", {"csr": presence.csr()})
    assert status == 200 and "BEGIN CERTIFICATE" in out["cert_pem"], out
    # never through the UI server
    status, _, _ = request("GET", "/repo/index.json", raw=True)
    assert status == 404
