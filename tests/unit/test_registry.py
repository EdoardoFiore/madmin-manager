"""The in-memory registry (agents/registry.py): online = reports arriving or
a session open, never a stored flag; the newest session wins; a result
resolves only the waiter of the instance it was sent to."""
import asyncio
import time

import pytest
from fastapi import HTTPException

from manager.agents import dispatcher, protocol
from manager.agents.registry import ONLINE_MARGIN, AgentSession, AgentState, Registry


class FakeWS:
    def __init__(self):
        self.closed = None

    async def close(self, code=1000, reason=""):
        self.closed = (code, reason)


def test_state_offline_before_a_report():
    st = AgentState(instance_id="i")
    assert not st.reporting() and not st.online()


def test_state_online_within_three_intervals():
    st = AgentState(instance_id="i", next_in=60)
    now = time.monotonic()
    st.last_report = now - (3 * 60 + ONLINE_MARGIN - 1)
    assert st.online(now)
    st.last_report = now - (3 * 60 + ONLINE_MARGIN + 1)
    assert not st.online(now)


def test_short_next_in_goes_offline_sooner():
    st = AgentState(instance_id="i", next_in=10)
    now = time.monotonic()
    st.last_report = now - 50
    assert not st.online(now)


def test_session_keeps_an_instance_online():
    st = AgentState(instance_id="i")
    st.session = AgentSession(instance_id="i", ws=FakeWS(), source_ip="192.0.2.1")
    assert st.online() and not st.reporting()


def test_supports_versions():
    st = AgentState(instance_id="i", capabilities={"agent.ping": 2})
    assert st.supports("agent.ping") and st.supports("agent.ping", 2)
    assert not st.supports("agent.ping", 3) and not st.supports("backup.run")


def test_get_only_when_online():
    reg = Registry()
    st = reg.state("i")
    assert reg.get("i") is None and reg.known("i") is st
    st.last_report = time.monotonic()
    assert reg.get("i") is st and reg.is_online("i") and reg.online_ids() == {"i"}


def test_watch_and_want_only_for_known_instances():
    reg = Registry()
    reg.watch("nobody")
    reg.want("nobody", protocol.WANT_FACTS)
    assert reg.known("nobody") is None
    st = reg.state("i")
    reg.watch("i")
    reg.want("i", protocol.WANT_STATS_DETAIL, {"hours": 2})
    assert st.watched_until > time.monotonic()
    assert st.want == {protocol.WANT_STATS_DETAIL: {"hours": 2}}


def test_want_session_creates_the_state_and_only_extends():
    reg = Registry()
    reg.want_session("i", 100)
    until = reg.known("i").session_wanted_until
    assert until > time.monotonic() + 90
    reg.want_session("i", 5)
    assert reg.known("i").session_wanted_until == until


async def test_newest_session_wins():
    reg = Registry()
    old = AgentSession(instance_id="i", ws=FakeWS(), source_ip="a")
    new = AgentSession(instance_id="i", ws=FakeWS(), source_ip="b")
    await reg.register_session(old)
    await reg.register_session(new)
    assert reg.session("i") is new
    assert old.ws.closed[0] == protocol.CLOSE_SUPERSEDED
    assert new.ws.closed is None
    # The old session ending later does not unregister the new one
    reg.unregister_session(old)
    assert reg.session("i") is new
    reg.unregister_session(new)
    assert reg.session("i") is None


async def test_wait_session_asks_for_one_and_times_out():
    reg = Registry()
    assert await reg.wait_session("i", 0.05) is None
    assert reg.known("i").session_wanted_until > time.monotonic()


async def test_wait_session_returns_when_it_registers():
    reg = Registry()
    sess = AgentSession(instance_id="i", ws=FakeWS(), source_ip="a")

    async def later():
        await asyncio.sleep(0.05)
        await reg.register_session(sess)

    task = asyncio.create_task(later())
    assert await reg.wait_session("i", 2) is sess
    await task


async def test_disconnect_forgets_and_closes():
    reg = Registry()
    sess = AgentSession(instance_id="i", ws=FakeWS(), source_ip="a")
    await reg.register_session(sess)
    reg.state("i").capabilities = {"agent.ping": 1}
    await reg.disconnect("i", protocol.CLOSE_REVOKED, "revoked")
    assert reg.known("i") is None
    assert sess.ws.closed == (protocol.CLOSE_REVOKED, "revoked")


async def test_result_resolves_only_its_instance():
    reg = Registry()
    fut = reg.waiter("i", "cmd-1")
    reg.resolve("other", "cmd-1", {"ok": True})
    assert not fut.done()
    assert reg.has_waiters("i") and not reg.has_waiters("other")
    reg.resolve("i", "cmd-1", {"ok": True})
    assert (await fut) == {"ok": True}
    assert not reg.has_waiters("i")


async def test_a_waiter_given_up_is_forgotten():
    reg = Registry()
    fut = reg.waiter("i", "cmd-1")
    with pytest.raises(asyncio.TimeoutError):
        await asyncio.wait_for(fut, 0.01)
    await asyncio.sleep(0.01)   # the done callbacks run
    assert not reg.has_waiters("i")


def test_session_outbox_full_drops():
    sess = AgentSession(instance_id="i", ws=FakeWS(), source_ip="a", outbox=asyncio.Queue(maxsize=1))
    assert sess.send("one") is True
    assert sess.send("two") is False


# --- dispatcher, without the database ---

def test_check_capability_refuses_what_the_agent_does_not_advertise(monkeypatch):
    reg = Registry()
    monkeypatch.setattr(dispatcher, "registry", reg)
    dispatcher.check_capability("i", protocol.CMD_BACKUP_RUN)   # unknown instance: allowed
    reg.state("i")
    dispatcher.check_capability("i", protocol.CMD_BACKUP_RUN)   # no capabilities yet: allowed
    reg.state("i").capabilities = {protocol.CMD_PING: 1, protocol.CMD_BACKUP_RUN: 1}
    dispatcher.check_capability("i", protocol.CMD_BACKUP_RUN)
    with pytest.raises(HTTPException) as e:
        dispatcher.check_capability("i", protocol.CMD_BACKUP_RUN, 2)
    assert e.value.status_code == 409
    with pytest.raises(HTTPException) as e:
        dispatcher.check_capability("i", protocol.CMD_UPDATE)
    assert e.value.status_code == 409


def test_redact_removes_support_tickets():
    out = dispatcher._redact(protocol.CMD_SUPPORT_UI_OPEN, {"ticket": "secret", "username": "support-x"})
    assert out == {"ticket": "***", "username": "support-x"}
    assert dispatcher._redact(protocol.CMD_PING, {"ticket": "kept"}) == {"ticket": "kept"}


def test_payload_and_frame():
    from datetime import datetime
    exp = datetime(2030, 1, 1, 0, 0, 0)   # naive UTC, as stored
    payload = dispatcher._payload("cmd-1", protocol.CMD_PING, {}, "op", exp, 30)
    assert payload == {"id": "cmd-1", "name": protocol.CMD_PING, "args": {}, "operator": "op",
                       "exp": 1893456000, "timeout": 30}
    assert "timeout" not in dispatcher._payload("c", protocol.CMD_PING, {}, "op", exp)
    msg = protocol.parse(dispatcher._frame("cmd-1", protocol.CMD_PING, {}, "op", exp))
    assert msg["id"] == "cmd-1" and msg["type"] == protocol.CMD and "id" not in msg["payload"]


def test_tls_group_from_nginx():
    from manager.agents.registry import tls_group, tls_pq
    assert tls_group("X25519MLKEM768") == "X25519MLKEM768"
    assert tls_group(" X25519 ") == "X25519"
    # Missing, nginx's "" or anything that is not a group name
    for raw in ("", None, "x" * 49, "X25519 <script>", "a\nb"):
        assert tls_group(raw) == ""
    for group in ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM768", "x25519mlkem768"):
        assert tls_pq(group)
    for group in ("X25519", "prime256v1", "secp384r1", "ffdhe2048", ""):
        assert not tls_pq(group)
