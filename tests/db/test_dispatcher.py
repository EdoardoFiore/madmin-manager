"""Command delivery (agents/dispatcher.py) with real rows: queued -> sent in
an answer -> running when the agent lists it -> done | failed. What the
next report neither lists as running nor answers is sent again; results
are stored once; credentials never reach the table."""
import json
from datetime import datetime, timedelta


from manager.agents import dispatcher, protocol
from manager.agents.registry import registry
from manager.models import Command

from dbhelpers import fresh, make_instance


async def _cmd(session, cmd_id):
    return await fresh(session, Command, cmd_id)


async def test_queue_deliver_run_finish(session):
    inst = await make_instance(session)
    cmd = await dispatcher.queue_command(session, inst.id, protocol.CMD_PING, {}, operator="op")
    assert cmd.status == "queued" and dispatcher.has_pending(inst.id)

    out = await dispatcher.deliver(session, inst.id, running=[], answered=[])
    await session.commit()
    assert [c["id"] for c in out] == [cmd.id]
    assert out[0]["name"] == protocol.CMD_PING and out[0]["operator"] == "op" and out[0]["exp"] > 0
    row = await _cmd(session, cmd.id)
    assert row.status == "sent" and row.sent_at is not None

    # The answer was lost: neither running nor answered in the next report
    out = await dispatcher.deliver(session, inst.id, running=[], answered=[])
    assert [c["id"] for c in out] == [cmd.id]

    # Running there: not sent again
    out = await dispatcher.deliver(session, inst.id, running=[cmd.id], answered=[])
    await session.commit()
    assert out == []
    row = await _cmd(session, cmd.id)
    assert row.status == "running" and row.started_at is not None

    # MADMIN restarted while it ran: no longer listed, sent again (the agent
    # answers from its persisted result or attaches to the job)
    out = await dispatcher.deliver(session, inst.id, running=[], answered=[])
    assert [c["id"] for c in out] == [cmd.id]

    await dispatcher.handle_result(inst.id, cmd.id, {"ok": True, "data": {"pong": 1}}, session)
    await session.commit()
    row = await _cmd(session, cmd.id)
    assert row.status == "done" and json.loads(row.result_json) == {"pong": 1} and row.finished_at

    # Nothing left: the instance leaves the pending set
    assert await dispatcher.deliver(session, inst.id, running=[], answered=[]) == []
    assert not dispatcher.has_pending(inst.id)


async def test_answered_in_this_report_is_not_sent_again(session):
    inst = await make_instance(session)
    cmd = await dispatcher.queue_command(session, inst.id, protocol.CMD_PING)
    assert await dispatcher.deliver(session, inst.id, running=[], answered=[cmd.id]) == []


async def test_repeated_result_is_ignored(session):
    inst = await make_instance(session)
    cmd = await dispatcher.queue_command(session, inst.id, protocol.CMD_PING)
    await dispatcher.handle_result(inst.id, cmd.id, {"ok": True, "data": {"first": True}})
    await dispatcher.handle_result(inst.id, cmd.id, protocol.error_result(protocol.ERR_FAILED, "late"))
    row = await _cmd(session, cmd.id)
    assert row.status == "done" and json.loads(row.result_json) == {"first": True}


async def test_failed_result_keeps_code_and_message(session):
    inst = await make_instance(session)
    cmd = await dispatcher.queue_command(session, inst.id, protocol.CMD_BACKUP_RUN)
    await dispatcher.handle_result(inst.id, cmd.id, protocol.error_result(protocol.ERR_BUSY, "already running"))
    row = await _cmd(session, cmd.id)
    assert (row.status, row.error_code, row.error) == ("failed", protocol.ERR_BUSY, "already running")


async def test_result_from_another_instance_is_ignored(session):
    a, b = await make_instance(session), await make_instance(session)
    cmd = await dispatcher.queue_command(session, a.id, protocol.CMD_PING)
    await dispatcher.handle_result(b.id, cmd.id, {"ok": True, "data": {}})
    await dispatcher.handle_progress(b.id, cmd.id, {"state": "x"})
    row = await _cmd(session, cmd.id)
    assert row.status == "queued" and row.progress_json is None


async def test_ticket_is_redacted_before_storage(session):
    inst = await make_instance(session)
    cmd = await dispatcher.queue_command(session, inst.id, protocol.CMD_SUPPORT_UI_OPEN, {"username": "s"})
    await dispatcher.handle_result(inst.id, cmd.id, {"ok": True, "data": {"ticket": "s3cr3t-login-link", "username": "s"}})
    row = await _cmd(session, cmd.id)
    assert "s3cr3t" not in row.result_json and json.loads(row.result_json)["ticket"] == "***"


async def test_progress_marks_running_and_keeps_known_fields(session):
    inst = await make_instance(session)
    cmd = await dispatcher.queue_command(session, inst.id, protocol.CMD_OS_UPGRADE, {"scope": "security"})
    await dispatcher.handle_progress(inst.id, cmd.id, {"state": "apt", "percent": 40, "message": "m",
                                                       "html": "<b>x</b>"})
    row = await _cmd(session, cmd.id)
    assert row.status == "running" and row.started_at
    assert json.loads(row.progress_json) == {"state": "apt", "percent": 40, "message": "m"}


async def test_expired_is_not_delivered(session):
    inst = await make_instance(session)
    cmd = Command(instance_id=inst.id, name=protocol.CMD_PING, expires_at=datetime.utcnow() - timedelta(seconds=1))
    session.add(cmd)
    await session.commit()
    dispatcher._pending.add(inst.id)
    assert await dispatcher.deliver(session, inst.id, running=[], answered=[]) == []


async def test_unsupported_waits_for_a_newer_agent(session):
    inst = await make_instance(session)
    registry.state(inst.id).capabilities = {protocol.CMD_PING: 1}
    try:
        cmd = await dispatcher.queue_command(session, inst.id, protocol.CMD_UPDATE, {"release_id": "x"})
        assert await dispatcher.deliver(session, inst.id, running=[], answered=[]) == []
        assert (await _cmd(session, cmd.id)).status == "queued"
    finally:
        registry.forget(inst.id)


async def test_session_commands_are_not_delivered_by_reports(session):
    inst = await make_instance(session)
    cmd = await dispatcher.queue_command(session, inst.id, protocol.CMD_PING)
    dispatcher._session_cmds.add(cmd.id)
    try:
        assert await dispatcher.deliver(session, inst.id, running=[], answered=[]) == []
    finally:
        dispatcher._session_cmds.discard(cmd.id)


async def test_load_pending_after_a_restart(session):
    inst = await make_instance(session)
    await dispatcher.queue_command(session, inst.id, protocol.CMD_PING)
    dispatcher._pending.discard(inst.id)
    await dispatcher.load_pending()
    assert dispatcher.has_pending(inst.id)


async def test_license_token_not_listed_in_clear(session):
    """The commands API hides license tokens (instances/router.commands)."""
    from manager.instances.router import commands
    from core.auth.models import User
    inst = await make_instance(session)
    await dispatcher.queue_command(session, inst.id, protocol.CMD_LICENSE_INSTALL, {"token": "signed.token"})
    su = User(username="su", hashed_password="x", role="superuser", access="rw")
    out = await commands(inst.id, limit=10, session=session, user=su)
    assert out[0]["args"] == {"token": "***"}


async def test_leaving_fails_the_commands_still_waiting(session):
    from manager.instances.service import revoke_instance
    from manager.models import License
    inst = await make_instance(session)
    session.add(License(instance_id=inst.id, feature="x"))
    await session.commit()
    cmd = await dispatcher.queue_command(session, inst.id, protocol.CMD_LICENSE_INSTALL, {"token": "t" * 20})
    await revoke_instance(session, inst, by="instance", status="decommissioned")
    got = await fresh(session, Command, cmd.id)
    assert got.status == "failed" and got.error_code == protocol.ERR_PRECONDITION
    # Enrolled again, it gets nothing from before
    assert await dispatcher.deliver(session, inst.id, [], []) == []


async def test_license_no_longer_active_is_revoked_there(session):
    from sqlmodel import select
    from manager.agents.reconcile import reconcile
    from manager.models import License
    inst = await make_instance(session)
    old = License(instance_id=inst.id, feature="x", active=False, revoked_at=datetime.utcnow())
    session.add(old)
    await session.commit()
    await reconcile(inst.id, {"licenses": [old.id, "not-ours"]})
    rows = (await session.execute(select(Command).where(
        Command.instance_id == inst.id, Command.name == protocol.CMD_LICENSE_REVOKE))).scalars().all()
    assert [json.loads(r.args_json) for r in rows] == [{"license_id": old.id}]
    # Not twice while that one is on its way
    await reconcile(inst.id, {"licenses": [old.id]})
    rows = (await session.execute(select(Command).where(
        Command.instance_id == inst.id, Command.name == protocol.CMD_LICENSE_REVOKE))).scalars().all()
    assert len(rows) == 1
