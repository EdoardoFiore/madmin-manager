"""
Commands to instances.

Persistent commands (Command table) are delivered in the answer to a report:
queue_command only stores them. queued -> sent (in an answer) -> running (the
agent lists it in state.commands.running, or reports progress) -> done |
failed, or expired when not started before expires_at. A command that the
next report neither lists as running nor answers is sent again: the answer
that carried it was lost, or MADMIN restarted while it ran. The agent
deduplicates by id: it answers from its cache (persisted for the commands
that restart MADMIN), attaches to the job still running (os.upgrade), or
refuses a command past its exp. Results come in the reports until the
manager acknowledges them.

A presence-only instance (report.mode) runs only protocol.PRESENCE_COMMANDS:
the others are refused when queued (check_capability) and, if they were
queued before the instance changed mode, failed at its next report.

Interactive commands go on the session channel (WSS /agent/session), which
the instance opens when an answer asks for it:
- run_command: persistent, the caller waits for the result (support access);
- send_ephemeral: not stored, only makes sense now (tunnel.open).
"""
import asyncio
import json
import logging
import uuid
from datetime import datetime, timedelta, timezone
from typing import Iterable, List, Optional, Set

from fastapi import HTTPException
from sqlalchemy import update
from sqlmodel import select

from core.database import async_session_maker

from manager.models import Command
from . import protocol
from .registry import registry

logger = logging.getLogger(__name__)

# name -> async hook(instance_id, data) -> dict: called with the data of a
# successful result; what it returns is stored instead (large results such as
# inventory sections are kept by the hook, not in the command row)
RESULT_HOOKS: dict = {}

DEFAULT_TTL = timedelta(minutes=10)
EXPIRE_INTERVAL = 60
# A running command without its own timeout: the agent's limits are lower
RUNNING_LIMIT = 3600
RUNNING_MARGIN = 300
# How long run_command and send_ephemeral wait for the instance to open its
# session: up to one report interval (60 s by default) plus the opening
SESSION_WAIT = 75

# Instances with commands not finished yet: the only ones whose report looks
# at the Command table (filled at startup, then by queue_command)
_pending: Set[str] = set()
# Persistent commands sent on a session: their result comes on the session,
# the reports never send them again
_session_cmds: Set[str] = set()


def _payload(cmd_id: str, name: str, args: dict, operator: str, expires_at: datetime,
             timeout: Optional[int] = None) -> dict:
    payload = {
        "id": cmd_id,
        "name": name,
        "args": args,
        "operator": operator,
        "exp": int(expires_at.replace(tzinfo=timezone.utc).timestamp()),  # naive UTC in the DB
    }
    if timeout:
        payload["timeout"] = timeout
    return payload


def _frame(cmd_id: str, name: str, args: dict, operator: str, expires_at: datetime,
           timeout: Optional[int] = None) -> str:
    payload = _payload(cmd_id, name, args, operator, expires_at, timeout)
    del payload["id"]
    return protocol.frame(protocol.CMD, payload, cmd_id)


# HTTP status for a failed command, by protocol error code
_HTTP_STATUS = {
    protocol.ERR_UNSUPPORTED: 409,
    protocol.ERR_PRECONDITION: 409,
    protocol.ERR_BUSY: 409,
    protocol.ERR_EXPIRED: 504,
    protocol.ERR_TIMEOUT: 504,
}


def check_capability(instance, name: str, min_version: int = 1) -> None:
    """409 when the agent does not implement `name`, or implements an older
    version of it (an older MADMIN), as its last report said: better than a
    command that waits until it expires. Also when the instance is
    presence-only and `name` is not a presence command. instance: the row (its
    stored link mode is checked too) or its id."""
    if not isinstance(instance, str):
        check_mode(instance, name)
        instance = instance.id
    st = registry.known(instance)
    if st is not None and st.mode == protocol.MODE_PRESENCE and name not in protocol.PRESENCE_COMMANDS:
        raise HTTPException(409, "L'istanza è collegata in sola presenza: accetta solo le licenze")
    if st is not None and st.capabilities and not st.supports(name, min_version):
        raise HTTPException(409, f"L'istanza non supporta il comando {name} (aggiornare MADMIN)")


def check_mode(instance, name: str) -> None:
    """The same refusal from the stored link mode (the instance did not report
    since this manager started)."""
    if getattr(instance, "link_mode", protocol.MODE_MANAGED) == protocol.MODE_PRESENCE \
            and name not in protocol.PRESENCE_COMMANDS:
        raise HTTPException(409, "L'istanza è collegata in sola presenza: accetta solo le licenze")


async def load_pending() -> None:
    """At startup: the instances that have commands not finished yet."""
    async with async_session_maker() as session:
        rows = (await session.execute(select(Command.instance_id).where(
            Command.status.in_(("queued", "sent", "running"))).distinct())).all()
    _pending.update(r[0] for r in rows)


def has_pending(instance_id: str) -> bool:
    return instance_id in _pending


async def queue_command(session, instance_id: str, name: str, args: Optional[dict] = None,
                        operator: str = "", ttl: timedelta = DEFAULT_TTL,
                        timeout: Optional[int] = None) -> Command:
    """Stored, delivered with the answer to the instance's next report. ttl:
    how long the command may wait to be started; timeout: how long its
    execution may take (None = the agent's own limit)."""
    cmd = Command(
        instance_id=instance_id, name=name, args_json=json.dumps(args or {}),
        operator=operator[:100], expires_at=datetime.utcnow() + ttl, timeout=timeout,
    )
    session.add(cmd)
    await session.commit()
    _pending.add(instance_id)
    return cmd


async def deliver(session, instance_id: str, running: Iterable[str], answered: Iterable[str]) -> List[dict]:
    """The commands for the answer to a report, after its results were
    stored. running: what the agent says is running now; answered: the ids
    whose result this report carried."""
    if instance_id not in _pending:
        return []
    running, answered = set(running), set(answered)
    now = datetime.utcnow()
    rows = (await session.execute(
        select(Command).where(Command.instance_id == instance_id,
                              Command.status.in_(("queued", "sent", "running")))
        .order_by(Command.created_at)
    )).scalars().all()
    out = []
    for cmd in rows:
        if cmd.id in answered or cmd.id in _session_cmds:
            continue
        if cmd.id in running:
            if cmd.status != "running":
                cmd.status = "running"
                cmd.started_at = cmd.started_at or now
                session.add(cmd)
            continue
        if cmd.status != "running" and cmd.expires_at <= now:
            continue   # expire_task marks it
        st = registry.known(instance_id)
        if st is not None and st.mode == protocol.MODE_PRESENCE and cmd.name not in protocol.PRESENCE_COMMANDS:
            # Queued before the instance went presence-only: it would refuse it
            cmd.status = "failed"
            cmd.finished_at = now
            cmd.error_code = protocol.ERR_PRECONDITION
            cmd.error = "istanza collegata in sola presenza"
            session.add(cmd)
            continue
        if st is not None and st.capabilities and cmd.name not in st.capabilities:
            continue   # stays queued until it expires (an older MADMIN)
        # queued; sent and not received (the answer was lost); running and no
        # longer there (MADMIN restarted): sent now. A running one goes even
        # past its exp: the agent answers from its persisted result, or expired
        if cmd.status == "queued":
            cmd.status = "sent"
            cmd.sent_at = now
            session.add(cmd)
        out.append(_payload(cmd.id, cmd.name, json.loads(cmd.args_json), cmd.operator, cmd.expires_at,
                            cmd.timeout))
    if not rows:
        _pending.discard(instance_id)
    return out


async def run_command(session, instance_id: str, name: str, args: Optional[dict] = None,
                      operator: str = "", timeout: float = 30) -> dict:
    """Send a persistent command on the instance's session and wait for its
    result (the session is asked for and waited for first). Returns the
    result data; raises HTTPException on failure."""
    check_capability(instance_id, name)
    sess = await registry.wait_session(instance_id, SESSION_WAIT)
    if sess is None:
        raise HTTPException(409, "L'istanza non ha aperto la sessione col manager: è collegata?")
    cmd = Command(
        instance_id=instance_id, name=name, args_json=json.dumps(args or {}),
        operator=operator[:100], expires_at=datetime.utcnow() + timedelta(seconds=timeout + 30),
        timeout=int(timeout), status="sent", sent_at=datetime.utcnow(),
    )
    session.add(cmd)
    await session.commit()
    _session_cmds.add(cmd.id)
    fut = registry.waiter(instance_id, cmd.id)
    try:
        if not sess.send(_frame(cmd.id, name, args or {}, cmd.operator, cmd.expires_at, cmd.timeout)):
            registry.drop_waiter(instance_id, cmd.id)
            raise HTTPException(409, "Sessione dell'istanza non disponibile")
        try:
            result = await asyncio.wait_for(fut, timeout)
        except asyncio.TimeoutError:
            registry.drop_waiter(instance_id, cmd.id)
            raise HTTPException(504, "L'istanza non ha risposto in tempo")
    finally:
        _session_cmds.discard(cmd.id)
    if not result.get("ok"):
        code, message = protocol.error_parts(result)
        raise HTTPException(_HTTP_STATUS.get(code, 502), f"Comando fallito sull'istanza: {message or code}")
    return result.get("data") or {}


async def send_ephemeral(instance_id: str, name: str, args: dict, operator: str = "manager",
                         ttl: float = 20) -> asyncio.Future:
    """Not stored, on the session (waited for up to SESSION_WAIT). The future
    resolves with the cmd_result payload."""
    st = registry.known(instance_id)
    if st is not None and st.capabilities and name not in st.capabilities:
        raise ConnectionError("comando non supportato dall'istanza")
    sess = await registry.wait_session(instance_id, SESSION_WAIT)
    if sess is None:
        raise ConnectionError("l'istanza non ha aperto la sessione col manager")
    cmd_id = str(uuid.uuid4())
    fut = registry.waiter(instance_id, cmd_id)
    if not sess.send(_frame(cmd_id, name, args, operator, datetime.utcnow() + timedelta(seconds=ttl))):
        registry.drop_waiter(instance_id, cmd_id)
        raise ConnectionError("coda della sessione piena")
    return fut


async def handle_progress(instance_id: str, cmd_id: str, payload: dict, session=None) -> None:
    """The command started (running) and what it is doing."""
    if not isinstance(payload, dict):
        return
    async with _session_or(session) as s:
        cmd = (await s.execute(
            select(Command).where(Command.id == cmd_id, Command.instance_id == instance_id)
        )).scalar_one_or_none()
        if cmd is None or cmd.status not in ("queued", "sent", "running"):
            return  # ephemeral, not this instance's, or already finished
        cmd.status = "running"
        cmd.started_at = cmd.started_at or datetime.utcnow()
        keep = {k: payload[k] for k in ("state", "step", "percent", "message") if k in payload}
        cmd.progress_json = json.dumps(keep)[:1000]
        s.add(cmd)
        if session is None:
            await s.commit()


async def handle_result(instance_id: str, cmd_id: str, payload: dict, session=None) -> None:
    if not isinstance(payload, dict):
        return
    registry.resolve(instance_id, cmd_id, payload)
    ok = bool(payload.get("ok"))
    async with _session_or(session) as s:
        cmd = (await s.execute(
            select(Command).where(Command.id == cmd_id, Command.instance_id == instance_id)
        )).scalar_one_or_none()
        if cmd is None:
            return  # ephemeral, or not this instance's
        # A late result still closes the command, even after it expired
        if cmd.status in ("done", "failed"):
            return   # a repeated result
        cmd.status = "done" if ok else "failed"
        cmd.finished_at = datetime.utcnow()
        if ok:
            data = payload.get("data") or {}
            hook = RESULT_HOOKS.get(cmd.name)
            if hook is not None:
                try:
                    data = await hook(instance_id, data)
                except Exception as e:
                    logger.exception("Result hook of %s failed", cmd.name)
                    data = {"error": str(e)[:200]}
            cmd.result_json = json.dumps(_redact(cmd.name, data))[:100_000]
        else:
            code, message = protocol.error_parts(payload)
            cmd.error_code = code
            cmd.error = (message or code)[:1000]
        s.add(cmd)
        if session is None:
            await s.commit()


class _session_or:
    """The caller's session (the report commits once), or a new one."""

    def __init__(self, session):
        self.session = session
        self._own = None

    async def __aenter__(self):
        if self.session is not None:
            return self.session
        self._own = async_session_maker()
        return await self._own.__aenter__()

    async def __aexit__(self, *exc):
        if self._own is not None:
            return await self._own.__aexit__(*exc)
        return False


def _redact(name: str, data: dict) -> dict:
    """Credentials in results are returned to the operator who asked, never stored."""
    if name == protocol.CMD_SUPPORT_UI_OPEN and "ticket" in data:
        data = {**data, "ticket": "***"}
    return data


async def expire_task() -> None:
    while True:
        await asyncio.sleep(EXPIRE_INTERVAL)
        try:
            now = datetime.utcnow()
            async with async_session_maker() as session:
                await session.execute(
                    update(Command).where(
                        Command.status.in_(("queued", "sent")),
                        Command.expires_at <= now,
                    ).values(status="expired", finished_at=now)
                )
                running = (await session.execute(
                    select(Command).where(Command.status == "running")
                )).scalars().all()
                for cmd in running:
                    limit = (cmd.timeout or RUNNING_LIMIT) + RUNNING_MARGIN
                    if cmd.started_at and cmd.started_at + timedelta(seconds=limit) <= now:
                        cmd.status = "failed"
                        cmd.finished_at = now
                        cmd.error_code = protocol.ERR_TIMEOUT
                        cmd.error = f"nessun risultato entro {limit // 60} minuti dall'avvio"
                        session.add(cmd)
                await session.commit()
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("Command expiry error")
