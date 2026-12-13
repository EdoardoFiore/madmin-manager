"""
Reconciliation with the state an agent sends in every report (report.state),
run when that state changes (and every RECONCILE_EVERY): there are no events,
what must not drift is compared with the state.

- support: open sessions the instance no longer has are closed (expired);
  the open support request is closed when the customer allowed or refused it;
- licenses: an active license whose valid token the instance does not hold
  gets a fresh token, unless an install is on its way or just finished; a
  license the instance holds that is no longer active here is revoked there
  (an install delivered late, a revoke lost), unless a revoke is on its way.

Commands (state.commands.running) are followed by dispatcher.deliver at
every report. A section missing from the state means "unknown" (the agent
could not read it): nothing is done for it.

A report may have been built before a change the manager just made (a
support session opened, a license installed) and arrive after it: what is
younger than RECENT is left alone.
"""
import logging
from datetime import datetime, timedelta

from sqlalchemy import or_
from sqlmodel import select

from core.database import async_session_maker

from manager.models import Command, License, SupportSession
from . import protocol

logger = logging.getLogger(__name__)

RECENT = timedelta(seconds=120)


async def reconcile(instance_id: str, state) -> None:
    if not isinstance(state, dict):
        return
    if isinstance(state.get("support"), dict):
        await _support(instance_id, state["support"])
        from manager.support.service import request_answered
        await request_answered(instance_id, state["support"])
    if isinstance(state.get("licenses"), list):
        await _licenses(instance_id, {str(x) for x in state["licenses"][:1000]})


async def _support(instance_id: str, support: dict) -> None:
    from manager.support.service import close
    ui = support.get("ui") if isinstance(support.get("ui"), list) else None
    ssh = support.get("ssh") if isinstance(support.get("ssh"), dict) else None
    # An agent that reports consent: a kind it no longer allows is closed
    # here too (its tunnel), not only on the instance
    consent_aware = "consent" in support or "standing" in support
    allowed = {k: protocol.support_allowance(support, k) is not None for k in protocol.SUPPORT_KINDS}
    async with async_session_maker() as session:
        rows = (await session.execute(select(SupportSession).where(
            SupportSession.instance_id == instance_id, SupportSession.status == "open"
        ))).scalars().all()
        recent = datetime.utcnow() - RECENT
        for row in rows:
            if row.created_at > recent:
                continue
            gone = (row.kind == "ui" and ui is not None and row.username not in ui) or \
                   (row.kind == "ssh" and ssh is not None and not ssh.get("open")) or \
                   (consent_aware and not allowed.get(row.kind, False))
            if gone:
                logger.info("Instance %s: support session %s no longer open there", instance_id, row.id)
                await close(session, row, by="instance", status="expired")


async def _licenses(instance_id: str, installed: set) -> None:
    from manager.agents.dispatcher import queue_command
    from manager.licenses.service import issue_token
    now = datetime.utcnow()
    async with async_session_maker() as session:
        if installed:
            stale = (await session.execute(select(License.id).where(
                License.instance_id == instance_id, License.active == False,  # noqa: E712
                License.id.in_(list(installed)),
            ))).scalars().all()
            if stale:
                revoking = (await session.execute(select(Command.args_json).where(
                    Command.instance_id == instance_id, Command.name == protocol.CMD_LICENSE_REVOKE,
                    or_(Command.status.in_(("queued", "sent", "running")), Command.finished_at > now - RECENT),
                ))).scalars().all()
                for lid in stale:
                    if any(lid in (args or "") for args in revoking):
                        continue
                    logger.info("Instance %s: license %s no longer active, revoked there", instance_id, lid)
                    await queue_command(session, instance_id, protocol.CMD_LICENSE_REVOKE, {"license_id": lid},
                                        operator="manager")
        pending = (await session.execute(select(Command.id).where(
            Command.instance_id == instance_id, Command.name == protocol.CMD_LICENSE_INSTALL,
            or_(Command.status.in_(("queued", "sent", "running")), Command.finished_at > now - RECENT),
        ).limit(1))).first()
        if pending:
            return
        rows = (await session.execute(select(License).where(
            License.instance_id == instance_id, License.active == True,  # noqa: E712
        ))).scalars().all()
        for lic in rows:
            if lic.id in installed or (lic.valid_until is not None and lic.valid_until <= now):
                continue
            logger.info("Instance %s: license %s (%s) missing there, sent again", instance_id, lic.id, lic.feature)
            await issue_token(session, lic, "manager")
