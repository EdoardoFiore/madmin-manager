"""
Support sessions (UI). Every call is in the manager audit log, and every action
on the instance is in its own audit log as manager:<operator>.
"""
import ipaddress
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field, field_validator
from sqlalchemy.ext.asyncio import AsyncSession
from sqlmodel import select

from core.auth.dependencies import require_permission
from core.auth.models import User
from core.auth.router import require_step_up
from core.database import get_session
from core.http import get_client_ip

from manager.agents import protocol
from manager.agents.dispatcher import check_capability
from manager.agents.registry import registry
from manager.instances.router import consent_reason, get_instance_or_404
from manager.models import Instance, SupportRequest, SupportSession
from . import service

router = APIRouter(prefix="/api", tags=["Support"])


def session_out(row: SupportSession, instance_name: str = "") -> dict:
    d = row.model_dump()
    d["instance_name"] = instance_name
    return d


class _OpenBase(BaseModel):
    minutes: int = Field(default=60, ge=protocol.SUPPORT_MINUTES_MIN, le=protocol.SUPPORT_MINUTES_MAX)
    # Default: the reason of the customer's consent (the request it answered)
    reason: str = Field(default="", max_length=500)
    # A fresh TOTP code at every opening (step-up, ROADMAP 10.4)
    totp: str = Field(default="", max_length=12)
    # IP allowed on the support port; default: the address of this request
    allowed_ip: Optional[str] = Field(default=None, max_length=45)

    @field_validator("allowed_ip")
    @classmethod
    def _ip(cls, v):
        if v:
            ipaddress.ip_address(v)
        return v or None


class UiOpen(_OpenBase):
    pass


class SshOpen(_OpenBase):
    # One of the caller's approved keys (/api/me/ssh-keys)
    key_id: str = Field(min_length=1, max_length=36)
    # The instance has one SSH grant: an open SSH session is closed and
    # replaced only when asked (the UI warns first); otherwise 409
    replace: bool = False


def _reason(body: "_OpenBase", instance: Instance) -> str:
    """The operator's reason, else the consent's: once is enough."""
    reason = body.reason.strip() or consent_reason(service.consent_of(instance))
    if len(reason) < 3:
        raise HTTPException(422, "Indicare il motivo: il consenso del cliente non ne riporta uno")
    return reason


async def _active_instance(session, instance_id: str, user: User) -> Instance:
    instance = await get_instance_or_404(session, instance_id, user)
    if instance.status != "active":
        raise HTTPException(409, "Istanza non attiva")
    if instance.link_mode == protocol.MODE_PRESENCE:
        raise HTTPException(409, "L'istanza è collegata in sola presenza: niente assistenza dal manager")
    return instance


@router.get("/support")
async def list_open(session: AsyncSession = Depends(get_session),
                    user: User = Depends(require_permission("manager.view"))):
    rows = (await session.execute(
        select(SupportSession, Instance.name).join(Instance, Instance.id == SupportSession.instance_id)
        .where(SupportSession.status == "open").order_by(SupportSession.created_at.desc())
    )).all()
    return [session_out(r, n) for r, n in rows]


@router.get("/instances/{instance_id}/support")
async def list_for_instance(instance_id: str, session: AsyncSession = Depends(get_session),
                            user: User = Depends(require_permission("manager.view"))):
    rows = (await session.execute(
        select(SupportSession).where(SupportSession.instance_id == instance_id)
        .order_by(SupportSession.created_at.desc()).limit(100)
    )).scalars().all()
    return [session_out(r) for r in rows]


@router.post("/instances/{instance_id}/support/prepare")
async def prepare(instance_id: str, session: AsyncSession = Depends(get_session),
                  user: User = Depends(require_permission("manager.manage"))):
    """An operator is filling in a support form: the instance opens its
    session at its next report, so the opening does not wait for it."""
    instance = await _active_instance(session, instance_id, user)
    registry.watch(instance.id)
    registry.want_session(instance.id)
    return {"session": registry.session(instance.id) is not None}


@router.post("/instances/{instance_id}/support/ui", status_code=201)
async def open_ui(instance_id: str, body: UiOpen, request: Request,
                  session: AsyncSession = Depends(get_session),
                  user: User = Depends(require_permission("manager.manage"))):
    instance = await _active_instance(session, instance_id, user)
    check_capability(instance, protocol.CMD_SUPPORT_UI_OPEN, 2)
    service.allowed_minutes(instance, "ui", body.minutes)    # before the 2FA code is spent
    reason = _reason(body, instance)
    await service.check_limit(session, user.username)
    await require_step_up(session, user, body.totp)
    await session.commit()
    res = await service.open_ui(session, instance, user.username, body.minutes,
                                body.allowed_ip or get_client_ip(request), reason)
    return {"session": session_out(res["session"], instance.name), "url": res["url"],
            "ticket_ttl": res["ticket_ttl"]}


@router.post("/instances/{instance_id}/support/ssh", status_code=201)
async def open_ssh(instance_id: str, body: SshOpen, request: Request,
                   session: AsyncSession = Depends(get_session),
                   user: User = Depends(require_permission("manager.manage"))):
    instance = await _active_instance(session, instance_id, user)
    check_capability(instance, protocol.CMD_SUPPORT_SSH_GRANT, 2)
    service.allowed_minutes(instance, "ssh", body.minutes)
    reason = _reason(body, instance)
    key = await service.approved_key(session, user, body.key_id)
    await service.check_limit(session, user.username, replacing_on=instance.id if body.replace else None)
    await require_step_up(session, user, body.totp)
    await session.commit()
    res = await service.open_ssh(session, instance, user.username, body.minutes,
                                 body.allowed_ip or get_client_ip(request), reason, key,
                                 replace=body.replace)
    return {"session": session_out(res["session"], instance.name),
            "certificate": res["certificate"], "command": res["command"]}


class RequestIn(BaseModel):
    kinds: List[str] = Field(min_length=1, max_length=2)
    reason: str = Field(min_length=3, max_length=500)

    @field_validator("kinds")
    @classmethod
    def _kinds(cls, v):
        if not set(v) <= set(protocol.SUPPORT_KINDS):
            raise ValueError("ui, ssh")
        return sorted(set(v))


@router.get("/support/requests")
async def list_requests(status: Optional[str] = None, session: AsyncSession = Depends(get_session),
                        user: User = Depends(require_permission("manager.view"))):
    """Support requests to the customers, newest first (status=open: the
    ones still waiting)."""
    q = select(SupportRequest, Instance.name).join(Instance, Instance.id == SupportRequest.instance_id)
    if status:
        q = q.where(SupportRequest.status == status)
    rows = (await session.execute(q.order_by(SupportRequest.created_at.desc()).limit(200))).all()
    return [service.request_out(r, n) for r, n in rows]


@router.get("/instances/{instance_id}/support/requests")
async def list_requests_for_instance(instance_id: str, session: AsyncSession = Depends(get_session),
                                     user: User = Depends(require_permission("manager.view"))):
    await get_instance_or_404(session, instance_id, user)
    rows = (await session.execute(
        select(SupportRequest).where(SupportRequest.instance_id == instance_id)
        .order_by(SupportRequest.created_at.desc()).limit(50)
    )).scalars().all()
    return [service.request_out(r) for r in rows]


@router.post("/instances/{instance_id}/support/requests", status_code=201)
async def open_request(instance_id: str, body: RequestIn, session: AsyncSession = Depends(get_session),
                       user: User = Depends(require_permission("manager.manage"))):
    """Ask the customer for access: the request is shown on the instance
    (banner and page Manager) until allowed, refused or expired (1 h)."""
    instance = await _active_instance(session, instance_id, user)
    row = await service.open_request(session, instance, user.username, body.kinds, body.reason)
    return service.request_out(row, instance.name)


@router.post("/support/requests/{request_id}/cancel")
async def cancel_request(request_id: str, session: AsyncSession = Depends(get_session),
                         user: User = Depends(require_permission("manager.manage"))):
    row = await session.get(SupportRequest, request_id)
    if row is None:
        raise HTTPException(404, "Richiesta non trovata")
    if row.status != "open":
        raise HTTPException(409, "Richiesta non più aperta")
    await service.close_request(session, row, "cancelled")
    return service.request_out(row)


async def _open_session(session, session_id: str) -> SupportSession:
    row = await session.get(SupportSession, session_id)
    if row is None:
        raise HTTPException(404, "Sessione non trovata")
    if row.status != "open":
        raise HTTPException(409, "Sessione non più aperta")
    return row


class TicketIn(BaseModel):
    totp: str = Field(default="", max_length=12)


@router.post("/support/{session_id}/ticket")
async def new_ticket(session_id: str, body: TicketIn, request: Request,
                     session: AsyncSession = Depends(get_session),
                     user: User = Depends(require_permission("manager.manage"))):
    """Another login link for one's own open UI session: a ticket is a
    superuser login on the instance, so it takes a fresh 2FA code like the
    opening (ROADMAP 10.4), and only the operator who opened it gets one."""
    row = await _open_session(session, session_id)
    if row.operator != user.username:
        raise HTTPException(404, "Sessione non trovata")
    if row.kind != "ui":
        raise HTTPException(400, "Solo per sessioni UI")
    instance = await session.get(Instance, row.instance_id)
    service.allowed_minutes(instance, "ui", protocol.SUPPORT_MINUTES_MIN)
    await require_step_up(session, user, body.totp, request)
    return await service.new_ticket(session, row, user.username)


@router.post("/support/{session_id}/close")
async def close(session_id: str, session: AsyncSession = Depends(get_session),
                user: User = Depends(require_permission("manager.manage"))):
    row = await _open_session(session, session_id)
    await service.close(session, row, by=user.username)
    return session_out(row)
