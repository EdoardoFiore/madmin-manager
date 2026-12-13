"""
Agent endpoints (/agent/*), served by nginx on the agent port (:8443) only.

Without a client certificate: GET /agent/ca.pem, POST /agent/enroll,
POST /agent/register, GET /agent/register/<id> (with X-Request-Secret).
Everything else requires the instance certificate (auth.py). The report and
the session channel are in report.py.
"""
import asyncio
import hashlib
import hmac
import json
import logging
import os
import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Request, WebSocket
from fastapi.responses import FileResponse, Response
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession
from sqlmodel import select

from core.auth.rate_limiter import login_rate_limiter
from core.database import async_session_maker, get_session
from core.http import get_client_ip

from manager import pki
from manager.enrollment import service as enrollment_service
from manager.models import AgentCertificate, Backup, Command, EnrollmentToken, Instance
from manager.instances.service import revoke_instance
from . import protocol
from .auth import authenticate
from .report import router as report_router

logger = logging.getLogger("madmin_manager.agents")

router = APIRouter(prefix="/agent", include_in_schema=False)
router.include_router(report_router)

MAX_BACKUP_SIZE = 2 * 1024 ** 3


async def require_agent(request: Request, session: AsyncSession = Depends(get_session)):
    found = await authenticate(session, request)
    if found is None:
        raise HTTPException(403, "Certificato non valido o istanza revocata")
    return found


async def require_agent_or_suspended(request: Request, session: AsyncSession = Depends(get_session)):
    """Also a suspended instance: renewal and unenroll keep working."""
    found = await authenticate(session, request, allow_suspended=True)
    if found is None:
        raise HTTPException(403, "Certificato non valido o istanza revocata")
    return found


# --- Enrollment ---

@router.get("/ca.pem")
async def get_ca():
    return Response(pki.ca_pem(), media_type="application/x-pem-file")


class EnrollRequest(BaseModel):
    token_id: str = Field(max_length=32)
    secret: str = Field(max_length=128)
    csr: str = Field(max_length=8192)
    protocol: int
    facts: dict = Field(default_factory=dict)


@router.post("/enroll")
async def enroll(body: EnrollRequest, request: Request, session: AsyncSession = Depends(get_session)):
    client_ip = get_client_ip(request)
    limit_key = f"enroll:{client_ip}"
    login_rate_limiter.begin_attempt(limit_key)

    async def reject(detail: str, code: int = 401):
        await login_rate_limiter.record_failure(session, limit_key)
        await session.commit()
        raise HTTPException(code, detail)

    if body.protocol != protocol.PROTOCOL_VERSION:
        raise HTTPException(400, f"Versione di protocollo {body.protocol} non supportata")

    token = (await session.execute(
        select(EnrollmentToken).where(EnrollmentToken.id == body.token_id).with_for_update()
    )).scalar_one_or_none()
    digest = hashlib.sha256(body.secret.encode()).hexdigest()
    if token is None or not hmac.compare_digest(digest, token.secret_hash):
        await reject("Token di enrollment non valido")
    if token.revoked or token.expires_at <= datetime.utcnow():
        await reject("Token di enrollment scaduto o revocato")
    if token.max_uses is not None and token.uses >= token.max_uses:
        await reject("Token di enrollment già utilizzato")
    if token.bind_ip and not _same_ip(client_ip, token.bind_ip):
        await reject("Token non utilizzabile da questo indirizzo")

    facts = body.facts if isinstance(body.facts, dict) else {}
    fields = enrollment_service.token_fields(token)
    instance = await enrollment_service.target_instance(session, facts, fields, token.reenroll_instance_id)
    result = await enrollment_service.issue_identity(
        session, instance, body.csr, facts, fields, client_ip, body.protocol)
    token.uses += 1
    token.last_used_at = datetime.utcnow()
    session.add(token)
    await login_rate_limiter.record_success(session, limit_key)
    await session.commit()
    logger.info("Instance %s (%s) enrolled from %s with token %s",
                instance.name, instance.id, client_ip, token.id)
    return result


def _same_ip(a: str, b: str) -> bool:
    from manager.netutil import ip_allowed
    return ip_allowed(a, b)


# --- Registration without a token (approved later) ---

class RegisterRequest(BaseModel):
    csr: str = Field(max_length=8192)
    protocol: int
    ca_pinned: bool = False
    facts: dict = Field(default_factory=dict)


@router.post("/register")
async def register(body: RegisterRequest, request: Request, session: AsyncSession = Depends(get_session)):
    from manager.enrollment.requests import create_request
    client_ip = get_client_ip(request)
    limit_key = f"register:{client_ip}"
    # Counted per attempt, reset by every accepted call: many instances
    # behind one NAT address keep working, a flood of bad requests does not
    login_rate_limiter.begin_attempt(limit_key)
    if body.protocol != protocol.PROTOCOL_VERSION:
        raise HTTPException(400, f"Versione di protocollo {body.protocol} non supportata")
    result = await create_request(session, body.csr, body.facts if isinstance(body.facts, dict) else {},
                                  body.protocol, client_ip, body.ca_pinned)
    await login_rate_limiter.record_success(session, limit_key)
    await session.commit()
    return result


@router.get("/register/{request_id}")
async def registration_status(request_id: str, request: Request, session: AsyncSession = Depends(get_session)):
    from manager.enrollment.requests import poll_request
    client_ip = get_client_ip(request)
    limit_key = f"register:{client_ip}"
    login_rate_limiter.begin_attempt(limit_key)
    result = await poll_request(session, request_id[:36], request.headers.get("x-request-secret", ""))
    if result is None:
        await login_rate_limiter.record_failure(session, limit_key)
        await session.commit()
        raise HTTPException(404, "Richiesta non trovata")
    await login_rate_limiter.record_success(session, limit_key)
    await session.commit()
    return result


class RenewRequest(BaseModel):
    csr: str = Field(max_length=8192)


@router.post("/renew")
async def renew(body: RenewRequest, agent=Depends(require_agent_or_suspended), session: AsyncSession = Depends(get_session)):
    instance, _ = agent
    try:
        cert_pem, fp, serial, nb, na = pki.sign_agent_csr(body.csr, instance.id)
    except pki.PKIError as e:
        raise HTTPException(400, str(e))
    # The previous certificate stays valid until it expires: the agent may
    # not have saved the new one yet
    session.add(AgentCertificate(instance_id=instance.id, fingerprint=fp, serial=serial,
                                 not_before=nb.replace(tzinfo=None), not_after=na.replace(tzinfo=None)))
    await session.commit()
    out = {"cert_pem": cert_pem.decode()}
    bundle = pki.ca_bundle()   # during a CA rotation only
    if bundle:
        out["ca_bundle"] = bundle
    return out


class UnenrollRequest(BaseModel):
    # Keep this manager as the release repository: a certificate of scope
    # repo is issued for the CSR (protocol "Link modes")
    keep_repo: bool = False
    csr: str = Field("", max_length=8192)


@router.post("/unenroll")
async def unenroll(request: Request, agent=Depends(require_agent_or_suspended),
                   session: AsyncSession = Depends(get_session)):
    instance, _ = agent
    raw = await request.body()
    try:
        body = UnenrollRequest.model_validate_json(raw) if raw.strip() else UnenrollRequest()
    except ValueError:
        raise HTTPException(422, "Richiesta non valida")
    instance = await session.get(Instance, instance.id)
    if not body.keep_repo:
        await revoke_instance(session, instance, by="instance", status="decommissioned")
        return {}
    try:
        cert_pem, fp, serial, nb, na = pki.sign_agent_csr(body.csr, instance.id)
    except pki.PKIError as e:
        raise HTTPException(400, str(e))
    await revoke_instance(session, instance, by="instance", status="disconnected")
    session.add(AgentCertificate(instance_id=instance.id, fingerprint=fp, serial=serial, scope=protocol.CERT_SCOPE_REPO,
                                 not_before=nb.replace(tzinfo=None), not_after=na.replace(tzinfo=None)))
    await session.commit()
    return {"cert_pem": cert_pem.decode()}


# --- Backups ---

def backup_path(instance_id: str, backup_id: str) -> str:
    from config import get_settings
    return os.path.join(get_settings().data_dir, "backups", instance_id, f"{backup_id}.bin")


@router.post("/backups")
async def upload_backup(request: Request, agent=Depends(require_agent),
                        session: AsyncSession = Depends(get_session)):
    instance, _ = agent
    expected = request.headers.get("x-content-sha256", "").lower()
    backup_id = str(uuid.uuid4())
    path = backup_path(instance.id, backup_id)
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    tmp = path + ".part"
    h = hashlib.sha256()
    size = 0
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            async for chunk in request.stream():
                size += len(chunk)
                if size > MAX_BACKUP_SIZE:
                    raise HTTPException(413, "Archivio troppo grande")
                h.update(chunk)
                await asyncio.to_thread(f.write, chunk)
        if not expected or h.hexdigest() != expected:
            raise HTTPException(400, "sha256 dell'archivio non corrispondente")
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)

    cmd_id = request.headers.get("x-command-id", "")[:36] or None
    trigger, created_by = "manual", ""
    if cmd_id:
        cmd = await session.get(Command, cmd_id)
        if cmd is not None and cmd.instance_id == instance.id:
            created_by = cmd.operator
            trigger = "scheduled" if cmd.operator == "scheduler" else "manual"
    session.add(Backup(
        id=backup_id, instance_id=instance.id, size=size, sha256=h.hexdigest(),
        archive_name=request.headers.get("x-archive-name", "")[:200],
        madmin_version=instance.madmin_version, trigger=trigger, created_by=created_by,
        command_id=cmd_id,
    ))
    await session.commit()
    from manager.backups.service import apply_retention
    await apply_retention(session, instance.id)
    return {"backup_id": backup_id}


@router.get("/backups")
async def list_backups(agent=Depends(require_agent), session: AsyncSession = Depends(get_session)):
    """This instance's backups, newest first: what its administrators may
    restore from MADMIN (the manager never restores)."""
    instance, _ = agent
    rows = (await session.execute(
        select(Backup).where(Backup.instance_id == instance.id).order_by(Backup.created_at.desc()).limit(1000)
    )).scalars().all()
    return [{"id": b.id, "created_at": b.created_at.isoformat() + "Z", "size": b.size, "sha256": b.sha256,
             "origin": b.trigger, "label": f"{b.trigger} · MADMIN {b.madmin_version}" if b.madmin_version else b.trigger}
            for b in rows]


@router.get("/backups/{backup_id}")
async def download_backup(backup_id: str, agent=Depends(require_agent),
                          session: AsyncSession = Depends(get_session)):
    instance, _ = agent
    backup = await session.get(Backup, backup_id)
    # Only this instance's backups
    if backup is None or backup.instance_id != instance.id:
        raise HTTPException(404, "Backup non trovato")
    path = backup_path(instance.id, backup.id)
    if not os.path.exists(path):
        raise HTTPException(404, "File del backup mancante")
    return FileResponse(path, media_type="application/octet-stream",
                        headers={"X-Content-SHA256": backup.sha256})


# --- Rescue (madmin-rescue, when MADMIN is down) ---

@router.post("/rescue")
async def rescue(request: Request, agent=Depends(require_agent), session: AsyncSession = Depends(get_session)):
    """The instance's report; the answer carries the action a superuser
    queued for it, once."""
    instance, _ = agent
    try:
        report = await request.json()
    except ValueError:
        raise HTTPException(400, "Report non valido")
    if not isinstance(report, dict):
        raise HTTPException(400, "Report non valido")
    instance = await session.get(Instance, instance.id)
    instance.rescue_json = json.dumps(report)[:60000]
    instance.rescue_at = datetime.utcnow()
    action = json.loads(instance.rescue_action_json or "{}")
    answer = None
    if action.get("status") == "pending":
        action["status"] = "sent"
        action["sent_at"] = datetime.utcnow().isoformat()
        instance.rescue_action_json = json.dumps(action)
        answer = {k: action[k] for k in ("id", "action", "release_id", "sha256") if k in action}
    session.add(instance)
    await session.commit()
    logger.warning("Instance %s (%s): rescue report%s", instance.name, instance.id,
                   f", action {answer['action']} sent" if answer else "")
    from manager.notify import notify
    notify("rescue", instance.id, f"{instance.name}: MADMIN non attivo",
           f"L'istanza {instance.name} ({instance.id}) segnala tramite il rescue che MADMIN non è attivo "
           "o non è collegato al manager.\nStato e log nella pagina dell'istanza; azioni: riavvio, rollback, "
           "installazione di una release.")
    return {"action": answer}


# --- Releases (madmin.update) ---

@router.get("/index.json")
async def release_index_json(agent=Depends(require_agent), session: AsyncSession = Depends(get_session)):
    """The signed release index (404 until one is uploaded)."""
    from manager.releases.repo import index_file
    return await index_file(session, False)


@router.get("/index.json.sig")
async def release_index_sig(agent=Depends(require_agent), session: AsyncSession = Depends(get_session)):
    from manager.releases.repo import index_file
    return await index_file(session, True)


@router.get("/releases/{release_id}")
async def download_release(release_id: str, agent=Depends(require_agent)):
    from manager.releases.service import ReleaseError, stored
    try:
        path = stored(release_id)
    except ReleaseError:
        path = None
    if path is None:
        raise HTTPException(404, "Release non trovata")
    return FileResponse(path, media_type="application/octet-stream")


@router.websocket("/tunnel/{conn_id}")
async def tunnel_channel(ws: WebSocket, conn_id: str):
    from manager.support.tunnels import attach_agent
    async with async_session_maker() as session:
        found = await authenticate(session, ws)
    if found is None:
        await ws.close(code=protocol.CLOSE_REVOKED)
        return
    await attach_agent(ws, conn_id, found[0].id)
