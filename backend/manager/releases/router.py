"""
Releases API (superuser): upload, channel, delete, the signed release
index (draft to sign offline, upload) and the update of an instance to a
release. The agents download from /agent/releases/<id> (agents/router.py),
the repository from /repo/ (repo.py).
"""
import asyncio
import base64
import binascii
import json
import os
import uuid
from datetime import datetime, timedelta
from typing import Optional
from urllib.parse import unquote

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession
from sqlmodel import select

from core.auth.dependencies import require_permission
from core.auth.models import User
from core.database import get_session
from core.settings.router import get_system_settings

from manager.agents import protocol
from manager.agents.dispatcher import check_capability, queue_command
from manager.instances.router import get_instance_or_404
from manager.models import Instance, Release
from . import index as release_index, service

router = APIRouter(prefix="/api", tags=["Releases"])

UPDATE_TTL = timedelta(days=1)
UPDATE_TIMEOUT = 1800


def release_out(r: Release, installed: int = 0) -> dict:
    d = r.model_dump(exclude={"manifest_json"})
    d["manifest"] = service.manifest_summary(r.manifest_json)
    d["installed_on"] = installed
    return d


@router.get("/releases")
async def list_releases(session: AsyncSession = Depends(get_session),
                        user: User = Depends(require_permission("manager.view"))):
    rows = (await session.execute(select(Release).order_by(Release.uploaded_at.desc()))).scalars().all()
    builds = (await session.execute(select(Instance.build).where(Instance.status == "active"))).scalars().all()
    count = {}
    for b in builds:
        count[b] = count.get(b, 0) + 1
    return [release_out(r, count.get(r.build, 0)) for r in rows]


@router.post("/releases", status_code=201)
async def upload(request: Request, session: AsyncSession = Depends(get_session),
                 user: User = Depends(require_permission("manager.manage"))):
    """The body is the .release file itself (not multipart)."""
    tmp = os.path.join(service.releases_dir(), f".upload-{uuid.uuid4().hex}")
    size = 0
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            async for chunk in request.stream():
                size += len(chunk)
                if size > service.MAX_SIZE:
                    raise HTTPException(413, "File troppo grande")
                await asyncio.to_thread(f.write, chunk)
        keys = (await get_system_settings(session)).release_keys
        try:
            manifest, signed_by = await asyncio.to_thread(service.inspect, tmp, keys)
        except (service.ReleaseError, ValueError) as e:
            raise HTTPException(400, f"Release rifiutata: {e}")
        rid = manifest["release_id"]
        if await session.get(Release, rid) is not None:
            raise HTTPException(409, f"Release {rid} già presente")
        digest = await asyncio.to_thread(service.file_sha256, tmp)
        os.replace(tmp, service.release_path(rid))
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    row = Release(id=rid, version=str(manifest["version"])[:30], build=str(manifest["build"])[:40],
                  size=size, sha256=digest, manifest_json=json.dumps(manifest), signed_by=signed_by,
                  notes=unquote(request.headers.get("x-release-notes") or "")[:1000], uploaded_by=user.username)
    session.add(row)
    await session.commit()
    return release_out(row)


# --- Signed release index ---

@router.get("/releases/index")
async def get_index(session: AsyncSession = Depends(get_session),
                    user: User = Depends(require_permission("manager.view"))):
    """The index served now (null: none uploaded yet)."""
    return release_index.summary(await release_index.current(session))


@router.get("/releases/pending-fixes")
async def get_pending_fixes(session: AsyncSession = Depends(get_session),
                            user: User = Depends(require_permission("manager.view"))):
    """The MADMIN venv vulnerabilities waiting for a release: the
    suggested_fixes of the next index draft."""
    return await release_index.suggested_fixes(session)


@router.get("/releases/index/draft")
async def get_index_draft(promote: Optional[str] = None, withdraw: Optional[str] = None,
                          session: AsyncSession = Depends(get_session),
                          user: User = Depends(require_permission("manager.manage"))):
    """index.draft.json, to sign offline: with a new release by
    sign-release.sh --index, as it is by sign-index.sh. promote / withdraw:
    that release made stable / withdrawn in the draft."""
    try:
        draft = await release_index.draft(session, promote=promote, withdraw=withdraw)
    except release_index.IndexRefused as e:
        raise HTTPException(409, str(e))
    return Response(json.dumps(draft, indent=2) + "\n", media_type="application/json",
                    headers={"Content-Disposition": 'attachment; filename="index.draft.json"'})


class IndexUpload(BaseModel):
    # index.json and index.json.sig as signed, base64 (the exact bytes)
    index_b64: str = Field(max_length=1_500_000)
    sig_b64: str = Field(max_length=22000)      # up to protocol.SIG_MAX bytes (Ed25519 + ML-DSA)


@router.post("/releases/index", status_code=201)
async def upload_index(body: IndexUpload, session: AsyncSession = Depends(get_session),
                       user: User = Depends(require_permission("manager.manage"))):
    try:
        raw = base64.b64decode(body.index_b64, validate=True)
        sig = base64.b64decode(body.sig_b64, validate=True)
    except (binascii.Error, ValueError):
        raise HTTPException(422, "File non codificati correttamente")
    keys = (await get_system_settings(session)).release_keys
    try:
        row = await release_index.upload(session, raw, sig, keys, user.username)
    except release_index.IndexRefused as e:
        raise HTTPException(400, f"Indice rifiutato: {e}")
    return release_index.summary(row)


class ReleasePatch(BaseModel):
    channel: Optional[str] = Field(default=None, pattern="^(candidate|stable)$")
    notes: Optional[str] = Field(default=None, max_length=1000)


@router.patch("/releases/{release_id}")
async def patch_release(release_id: str, body: ReleasePatch, session: AsyncSession = Depends(get_session),
                        user: User = Depends(require_permission("manager.manage"))):
    row = await session.get(Release, release_id)
    if row is None:
        raise HTTPException(404, "Release non trovata")
    if body.channel is not None and body.channel != row.channel and await release_index.current(session):
        raise HTTPException(409, "Con un indice firmato il canale si cambia firmando un nuovo indice "
                                 "(Promuovi: bozza, firma, carica)")
    for k, v in body.model_dump(exclude_unset=True).items():
        if v is not None:
            setattr(row, k, v)
    session.add(row)
    await session.commit()
    return release_out(row)


@router.delete("/releases/{release_id}", status_code=204)
async def delete_release(release_id: str, session: AsyncSession = Depends(get_session),
                         user: User = Depends(require_permission("manager.manage"))):
    """The file and the row. The signed index keeps listing it (the
    instances running it keep its end of support), but nobody can install
    it any more; the newest stable of the index is refused: the instances
    update to it (publish a newer one, or withdraw it, first)."""
    row = await session.get(Release, release_id)
    if row is None:
        raise HTTPException(404, "Release non trovata")
    if release_index.newest_stable(await release_index.current(session)) == release_id:
        raise HTTPException(409, "È la release stable più recente dell'indice firmato: le istanze si aggiornano "
                                 "a questa. Pubblicane una più nuova o ritirala prima di eliminarla")
    await session.delete(row)
    await session.commit()
    service.remove_file(release_id)


class HoldIn(BaseModel):
    days: int = Field(ge=1, le=protocol.UPDATE_HOLD_MAX_DAYS)


def _rollout_changed() -> None:
    from manager.agents.report import invalidate_config
    invalidate_config()


@router.put("/releases/{release_id}/hold")
async def hold_release(release_id: str, body: HoldIn, session: AsyncSession = Depends(get_session),
                       user: User = Depends(require_permission("manager.manage"))):
    """"Sospendi diffusione": the instances do not install it automatically
    for `days` (they honour a hold at most UPDATE_HOLD_MAX_DAYS after the
    release's publication: a security fix is delayed, never stopped).
    Rollouts and "Aggiorna" are not affected."""
    row = await session.get(Release, release_id)
    if row is None:
        raise HTTPException(404, "Release non trovata")
    row.hold_until = datetime.utcnow() + timedelta(days=body.days)
    row.hold_by = user.username[:100]
    session.add(row)
    await session.commit()
    _rollout_changed()
    return release_out(row)


@router.delete("/releases/{release_id}/hold")
async def release_hold(release_id: str, session: AsyncSession = Depends(get_session),
                       user: User = Depends(require_permission("manager.manage"))):
    row = await session.get(Release, release_id)
    if row is None:
        raise HTTPException(404, "Release non trovata")
    row.hold_until, row.hold_by = None, ""
    session.add(row)
    await session.commit()
    _rollout_changed()
    return release_out(row)


class UpdateIn(BaseModel):
    release_id: str = Field(max_length=80)
    # Health gate on the instance (seconds); default: the updater's (5 minutes)
    deadline: Optional[int] = Field(default=None, ge=60, le=3600)


@router.post("/instances/{instance_id}/update", status_code=202)
async def update_instance(instance_id: str, body: UpdateIn, session: AsyncSession = Depends(get_session),
                          user: User = Depends(require_permission("manager.manage"))):
    """One instance to a release (candidate or stable). The outcome arrives
    in the instance's update state (report.state.update)."""
    instance = await get_instance_or_404(session, instance_id, user)
    if instance.status != "active":
        raise HTTPException(409, "Istanza non attiva")
    if instance.layout < 1:
        raise HTTPException(409, "Installazione senza updater (layout precedente): reinstallare l'istanza")
    row = await session.get(Release, body.release_id)
    if row is None or not service.stored(row.id):
        raise HTTPException(404, "Release non trovata")
    if instance.build == row.build:
        raise HTTPException(409, "Release già installata")
    os_id = (json.loads(instance.facts_json or "{}").get("os_id"))
    manifest = json.loads(row.manifest_json)
    if os_id and os_id not in (manifest.get("os") or []):
        raise HTTPException(409, f"Release per {', '.join(manifest.get('os') or [])}, l'istanza è {os_id}")
    refused = service.not_applicable(manifest, instance.madmin_version) \
        or await release_index.refusal(session, row.id)
    if refused:
        raise HTTPException(409, f"Release non applicabile: {refused}")
    check_capability(instance, protocol.CMD_UPDATE)
    args = {"release_id": row.id, "sha256": row.sha256}
    if body.deadline:
        args["deadline"] = body.deadline
    cmd = await queue_command(session, instance.id, protocol.CMD_UPDATE, args, operator=user.username,
                              ttl=UPDATE_TTL, timeout=UPDATE_TIMEOUT)
    return {"command_id": cmd.id, "status": cmd.status, "release_id": row.id}


class RescueIn(BaseModel):
    action: str = Field(pattern="^(restart|rollback|install)$")
    release_id: Optional[str] = Field(default=None, max_length=80)


@router.post("/instances/{instance_id}/rescue", status_code=202)
async def queue_rescue(instance_id: str, body: RescueIn, session: AsyncSession = Depends(get_session),
                       user: User = Depends(require_permission("manager.manage"))):
    """The one action madmin-rescue runs at its next report (every 5 minutes
    while MADMIN is down): restart, rollback, or install a release."""
    instance = await get_instance_or_404(session, instance_id, user)
    if instance.layout < 1:
        raise HTTPException(409, "Installazione senza rescue (layout precedente)")
    action = {"id": uuid.uuid4().hex, "action": body.action, "by": user.username,
              "at": datetime.utcnow().isoformat(), "status": "pending"}
    if body.action == "install":
        row = await session.get(Release, body.release_id or "")
        if row is None or not service.stored(row.id):
            raise HTTPException(404, "Release non trovata")
        refused = await release_index.refusal(session, row.id)
        if refused:
            raise HTTPException(409, f"Release non applicabile: {refused}")
        action.update(release_id=row.id, sha256=row.sha256)
    instance.rescue_action_json = json.dumps(action)
    session.add(instance)
    await session.commit()
    return action


@router.delete("/instances/{instance_id}/rescue", status_code=204)
async def cancel_rescue(instance_id: str, session: AsyncSession = Depends(get_session),
                        user: User = Depends(require_permission("manager.manage"))):
    instance = await get_instance_or_404(session, instance_id, user)
    action = json.loads(instance.rescue_action_json or "{}")
    if action.get("status") == "pending":
        instance.rescue_action_json = "{}"
        session.add(instance)
        await session.commit()

