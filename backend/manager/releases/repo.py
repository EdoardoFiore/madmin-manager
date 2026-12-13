"""
The release repository (/repo/*, agent server): what an instance that left
keeping the security updates (status disconnected, certificate of scope repo)
downloads; an enrolled instance's full certificate works here too. With the
setting repo_access = public anyone downloads the index and the releases
without a certificate (a standalone MADMIN that chose this repository);
renewing a certificate always needs one.

  GET  /repo/index.json, /repo/index.json.sig   the current signed index
  GET  /repo/releases/<release_id>.release      only a release the index lists
                                                 and has not withdrawn
  POST /repo/renew {csr}                         a new repository certificate
                                                 (repo scope only)

The integrity comes from the signatures (index and releases), checked by the
instance with its own keys; the certificate only says who may download. nginx
rate-limits /repo/ per address (requests and parallel connections).
Downloads are logged with the instance, or the address for an anonymous one.
"""
import base64
import logging

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import FileResponse, Response
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from core.database import get_session
from core.http import get_client_ip
from core.settings.router import get_system_settings

from manager import pki
from manager.agents import protocol
from manager.agents.auth import authenticate
from manager.models import AgentCertificate
from . import index as release_index, service

logger = logging.getLogger("madmin_manager.repo")

router = APIRouter(prefix="/repo", include_in_schema=False)


REPO_REGISTERED = "registered"
REPO_PUBLIC = "public"


async def require_repo_client(request: Request, session: AsyncSession = Depends(get_session)):
    """(instance, certificate) of a registered client."""
    found = await authenticate(session, request, scopes=(protocol.CERT_SCOPE_FULL, protocol.CERT_SCOPE_REPO))
    if found is None:
        raise HTTPException(403, "Certificato non valido o istanza revocata")
    return found


async def repo_reader(request: Request, session: AsyncSession = Depends(get_session)):
    """A registered client, or (None, None) when the repository is public.
    A certificate that is not valid (revoked, another manager's) is not
    turned into an anonymous download: 403 either way."""
    found = await authenticate(session, request, scopes=(protocol.CERT_SCOPE_FULL, protocol.CERT_SCOPE_REPO))
    if found is not None:
        return found
    presented = request.headers.get("x-ssl-client-verify", "NONE") not in ("", "NONE")
    if not presented and (await get_system_settings(session)).repo_access == REPO_PUBLIC:
        return None, None
    raise HTTPException(403, "Repository riservato alle istanze registrate")


async def index_file(session: AsyncSession, sig: bool) -> Response:
    """index.json or its signature (also /agent/index.json[.sig])."""
    row = await release_index.current(session)
    if row is None:
        raise HTTPException(404, "Nessun indice delle release")
    if sig:
        return Response(base64.b64decode(row.sig_b64), media_type="application/octet-stream")
    return Response(row.data.encode(), media_type="application/json")


@router.get("/index.json")
async def repo_index(client=Depends(repo_reader), session: AsyncSession = Depends(get_session)):
    return await index_file(session, False)


@router.get("/index.json.sig")
async def repo_index_sig(client=Depends(repo_reader), session: AsyncSession = Depends(get_session)):
    return await index_file(session, True)


@router.get("/releases/{name}")
async def repo_release(name: str, request: Request, client=Depends(repo_reader),
                       session: AsyncSession = Depends(get_session)):
    release_id = name[:-len(".release")] if name.endswith(".release") else ""
    try:
        path = service.stored(release_id) if release_id else None
    except service.ReleaseError:
        path = None
    if path is None or release_index.listed(await release_index.current(session), release_id) is None:
        raise HTTPException(404, "Release non disponibile nel repository")
    instance, cert = client
    if instance is None:
        logger.info("repository: %s downloaded anonymously by %s", release_id, get_client_ip(request))
    else:
        logger.info("repository: %s downloaded by %s (%s, %s)", release_id, instance.id, cert.scope,
                    get_client_ip(request))
    return FileResponse(path, media_type="application/octet-stream")


class RenewIn(BaseModel):
    csr: str = Field(max_length=8192)


@router.post("/renew")
async def repo_renew(body: RenewIn, client=Depends(require_repo_client),
                     session: AsyncSession = Depends(get_session)):
    """A repository certificate renews itself here (a full one at /agent/renew)."""
    instance, cert = client
    if cert.scope != protocol.CERT_SCOPE_REPO:
        raise HTTPException(403, "Solo per il certificato del repository")
    try:
        cert_pem, fp, serial, nb, na = pki.sign_agent_csr(body.csr, instance.id)
    except pki.PKIError as e:
        raise HTTPException(400, str(e))
    # The previous one stays valid until it expires (the instance may not have saved the new one)
    session.add(AgentCertificate(instance_id=instance.id, fingerprint=fp, serial=serial,
                                 scope=protocol.CERT_SCOPE_REPO,
                                 not_before=nb.replace(tzinfo=None), not_after=na.replace(tzinfo=None)))
    await session.commit()
    return {"cert_pem": cert_pem.decode()}
