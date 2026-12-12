"""Rows for the database tests: instances, enrolled instances with a
certificate, the headers nginx's agent server passes."""
import uuid
from datetime import datetime, timedelta
from urllib.parse import quote

from cryptography import x509
from sqlmodel import select
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from manager import pki
from manager.models import AgentCertificate, Instance


async def fresh(session, model, row_id):
    """The row as the database has it now. Not expire_all(): that expires every
    object of the session, and reading an attribute of one afterwards is a lazy
    load, which AsyncSession refuses (MissingGreenlet)."""
    stmt = select(model).where(model.id == row_id).execution_options(populate_existing=True)
    return (await session.execute(stmt)).scalar_one()


async def make_instance(session, **kw) -> Instance:
    instance = Instance(name=kw.pop("name", f"fw-{uuid.uuid4().hex[:6]}"), **kw)
    session.add(instance)
    await session.commit()
    return instance


def new_csr() -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    return (x509.CertificateSigningRequestBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "agent")]))
            .sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode())


async def enrolled(session, **kw):
    """An instance with a stored certificate: (instance, cert PEM, its cert row)."""
    instance = await make_instance(session, **kw)
    cert_pem, fp, serial, nb, na = pki.sign_agent_csr(new_csr(), instance.id)
    row = AgentCertificate(instance_id=instance.id, fingerprint=fp, serial=serial,
                           not_before=nb.replace(tzinfo=None), not_after=na.replace(tzinfo=None))
    session.add(row)
    await session.commit()
    return instance, cert_pem.decode(), row


def cert_headers(cert_pem: str, verify: str = "SUCCESS") -> dict:
    """What nginx's agent server passes (ssl_client_escaped_cert is URL-escaped)."""
    return {"x-ssl-client-verify": verify, "x-ssl-client-cert": quote(cert_pem)}


def later(minutes: int = 10) -> datetime:
    return datetime.utcnow() + timedelta(minutes=minutes)
