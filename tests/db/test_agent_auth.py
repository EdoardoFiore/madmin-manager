"""Agent identity (agents/auth.py): the client certificate nginx verified,
then one indexed lookup of its fingerprint. Never a token; revocation is
immediate; a suspended instance is recognised only where it is allowed."""
from starlette.requests import Request

from manager.agents.auth import authenticate

from dbhelpers import cert_headers, enrolled, new_csr


def _request(headers: dict) -> Request:
    return Request({"type": "http", "method": "POST", "path": "/agent/report",
                    "headers": [(k.encode(), v.encode()) for k, v in headers.items()]})


async def test_valid_certificate(session):
    inst, pem, _ = await enrolled(session)
    found = await authenticate(session, _request(cert_headers(pem)))
    assert found is not None and found[0].id == inst.id


async def test_nginx_verification_is_required(session):
    _, pem, _ = await enrolled(session)
    for verify in ("NONE", "FAILED:unable to verify", ""):
        assert await authenticate(session, _request(cert_headers(pem, verify))) is None
    assert await authenticate(session, _request({"x-ssl-client-verify": "SUCCESS"})) is None


async def test_a_certificate_we_did_not_store_is_refused(session):
    from manager import pki
    _, pem, _ = await enrolled(session)
    stray, *_ = pki.sign_agent_csr(new_csr(), "11111111-2222-3333-4444-555555555555")
    assert await authenticate(session, _request(cert_headers(stray.decode()))) is None


async def test_garbage_certificate(session):
    assert await authenticate(session, _request(cert_headers("-----BEGIN CERTIFICATE-----\nAAAA\n"))) is None


async def test_revoked_certificate(session):
    _, pem, row = await enrolled(session)
    row.revoked = True
    session.add(row)
    await session.commit()
    assert await authenticate(session, _request(cert_headers(pem))) is None


async def test_suspended_instance_only_where_allowed(session):
    inst, pem, _ = await enrolled(session)
    inst.status = "suspended"
    session.add(inst)
    await session.commit()
    assert await authenticate(session, _request(cert_headers(pem))) is None
    found = await authenticate(session, _request(cert_headers(pem)), allow_suspended=True)
    assert found is not None and found[0].status == "suspended"


async def test_revoked_instance(session):
    inst, pem, _ = await enrolled(session)
    for status in ("revoked", "decommissioned"):
        inst.status = status
        session.add(inst)
        await session.commit()
        assert await authenticate(session, _request(cert_headers(pem)), allow_suspended=True) is None


async def test_repo_certificate_only_for_the_repository(session):
    inst, pem, row = await enrolled(session)
    row.scope = "repo"
    session.add(row)
    await session.commit()
    # Not on /agent/, whatever the status
    assert await authenticate(session, _request(cert_headers(pem)), allow_suspended=True) is None
    # The repository: only once the instance has left keeping it
    assert await authenticate(session, _request(cert_headers(pem)), scopes=("repo",)) is None
    inst.status = "disconnected"
    session.add(inst)
    await session.commit()
    assert await authenticate(session, _request(cert_headers(pem)), scopes=("repo",)) is not None
    assert await authenticate(session, _request(cert_headers(pem))) is None
