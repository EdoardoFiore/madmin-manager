"""The installation itself (setup-manager.sh on clean Ubuntu 24.04 and 26.04 runners):
units, the unprivileged service, file modes, what nginx exposes on the two
ports, the keys at rest."""
import re
import socket
import ssl
import urllib.parse

import pytest

from manager_client import INSTALL, request, sh

AGENT_URL = "https://manager.test:8443"


def _show(unit, prop):
    return sh("systemctl", "show", "-p", prop, "--value", unit).stdout.strip()


@pytest.mark.parametrize("unit", ["madmin-manager.service", "nginx.service", "postgresql.service",
                                  "madmin-manager-nginx-reload.path"])
def test_units_active(unit):
    assert sh("systemctl", "is-active", unit, check=False).stdout.strip() == "active"


def test_service_is_unprivileged_and_sandboxed():
    unit = "madmin-manager.service"
    assert _show(unit, "User") == "madmin-manager"
    assert _show(unit, "ProtectSystem") == "strict"
    assert _show(unit, "NoNewPrivileges") == "yes"
    assert _show(unit, "ProtectHome") == "yes"
    pid = _show(unit, "MainPID")
    # the owner of /proc/<pid> is the process's user (ps truncates long names)
    assert sh("stat", "-c", "%U", f"/proc/{pid}").stdout.strip() == "madmin-manager"


def test_one_worker_on_loopback_only():
    out = sh("ss", "-Hltnp").stdout
    backend = [line for line in out.splitlines() if ":8000 " in line]
    assert backend and all("127.0.0.1:8000" in line for line in backend), backend
    cmd = sh("systemctl", "show", "-p", "ExecStart", "--value", "madmin-manager.service").stdout
    assert "--workers" not in cmd


def test_file_modes():
    env = sh("stat", "-c", "%a %U %G", str(INSTALL / "backend/.env")).stdout.split()
    assert env == ["640", "root", "madmin-manager"]
    data = sh("stat", "-c", "%a %U", str(INSTALL / "data")).stdout.split()
    assert data == ["700", "madmin-manager"]
    pki = INSTALL / "data/pki"
    assert sh("stat", "-c", "%a", str(pki)).stdout.strip() == "700"
    for name in ("ca.key.enc", "ssh_ca.key.enc", "license.key.enc"):
        head = sh("head", "-c", "6", str(pki / name)).stdout
        assert head == "gAAAAA", f"{name} not encrypted at rest"
    # the code is root's: the service cannot change what it runs
    assert sh("stat", "-c", "%U", str(INSTALL / "backend/main.py")).stdout.strip() == "root"


def test_secret_key_is_strong_and_private():
    env = sh("cat", str(INSTALL / "backend/.env")).stdout
    key = re.search(r"^SECRET_KEY=(.+)$", env, re.M).group(1)
    assert len(key) >= 64
    db = re.search(r"^DATABASE_URL=postgresql\+asyncpg://[^:]+:([^@]+)@", env, re.M).group(1)
    assert len(db) >= 32


def test_ui_security_headers():
    status, _, headers = request("GET", "/login", raw=True)
    assert status == 200
    h = {k.lower(): v for k, v in headers.items()}
    assert "script-src 'self'" in h["content-security-policy"] and "frame-ancestors 'none'" in h["content-security-policy"]
    assert h["x-frame-options"] == "DENY" and h["x-content-type-options"] == "nosniff"
    assert "server" not in h or not re.search(r"\d", h["server"])     # server_tokens off


def test_ui_does_not_serve_the_agent_endpoint():
    for path in ("/agent/ca.pem", "/agent/report", "/agent/session"):
        assert request("GET", path)[0] == 404, path
    assert request("POST", "/agent/enroll", {})[0] == 404


def test_init_only_from_the_installer():
    # through nginx: not there
    assert request("POST", "/api/auth/init", {"username": "x", "password": "Xx-123456"})[0] == 404
    # on the loopback backend with a proxy header (as if through nginx): refused
    body = {"username": "intruder", "password": "Intruder-2026!"}
    assert request("POST", "/api/auth/init", body, base="http://127.0.0.1:8000",
                   headers={"X-Real-IP": "203.0.113.9"})[0] == 403
    # the installer's own call, once users exist: conflict
    assert request("POST", "/api/auth/init", body, base="http://127.0.0.1:8000")[0] == 409


def test_agent_port_serves_only_the_agent():
    for path in ("/", "/api/health", "/login", "/api/auth/token"):
        assert request("GET", path, base=AGENT_URL)[0] == 404, path


def test_agent_port_needs_a_client_certificate():
    for path in ("/agent/report", "/agent/backups", "/agent/rescue"):
        assert request("POST", path, {}, base=AGENT_URL)[0] == 403, path
    status, _, _ = request("GET", "/agent/session", base=AGENT_URL)
    assert status == 403


def test_forged_certificate_headers_do_not_pass_nginx():
    """Without a TLS client certificate, X-SSL-Client-* set by the caller are
    overwritten by nginx ($ssl_client_verify = NONE)."""
    status, ca, _ = request("GET", "/agent/ca.pem", base=AGENT_URL)
    assert status == 200 and "BEGIN CERTIFICATE" in ca
    forged = {"X-SSL-Client-Verify": "SUCCESS", "X-SSL-Client-Cert": urllib.parse.quote(ca)}
    body = {"v": 1, "instance_id": "x"}
    assert request("POST", "/agent/report", body, base=AGENT_URL, headers=forged)[0] == 403
    # on the UI port they are blanked before the backend, and never a UI credential
    assert request("GET", "/api/instances", headers=forged)[0] == 401


def test_agent_endpoint_certificate_is_the_manager_ca():
    status, ca, _ = request("GET", "/agent/ca.pem", base=AGENT_URL)
    ctx = ssl.create_default_context(cadata=ca)
    with socket.create_connection(("manager.test", 8443), timeout=10) as raw:
        with ctx.wrap_socket(raw, server_hostname="manager.test") as tls:
            assert tls.version() in ("TLSv1.2", "TLSv1.3")
    # an IP SAN too (--ip 127.0.0.1)
    with socket.create_connection(("127.0.0.1", 8443), timeout=10) as raw:
        with ctx.wrap_socket(raw, server_hostname="127.0.0.1"):
            pass


def test_health():
    status, out, _ = request("GET", "/api/health")
    assert status == 200 and out == {"status": "healthy"}


def test_agent_url_set_by_the_installer(admin):
    status, info, _ = request("GET", "/api/enrollment/info", token=admin)
    assert status == 200 and info["agent_url"] == AGENT_URL and info["pki_initialized"]
    fp = sh(str(INSTALL / "venv/bin/python"), "-c",
            "import hashlib,ssl;print(hashlib.sha256(ssl.PEM_cert_to_DER_cert(open('/opt/madmin-manager/data/pki/ca.pem').read())).hexdigest())").stdout.strip()
    assert info["ca_fingerprint"] == fp

