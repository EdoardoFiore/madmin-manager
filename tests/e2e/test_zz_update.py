"""Last: setup-manager.sh again over the running manager, as an update does
(git pull, then the script without options). Database, SECRET_KEY, CA,
endpoint names, UI filter and users are kept: enrolled instances go on
reporting, sessions stay valid."""
from pathlib import Path

from manager_client import INSTALL, api, request, sh, wait_healthy

ROOT = Path(__file__).resolve().parents[2]


def test_update_keeps_everything(admin, agent):
    ca_before = sh("cat", str(INSTALL / "data/pki/ca.pem")).stdout
    env_before = sh("cat", str(INSTALL / "backend/.env")).stdout
    secret_before = [line for line in env_before.splitlines() if line.startswith(("SECRET_KEY=", "DATABASE_URL="))]

    res = sh("bash", str(ROOT / "scripts/setup-manager.sh"), check=False)
    assert res.returncode == 0, res.stdout[-3000:] + res.stderr[-3000:]
    wait_healthy()

    assert sh("cat", str(INSTALL / "data/pki/ca.pem")).stdout == ca_before
    env_after = sh("cat", str(INSTALL / "backend/.env")).stdout
    assert [line for line in env_after.splitlines() if line.startswith(("SECRET_KEY=", "DATABASE_URL="))] == secret_before

    # the UI session survives, the instance reports with its certificate
    assert api("GET", "/api/auth/me", admin)[0] == 200
    status, out, _ = agent.report(lists=True)
    assert status == 200, out
    assert api("GET", f"/api/instances/{agent.instance_id}", admin, expect=200)[1]["online"]

    # the endpoint certificate still names manager.test and 127.0.0.1
    san = sh("openssl", "x509", "-in", str(INSTALL / "data/pki/server.pem"), "-noout", "-ext", "subjectAltName").stdout
    assert "DNS:manager.test" in san and "IP Address:127.0.0.1" in san
    assert request("GET", "/api/health")[0] == 200
