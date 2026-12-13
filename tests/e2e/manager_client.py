"""Client for a MADMIN Manager installed on this machine (e2e and frontend tests).

Standard library, plus cryptography and websockets for the fake agent (the
e2e venv of e2e.yml). The UI is MANAGER_URL (https://manager.test, the name
setup-manager.sh got with --host and /etc/hosts points at 127.0.0.1), the
agent endpoint the URL inside the enrollment tokens.

Superusers must use TOTP: the first login sets it up and keeps the secret in
MANAGER_E2E_STATE, so the frontend tests (another process) can log in too. A
code is accepted once per 30-second step (replay guard): fresh_code() waits
for a step not used yet.
"""
import base64
import hashlib
import hmac
import http.client
import json
import os
import ssl
import struct
import subprocess
import time
import uuid
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

UI = os.environ.get("MANAGER_URL", "https://manager.test").rstrip("/")
USER = os.environ.get("MANAGER_E2E_USER", "admin")
PASSWORD = os.environ.get("MANAGER_E2E_PASSWORD", "")
STATE = Path(os.environ.get("MANAGER_E2E_STATE", "/tmp/mm-e2e/state.json"))
INSTALL = Path("/opt/madmin-manager")
# The UI certificate is the endpoint's (manager CA), not in the system store
_UI_CTX = ssl._create_unverified_context()


# --- HTTP ---

def request(method, path, body=None, token=None, form=False, headers=None, base=UI, timeout=120, raw=False):
    """(status, JSON or text, response headers)."""
    hdrs = dict(headers or {})
    data = None
    if body is not None:
        if form:
            data = urllib.parse.urlencode(body).encode()
            hdrs["Content-Type"] = "application/x-www-form-urlencoded"
        else:
            data = json.dumps(body).encode()
            hdrs["Content-Type"] = "application/json"
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(base + path, data=data, method=method, headers=hdrs)
    try:
        with urllib.request.urlopen(req, context=_UI_CTX, timeout=timeout) as resp:
            content, status, rh = resp.read(), resp.status, dict(resp.headers)
    except urllib.error.HTTPError as e:
        content, status, rh = e.read(), e.code, dict(e.headers)
    if raw:
        return status, content, rh
    try:
        payload = json.loads(content) if content else None
    except ValueError:
        payload = content.decode(errors="replace")
    return status, payload, rh


def api(method, path, token, body=None, expect=None):
    status, out, _ = request(method, path, body, token=token)
    if expect is not None:
        assert status == expect, f"{method} {path} -> {status}: {out}"
    return status, out


def wait_healthy(timeout=180):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            status, out, _ = request("GET", "/api/health", timeout=5)
            if status == 200:
                return out
            last = (status, out)
        except OSError as e:
            last = e
        time.sleep(2)
    raise AssertionError(f"manager not healthy after {timeout}s: {last}")


def wait_for(check, timeout=60, interval=1.0, what="condition"):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        last = check()
        if last:
            return last
        time.sleep(interval)
    raise AssertionError(f"{what} not reached within {timeout}s (last: {last!r})")


def sh(*cmd, check=True, input=None):
    """A command as root (the runner has passwordless sudo)."""
    res = subprocess.run(["sudo", "-n", *cmd], capture_output=True, text=True, input=input)
    if check and res.returncode != 0:
        raise AssertionError(f"{' '.join(cmd)} -> {res.returncode}\n{res.stdout}\n{res.stderr}")
    return res


# --- TOTP (RFC 6238, as pyotp: SHA-1, 6 digits, 30 s) ---

def totp(secret: str, step: int) -> str:
    key = base64.b32decode(secret.upper() + "=" * (-len(secret) % 8))
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"


def load_state() -> dict:
    try:
        return json.loads(STATE.read_text())
    except (OSError, ValueError):
        return {}


def save_state(state: dict) -> None:
    STATE.parent.mkdir(parents=True, exist_ok=True)
    STATE.write_text(json.dumps(state))
    STATE.chmod(0o600)


def fresh_code() -> str:
    """A code of a step the admin has not used yet (waits up to 30 s), not in
    the last 2 seconds of its step."""
    state = load_state()
    while True:
        now = time.time()
        step = int(now // 30)
        if step > state.get("last_step", 0) and now % 30 < 28:
            break
        time.sleep(30 - now % 30 + 0.5)
    state["last_step"] = step
    save_state(state)
    return totp(state["secret"], step)


def login(username, password) -> str:
    """A user without 2FA (partners and customers of the tests)."""
    status, out, _ = request("POST", "/api/auth/token", {"username": username, "password": password}, form=True)
    assert status == 200 and out.get("token_type") == "bearer", f"login {username}: {status} {out}"
    return out["access_token"]


def admin_login(force=False) -> str:
    """The superuser's token: the first time with the 2FA setup it requires,
    then with a fresh code. Kept in the state file (valid 12 hours)."""
    state = load_state()
    if state.get("token") and not force:
        status, _, _ = request("GET", "/api/auth/me", token=state["token"])
        if status == 200:
            return state["token"]
    status, out, _ = request("POST", "/api/auth/token", {"username": USER, "password": PASSWORD}, form=True)
    assert status == 200, f"admin login: {status} {out}"
    temp = out["access_token"]
    if out["token_type"] == "2fa_setup_required":
        status, setup, _ = request("POST", "/api/auth/me/2fa/setup", token=temp)
        assert status == 200, f"2fa setup: {status} {setup}"
        state.update(secret=setup["secret"], backup_codes=setup["backup_codes"])
        save_state(state)
        status, out, _ = request("POST", "/api/auth/token/2fa-setup", {"code": fresh_code()}, token=temp)
    else:
        assert out["token_type"] == "2fa_required", out
        status, out, _ = request("POST", "/api/auth/token/2fa", {"code": fresh_code()}, token=temp)
    assert status == 200 and out["token_type"] == "bearer", f"admin 2fa: {status} {out}"
    state = load_state()
    state["token"] = out["access_token"]
    save_state(state)
    return out["access_token"]


# --- the fake agent ---

def decode_token(token: str) -> dict:
    assert token.startswith("MMGR1-"), token
    raw = token[len("MMGR1-"):]
    return json.loads(base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)))


def fetch_ca(agent_url: str, fingerprint: str) -> str:
    """The CA from the agent endpoint, accepted only if it is the one pinned
    by the token (sha256 of the DER), as `python -m core.manager enroll` does."""
    u = urllib.parse.urlparse(agent_url)
    conn = http.client.HTTPSConnection(u.hostname, u.port, context=ssl._create_unverified_context(), timeout=30)
    conn.request("GET", "/agent/ca.pem")
    resp = conn.getresponse()
    pem = resp.read().decode()
    conn.close()
    assert resp.status == 200, resp.status
    der = ssl.PEM_cert_to_DER_cert(pem)
    assert hashlib.sha256(der).hexdigest() == fingerprint, "CA fingerprint differs from the token's"
    return pem


class FakeAgent:
    """Speaks protocol v1 like a MADMIN agent: enrollment with a CSR, reports
    over mTLS, the session channel on request."""

    CAPS = {"agent.ping": 1, "backup.run": 1, "support.ui.open": 2, "support.ui.close": 1}
    FEATURES: list = []

    def __init__(self, token: str, workdir: Path, facts: dict):
        from cryptography.hazmat.primitives.asymmetric import ec
        t = decode_token(token)
        self.url, self.token_id, self.secret = t["u"], t["i"], t["s"]
        self.dir = Path(workdir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.ca_path = self.dir / "ca.pem"
        self.ca_path.write_text(fetch_ca(self.url, t["f"]))
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.facts = facts
        self.seq = 0
        self.instance_id = None
        self.results = []      # [{id, result}] until acknowledged
        self.running = []
        # state.support beyond the open accesses: {consent, standing, rejected}
        self.support = {"consent": None, "standing": {"ui": False, "ssh": False}, "rejected": []}

    # TLS
    def _ctx(self, client_cert=True) -> ssl.SSLContext:
        ctx = ssl.create_default_context(cafile=str(self.ca_path))   # hostname checked
        if client_cert:
            ctx.load_cert_chain(str(self.dir / "cert.pem"), str(self.dir / "key.pem"))
        return ctx

    def post(self, path, body, client_cert=True, headers=None, raw_body=None, method="POST"):
        u = urllib.parse.urlparse(self.url)
        conn = http.client.HTTPSConnection(u.hostname, u.port, context=self._ctx(client_cert), timeout=60)
        data = raw_body if raw_body is not None else None if body is None else json.dumps(body).encode()
        conn.request(method, path, body=data, headers={"Content-Type": "application/json", **(headers or {})})
        resp = conn.getresponse()
        content = resp.read()
        conn.close()
        try:
            payload = json.loads(content) if content else None
        except ValueError:
            payload = content.decode(errors="replace")
        return resp.status, payload, dict(resp.getheaders())

    def get(self, path, client_cert=True):
        return self.post(path, None, client_cert=client_cert, method="GET")

    def csr(self) -> str:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.x509.oid import NameOID
        return (x509.CertificateSigningRequestBuilder()
                .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "madmin-agent")]))
                .sign(self.key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode())

    def enroll(self, secret=None, protocol=1):
        from cryptography.hazmat.primitives import serialization
        status, out, _ = self.post("/agent/enroll", {"token_id": self.token_id, "secret": secret or self.secret,
                                                     "csr": self.csr(), "protocol": protocol,
                                                     "facts": self.facts}, client_cert=False)
        if status != 200:
            return status, out
        self.instance_id = out["instance_id"]
        (self.dir / "cert.pem").write_text(out["cert_pem"])
        key = self.dir / "key.pem"
        key.write_bytes(self.key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                               serialization.NoEncryption()))
        key.chmod(0o600)
        self.enrollment = out
        return status, out

    @property
    def caps_digest(self) -> str:
        return hashlib.sha256(json.dumps({"c": self.CAPS, "f": sorted(self.FEATURES)}, sort_keys=True,
                                         separators=(",", ":")).encode()).hexdigest()

    @property
    def facts_digest(self) -> str:
        return hashlib.sha256(json.dumps(self.facts, sort_keys=True).encode()).hexdigest()

    def report(self, lists=False, wait_429=True, **extra):
        """One report; results stay until acknowledged. (status, answer).

        nginx allows 30 reports a minute per certificate (burst 10): a real
        agent sends one every next_in >= 5 s, the tests faster. With wait_429
        a 429 is waited out (the bucket gains one every 2 s) and sent again."""
        self.seq += 1
        body = {"v": 1, "instance_id": self.instance_id, "revision_min": 1, "revision_max": 1, "seq": self.seq,
                "caps_digest": self.caps_digest, "facts_digest": self.facts_digest,
                "stats": {"cpu_percent": 2.5, "mem_percent": 30.0, "disk_percent": 41.0},
                "state": {"commands": {"running": list(self.running)},
                          "support": {"ui": [], "ssh": {"open": False}, **self.support},
                          "licenses": [], "ca": []},
                "results": list(self.results)}
        if lists:
            body.update(capabilities=self.CAPS, features=self.FEATURES, facts=self.facts)
        body.update(extra)
        for _ in range(30):
            status, out, headers = self.post("/agent/report", body)
            if status != 429 or not wait_429:
                break
            time.sleep(2.2)
        if status == 200 and isinstance(out, dict):
            acked = set((out.get("ack") or {}).get("results") or [])
            self.results = [r for r in self.results if r["id"] not in acked]
        return status, out, headers

    def answer(self, cmd_id: str, result: dict) -> None:
        self.results.append({"id": cmd_id, "result": result})

    def session_url(self) -> str:
        u = urllib.parse.urlparse(self.url)
        return f"wss://{u.hostname}:{u.port}/agent/session"

    async def open_session(self):
        from websockets.asyncio.client import connect
        return await connect(self.session_url(), ssl=self._ctx(), max_size=1024 * 1024, open_timeout=30)


FACTS = {"hostname": "fw-e2e", "version": "2.43.0", "build": "e2e0000", "layout": 1, "os": "Ubuntu 26.04 LTS",
         "machine_id": uuid.uuid4().hex, "kernel": "6.17.0-5-generic",
         "interfaces": [{"name": "eth0", "ipv4": ["10.99.0.1/24"]}]}


def enroll_agent(admin, tmp_path_factory, name, group_id=None, **token_fields):
    """A token from the UI, enrollment, and the first two reports (the manager
    asks for the lists, the second carries them)."""
    body = {"name": name, "description": "e2e", **token_fields}
    if group_id:
        body["group_id"] = group_id
    _, tok = api("POST", "/api/enrollment/tokens", admin, body, expect=201)
    agent = FakeAgent(tok["token"], tmp_path_factory.mktemp(name), dict(FACTS, hostname=name))
    status, out = agent.enroll()
    assert status == 200, out
    agent.token = tok["token"]
    # First report: the manager asks for the lists; the second carries them
    status, first, _ = agent.report()
    assert status == 200, first
    status, second, _ = agent.report(lists=True)
    assert status == 200 and "want" not in second, second
    return agent
