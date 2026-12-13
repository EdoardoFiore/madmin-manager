"""
MADMIN <-> MADMIN Manager wire protocol.

This file is kept IDENTICAL in both repositories (madmin: backend/core/manager/
protocol.py, madmin-manager: backend/manager/agents/protocol.py); the specification
is madmin-manager/docs/PROTOCOL.md. Any change is copied to the other side in
the same change.

Two channels, both HTTPS with the instance's client certificate:

- the report, POST /agent/report: the instance sends its state every
  `next_in` seconds (the manager decides, within CONFIG_LIMITS) and gets the
  commands queued for it in the answer. Nothing stays open between reports.
- the session, WSS /agent/session: opened by the instance only when the answer
  to a report asks for it (open_session), for what must happen now (support
  access, tunnels). JSON text frames:

    {"v": 1, "id": "<uuid>", "type": "<frame type>", "ts": <unix>, "payload": {...}}

Compatibility rules (normative, see docs/PROTOCOL.md):

- `v` is the major version of the report and of the frames. It is never
  bumped; a different major is refused (HTTP 400 / close 4400).
- Both sides speak a range of revisions (PROTOCOL_REVISION_MIN..PROTOCOL_REVISION);
  every report carries the agent's range, the answer the revision chosen.
- An unknown frame type, field, `want` or config key is ignored. An unknown
  close code means "the session ended".
- Commands are versioned one by one: report.capabilities maps every command
  the agent implements to its version, and the manager never sends an
  argument the agent's version does not know. Arguments stay strict on the
  agent (unknown fields are rejected).
- What is not a command is announced as a feature (report.features, the
  answer's features): a side uses a feature only if the other announced it.
"""
import base64
import binascii
import hashlib
import json
import re
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, Optional, Tuple

# Major version of the report and of the session frames (`v`): never bumped
PROTOCOL_VERSION = 1
# Revisions this side speaks (additive changes in semantics)
PROTOCOL_REVISION_MIN = 1
PROTOCOL_REVISION = 1

# Largest report body and largest session frame either side accepts (bytes).
# Bulk data (backups, releases) never travels here: it has its own endpoints.
MAX_REPORT = 2 * 1024 * 1024
MAX_FRAME = 1024 * 1024
# What the agent puts in one report at most for command results; the rest
# waits for the next report
RESULTS_BUDGET = 1024 * 1024

# --- Report (POST /agent/report) ---
#
# Request (agent -> manager):
#   v, instance_id, revision_min, revision_max, seq
#   mode                   MODE_MANAGED (default when missing) or MODE_PRESENCE:
#                          see "Link modes" below
#   caps_digest            always; capabilities + features with it at the first
#                          report of the agent process and when wanted
#   stats                  {cpu_percent, mem_percent, disk_percent}
#   facts_digest           always; facts with it when they changed or are wanted
#   stats_history          every STATS_HISTORY_INTERVAL: the last 24 hours, at most
#                          STATS_HISTORY_POINTS points
#   stats_detail           when wanted: the last `hours`, a point a minute (at most 240)
#   state                  {support, licenses, commands {running}, ca, update, kernel,
#                          autoupdate (see "Automatic updates")};
#                          support: see "Support access" below
#   results                [{id, result}]: finished commands, until acknowledged
#   progress               [{id, progress}]: the last progress of running commands
#
# Answer (manager -> agent), HTTP 200:
#   v, revision, server_time, manager_version, features, config, next_in
#   ack                    {results: [ids]}: stored, not to be sent again
#   commands               [{id, name, args, operator, exp, timeout?}]
#   want                   {capabilities?: true, facts?: true, stats_detail?: {hours}}
#   open_session           true: open WSS /agent/session now
#   update_confirm?, kernel_confirm?, ca_bundle?
#   updates?               {ring, hold}: see "Automatic updates"
#   support_request?       {id, operator, reason, kinds, expires_at}: an operator asks
#                          for support access (see "Support access")
#
# Link modes. The customer chooses on the instance:
#   managed    everything in this protocol
#   presence   the manager only knows the instance is there: a report every
#              presence_interval with mode, caps_digest (+capabilities),
#              facts_digest (+facts restricted to PRESENCE_FACTS), state
#              {licenses, commands, ca, update, kernel} and results; no stats,
#              history, support or session. Only PRESENCE_COMMANDS run
#              (licenses, relocation); anything else is refused with
#              ERR_PRECONDITION.
# Leaving the manager is POST /agent/unenroll {keep_repo?, csr?}: with
# keep_repo the answer carries a certificate of scope CERT_SCOPE_REPO (same
# CA, CN = instance_id), good only for the release repository (/repo/);
# every other endpoint refuses it as revoked.
#
# Refusals: HTTP 403 {"code": "revoked"} (do not retry: wait for a new
# enrollment) or {"code": "suspended"} (keep everything, retry after
# SUSPENDED_RETRY); HTTP 400 {"code": "protocol"}; HTTP 429 (Retry-After).
# Anything else (another status, a body that is not this JSON) is a failure:
# retry with backoff.

REFUSED_REVOKED = "revoked"
REFUSED_SUSPENDED = "suspended"
REFUSED_PROTOCOL = "protocol"

SUSPENDED_RETRY = 900               # seconds between reports while suspended
NEXT_IN_RANGE = (5, 3600)           # accepted next_in, seconds
RETRY_AFTER_RANGE = (5, 3600)       # accepted wait of a 429, seconds
STATS_HISTORY_INTERVAL = 900        # coarse history (24 h) sent this often
STATS_HISTORY_POINTS = 96           # points of the coarse history

# Wanted in the next report (answer.want); unknown keys are ignored
WANT_CAPABILITIES = "capabilities"
WANT_FACTS = "facts"
WANT_STATS_DETAIL = "stats_detail"     # {"hours": 1..24}

# --- Session frames (WSS /agent/session; unknown types are ignored) ---
CMD = "cmd"                # manager -> agent: {name, args, operator, exp, timeout?}
CMD_PROGRESS = "cmd_progress"  # agent -> manager: {state, step?, percent?, message?}, same id
CMD_RESULT = "cmd_result"  # agent -> manager: {ok, data | error}, same id as the cmd

FRAME_TYPES = {CMD, CMD_PROGRESS, CMD_RESULT}

# cmd.exp: the agent does not start a command after it (delivery deadline).
# cmd.timeout: seconds the execution may take, lowered (never raised) to the
# agent's own limit for that command. A command that has started is listed
# in report.state.commands.running and is no longer subject to exp.

# --- Session close codes (WebSocket application range; unknown ones: ended) ---
CLOSE_DONE = 4000         # the manager no longer needs the session
CLOSE_PROTOCOL = 4400     # malformed frame / unsupported protocol version
CLOSE_REVOKED = 4401      # certificate unknown or instance revoked
CLOSE_SUSPENDED = 4403    # instance suspended by the manager
CLOSE_SUPERSEDED = 4409   # a newer session of the same instance replaced this one

# --- Commands (manager -> agent) ---
CMD_PING = "agent.ping"
CMD_INVENTORY = "inventory.refresh"
CMD_BACKUP_RUN = "backup.run"
CMD_SUPPORT_UI_OPEN = "support.ui.open"
CMD_SUPPORT_UI_CLOSE = "support.ui.close"
CMD_SUPPORT_SSH_GRANT = "support.ssh.grant"
CMD_SUPPORT_SSH_REVOKE = "support.ssh.revoke"
CMD_TUNNEL_OPEN = "tunnel.open"
CMD_LICENSE_INSTALL = "license.install"
CMD_LICENSE_REVOKE = "license.revoke"
CMD_MANAGER_RELOCATE = "manager.relocate"   # move to another address of the same manager (same CA)
CMD_UPDATE = "madmin.update"   # install a signed release the manager holds (madmin-update)
CMD_INVENTORY_GET = "inventory.get"   # one heavy section of the facts (facts.sections has its digest)
# OS actions (categories only: the manager never names a package or a command)
CMD_OS_REFRESH = "os.refresh"           # apt-get update, then new facts
CMD_OS_UPGRADE = "os.upgrade"           # {"scope": "security" | "all"}
CMD_OS_REBOOT = "os.reboot"             # {"delay_minutes", "reason"}; a new kernel boots once on trial
CMD_OS_REBOOT_CANCEL = "os.reboot.cancel"
CMD_OS_SERVICES_RESTART = "os.services.restart"   # {"services"?: [names]}: those needrestart lists
CMD_OS_AUTOUPDATE_SET = "os.autoupdate.set"       # {"time": "HH:MM", "tz", "randomize_minutes"}

# Link modes (report.mode) and what a presence-only instance still does
MODE_MANAGED = "managed"
MODE_PRESENCE = "presence"
LINK_MODES = (MODE_MANAGED, MODE_PRESENCE)
# licenses, and the manager's new address (the link itself)
PRESENCE_COMMANDS = (CMD_PING, CMD_LICENSE_INSTALL, CMD_LICENSE_REVOKE, CMD_MANAGER_RELOCATE)
# kernel: the running one, for kernel_confirm after a reboot on trial
PRESENCE_FACTS = ("hostname", "version", "build", "layout", "os", "os_id", "kernel")
# Certificates: full (every /agent/ endpoint) or repo (release repository only)
CERT_SCOPE_FULL = "full"
CERT_SCOPE_REPO = "repo"


def report_mode(body: Any) -> str:
    """The link mode a report declares (managed when missing or unknown)."""
    mode = body.get("mode") if isinstance(body, dict) else None
    return mode if mode in LINK_MODES else MODE_MANAGED


def presence_facts(facts: Any) -> Dict[str, Any]:
    """The facts a presence-only instance shares."""
    if not isinstance(facts, dict):
        return {}
    return {k: facts[k] for k in PRESENCE_FACTS if k in facts}


# Heavy sections of the facts, sent by digest and fetched with inventory.get
INVENTORY_SECTIONS = ("packages", "python", "upgrades")
OS_UPGRADE_SCOPES = ("security", "all")
REBOOT_DELAY_MAX = 1440

# Symbolic tunnel targets: the agent maps them to local endpoints, the manager can
# never name a host or port
TUNNEL_TARGETS = ("ui", "ssh")

# Support sessions (UI and SSH) last at most one day
SUPPORT_MINUTES_MIN = 5
SUPPORT_MINUTES_MAX = 1440

# --- Support access: the instance's customer allows it, the manager asks ---
#
# report.state.support:
#   ui        [usernames]: support accounts open on the instance
#   ssh       {open, expires_at}: the SSH grant
#   consent   {ui, ssh, until, request_id?, reason?} or null: what the customer
#             allowed, until (unix time, at most SUPPORT_CONSENT_HOURS_MAX
#             ahead); reason (at most SUPPORT_REASON_MAX): why, as the customer
#             wrote it or the request it answers said; the operator opening
#             access under it need not give one again
#   standing  {ui, ssh}: allowed until the customer changes it ("sempre consentita")
#   rejected  [request ids]: the last SUPPORT_REJECTED_KEEP requests refused
#
# answer.support_request {id, operator, reason, kinds, expires_at}: sent while
# an operator's request is open (at most SUPPORT_REQUEST_TTL); the instance
# shows it to its administrators, who allow (consent) or refuse it.
#
# support.ui.open and support.ssh.grant (version 2) are refused with
# "precondition" when support_allowance() gives None for their kind; under a
# consent the account or grant ends with it. The instance decides: the manager
# checks the same rule first only to answer the operator.
SUPPORT_KINDS = ("ui", "ssh")
SUPPORT_CONSENT_HOURS_MAX = 24
SUPPORT_REQUEST_TTL = 3600
SUPPORT_REJECTED_KEEP = 20
SUPPORT_REASON_MAX = 500

# --- Errors: {"ok": false, "error": {"code", "message"}} ---
# The manager acts on the code only; the message is for the operator.
ERR_UNSUPPORTED = "unsupported"     # command not implemented by this agent
ERR_INVALID_ARGS = "invalid_args"   # arguments refused by the command's model
ERR_EXPIRED = "expired"             # received after its exp
ERR_BUSY = "busy"                   # a limit is reached: retry later
ERR_TIMEOUT = "timeout"             # the execution took longer than allowed
ERR_PRECONDITION = "precondition"   # the instance is not in a state where it makes sense
ERR_FAILED = "failed"               # attempted, did not succeed (see the message)
ERR_INTERNAL = "internal"           # unexpected error on the agent

# --- Settings the manager pushes in the answer's config: (min, max, default) ---
# The agent clamps every value to its range and ignores unknown keys.
CONFIG_LIMITS = {
    "report_interval": (30, 600, 60),        # seconds between reports when nothing is going on
    "presence_interval": (300, 3600, 900),   # seconds between reports of a presence-only instance
    "facts_interval": (60, 3600, 300),       # seconds between facts checks
    "backoff_max": (30, 900, 60),            # longest wait after a failed report
}


class ProtocolError(ValueError):
    pass


def support_allowance(support: Any, kind: str, now: Optional[float] = None) -> Optional[float]:
    """Until when (unix time) support access of `kind` may last according to
    a report.state.support: inf with standing consent, the end of the consent,
    or None when the customer has not allowed it."""
    if not isinstance(support, dict) or kind not in SUPPORT_KINDS:
        return None
    standing = support.get("standing")
    if isinstance(standing, dict) and standing.get(kind) is True:
        return float("inf")
    consent = support.get("consent")
    if isinstance(consent, dict) and consent.get(kind) is True:
        until = consent.get("until")
        now = time.time() if now is None else now
        if isinstance(until, (int, float)) and not isinstance(until, bool) and until > now:
            return float(until)
    return None


def frame(type_: str, payload: Optional[Dict[str, Any]] = None, id_: Optional[str] = None) -> str:
    return json.dumps({
        "v": PROTOCOL_VERSION,
        "id": id_ or str(uuid.uuid4()),
        "type": type_,
        "ts": int(time.time()),
        "payload": payload or {},
    }, separators=(",", ":"))


def parse(raw) -> Dict[str, Any]:
    """A received session frame, checked for shape (not for a known type:
    callers ignore the types they do not handle). Raises ProtocolError."""
    if isinstance(raw, bytes):
        raise ProtocolError("binary frame on the session channel")
    if len(raw) > MAX_FRAME:
        raise ProtocolError("frame too large")
    try:
        msg = json.loads(raw)
    except json.JSONDecodeError:
        raise ProtocolError("frame is not JSON")
    if not isinstance(msg, dict):
        raise ProtocolError("frame is not an object")
    if msg.get("v") != PROTOCOL_VERSION:
        raise ProtocolError(f"unsupported protocol version {msg.get('v')!r}")
    if not isinstance(msg.get("type"), str) or not 1 <= len(msg["type"]) <= 32:
        raise ProtocolError("missing frame type")
    if not isinstance(msg.get("id"), str) or not 1 <= len(msg["id"]) <= 64:
        raise ProtocolError("missing frame id")
    if not isinstance(msg.get("payload"), dict):
        raise ProtocolError("payload is not an object")
    return msg


def parse_report(raw: bytes) -> Dict[str, Any]:
    """A report body (either side: the agent's request, the manager's answer),
    checked for shape. Raises ProtocolError."""
    if len(raw) > MAX_REPORT:
        raise ProtocolError("report too large")
    try:
        msg = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise ProtocolError("report is not JSON")
    if not isinstance(msg, dict):
        raise ProtocolError("report is not an object")
    if msg.get("v") != PROTOCOL_VERSION:
        raise ProtocolError(f"unsupported protocol version {msg.get('v')!r}")
    return msg


def dumps(obj: Dict[str, Any]) -> bytes:
    return json.dumps(obj, separators=(",", ":")).encode()


def negotiate_revision(peer_min, peer_max) -> Optional[int]:
    """The highest revision both sides speak, None if the ranges do not meet."""
    try:
        peer_min, peer_max = int(peer_min), int(peer_max)
    except (TypeError, ValueError):
        return None
    best = min(PROTOCOL_REVISION, peer_max)
    return best if best >= max(PROTOCOL_REVISION_MIN, peer_min) else None


def caps_digest(capabilities: Dict[str, int], features) -> str:
    """Digest of what the agent announces: it sends the lists only when this
    changes or when the manager does not know them."""
    return hashlib.sha256(json.dumps({"c": capabilities, "f": sorted(features)}, sort_keys=True,
                                     separators=(",", ":")).encode()).hexdigest()


def error_result(code: str, message: str) -> Dict[str, Any]:
    return {"ok": False, "error": {"code": code, "message": message}}


def error_parts(result: Dict[str, Any]) -> Tuple[str, str]:
    """(code, message) of a failed result."""
    err = result.get("error")
    if isinstance(err, dict):
        return str(err.get("code") or ERR_FAILED)[:30], str(err.get("message") or "")
    return ERR_FAILED, str(err or "")


def clamp_config(config: Any) -> Dict[str, int]:
    """The known keys of the answer's config, each clamped to its range."""
    out = {}
    if not isinstance(config, dict):
        return out
    for key, (lo, hi, _) in CONFIG_LIMITS.items():
        value = config.get(key)
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            out[key] = int(min(hi, max(lo, value)))
    return out


def clamp_seconds(value, bounds: Tuple[int, int], default: int) -> int:
    """next_in, Retry-After: a number of seconds within bounds."""
    try:
        seconds = int(float(str(value).strip()))
    except (TypeError, ValueError):
        return default
    return min(bounds[1], max(bounds[0], seconds))


# --- Release index (index.json + index.json.sig) ---
#
# The list of the releases a repository distributes, signed offline with a
# release key (scripts/sign-index.sh) like the releases themselves: Ed25519
# over the exact bytes of index.json, raw 64-byte signature in index.json.sig.
# The manager keeps it and serves it (GET /agent/index.json[.sig] with the
# instance certificate, /repo/index.json[.sig] for the release repository);
# every instance checks it with its own release keys, and the updater checks
# a release file against its entry (size and sha256 of the whole file)
# before opening it.
#
#   format       INDEX_FORMAT
#   serial       increases with every index; an instance never accepts a
#                lower one than the last it accepted
#   issued_at, expires   ISO 8601 UTC; an expired index is not used for
#                automatic installs
#   releases     [{release_id, version, file_sha256, file_size, channel
#                (stable | candidate), security (none | high | critical),
#                fixes [{id, component, severity}], published_at,
#                supported_until (date), withdrawn}]

INDEX_FORMAT = 1
INDEX_MAX = 1024 * 1024
INDEX_RELEASES_MAX = 500
INDEX_FIXES_MAX = 200
INDEX_VALIDITY_DAYS = 120
RELEASE_CHANNELS = ("stable", "candidate")
SECURITY_LEVELS = ("none", "high", "critical")
FIX_SEVERITIES = ("low", "medium", "high", "critical", "unknown")
RELEASE_ID_PATTERN = r"^[0-9A-Za-z.+_-]{1,80}$"
_RELEASE_ID_RE = re.compile(RELEASE_ID_PATTERN)
_VERSION_RE = re.compile(r"^\d{1,4}\.\d{1,4}\.\d{1,4}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_FIX_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,80}$")
_COMPONENT_RE = re.compile(r"^(madmin|os|python:[A-Za-z0-9._-]{1,80})$")


class ReleaseIndexError(ValueError):
    """An index.json that is not one."""


def iso_time(value: Any) -> float:
    """Epoch seconds of an ISO 8601 time or date (UTC when no zone)."""
    if not isinstance(value, str) or not 10 <= len(value) <= 40:
        raise ReleaseIndexError(f"data non valida: {value!r}")
    try:
        d = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise ReleaseIndexError(f"data non valida: {value!r}")
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone.utc)
    return d.timestamp()


def _entry(raw: Any) -> Dict[str, Any]:
    if not isinstance(raw, dict):
        raise ReleaseIndexError("voce di release non valida")
    rid = raw.get("release_id")
    if not isinstance(rid, str) or not _RELEASE_ID_RE.match(rid):
        raise ReleaseIndexError(f"release_id non valido: {rid!r}")
    version = raw.get("version")
    if not isinstance(version, str) or not _VERSION_RE.match(version) or not rid.startswith(version):
        raise ReleaseIndexError(f"{rid}: versione non valida")
    sha = raw.get("file_sha256")
    size = raw.get("file_size")
    if not isinstance(sha, str) or not _SHA256_RE.match(sha):
        raise ReleaseIndexError(f"{rid}: file_sha256 non valido")
    if not isinstance(size, int) or isinstance(size, bool) or not 0 < size <= 1024 ** 3:
        raise ReleaseIndexError(f"{rid}: file_size non valido")
    channel, security = raw.get("channel"), raw.get("security", "none")
    if channel not in RELEASE_CHANNELS:
        raise ReleaseIndexError(f"{rid}: channel non valido")
    if security not in SECURITY_LEVELS:
        raise ReleaseIndexError(f"{rid}: security non valido")
    fixes = raw.get("fixes", [])
    if not isinstance(fixes, list) or len(fixes) > INDEX_FIXES_MAX:
        raise ReleaseIndexError(f"{rid}: fixes non valido")
    clean_fixes = []
    for f in fixes:
        if not isinstance(f, dict) or not isinstance(f.get("id"), str) or not _FIX_ID_RE.match(f["id"]) \
                or not isinstance(f.get("component"), str) or not _COMPONENT_RE.match(f["component"]) \
                or f.get("severity", "unknown") not in FIX_SEVERITIES:
            raise ReleaseIndexError(f"{rid}: voce di fixes non valida")
        clean_fixes.append({"id": f["id"], "component": f["component"], "severity": f.get("severity", "unknown")})
    withdrawn = raw.get("withdrawn", False)
    if not isinstance(withdrawn, bool):
        raise ReleaseIndexError(f"{rid}: withdrawn non valido")
    published, supported = raw.get("published_at"), raw.get("supported_until")
    iso_time(published)
    iso_time(supported)
    return {"release_id": rid, "version": version, "file_sha256": sha, "file_size": size, "channel": channel,
            "security": security, "fixes": clean_fixes, "published_at": published,
            "supported_until": supported, "withdrawn": withdrawn}


def parse_index(raw: bytes) -> Dict[str, Any]:
    """The index, checked field by field (the signature is the caller's:
    it needs the release keys). Raises ReleaseIndexError."""
    if not isinstance(raw, (bytes, bytearray)) or len(raw) > INDEX_MAX:
        raise ReleaseIndexError("indice troppo grande")
    try:
        data = json.loads(raw)
    except ValueError:
        raise ReleaseIndexError("indice non leggibile (JSON)")
    if not isinstance(data, dict) or data.get("format") != INDEX_FORMAT:
        raise ReleaseIndexError("formato dell'indice non supportato")
    serial = data.get("serial")
    if not isinstance(serial, int) or isinstance(serial, bool) or serial < 1:
        raise ReleaseIndexError("serial non valido")
    issued, expires = iso_time(data.get("issued_at")), iso_time(data.get("expires"))
    if expires <= issued:
        raise ReleaseIndexError("scadenza precedente all'emissione")
    releases = data.get("releases")
    if not isinstance(releases, list) or len(releases) > INDEX_RELEASES_MAX:
        raise ReleaseIndexError("elenco delle release non valido")
    entries = [_entry(r) for r in releases]
    if len({e["release_id"] for e in entries}) != len(entries):
        raise ReleaseIndexError("release ripetuta nell'indice")
    return {"format": INDEX_FORMAT, "serial": serial, "issued_at": data["issued_at"], "expires": data["expires"],
            "releases": entries}


def index_entry(index: Dict[str, Any], release_id: str) -> Optional[Dict[str, Any]]:
    for e in index.get("releases") or []:
        if e["release_id"] == release_id:
            return e
    return None


def index_expired(index: Dict[str, Any], now: Optional[float] = None) -> bool:
    return iso_time(index["expires"]) <= (time.time() if now is None else now)


# --- Index draft: fixes suggested by the manager ---
#
# The draft the manager exports may carry, next to the index fields, the
# vulnerabilities of the MADMIN venv its scans found on the instances (status
# "Serve release MADMIN"):
#   suggested_fixes  [{id, component (python:<name>), severity,
#                      fixed_version, instances}]
# It is never part of a signed index (the instances, and a public repository,
# must not get the fleet's findings): sign-release.sh --index turns the ones
# the new release fixes (fixes_for: the manifest's python version not lower
# than fixed_version) into the entry's fixes and drops the list, sign-index.sh
# drops it, and the manager refuses an index that still carries it.

DRAFT_SUGGESTED = "suggested_fixes"
DRAFT_SUGGESTED_MAX = 2000
_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "unknown": 4}
_PY_VERSION_RE = re.compile(
    r"^v?(\d+(?:\.\d+)*)"
    r"(?:[-_.]?(a|b|c|rc|alpha|beta|pre|preview)[-_.]?(\d*))?"
    r"(?:[-_.]?(?:post|rev|r)[-_.]?(\d*))?"
    r"(?:[-_.]?dev[-_.]?(\d*))?"
    r"(?:\+[a-z0-9.]+)?$")


def pypi_name(name: Any) -> str:
    """A Python distribution name as PyPI compares it (PEP 503)."""
    return re.sub(r"[-_.]+", "-", str(name)).lower()


def py_version_key(version: Any) -> Optional[tuple]:
    """Sort key of a PyPI version (the common PEP 440 forms; no epoch), None
    when it is not one: a version that cannot be compared fixes nothing."""
    m = _PY_VERSION_RE.match(str(version).strip().lower())
    if not m:
        return None
    nums = [int(n) for n in m.group(1).split(".")]
    while len(nums) > 1 and nums[-1] == 0:
        nums.pop()
    tag, pre_n, post_n, dev_n = m.group(2), m.group(3), m.group(4), m.group(5)
    if tag:
        pre = ({"a": 0, "alpha": 0, "b": 1, "beta": 1}.get(tag, 2), int(pre_n or 0))
    elif dev_n is not None and post_n is None:
        pre = (-1, 0)                  # 1.0.dev1 < 1.0a1
    else:
        pre = (3, 0)
    post = int(post_n or 0) if post_n is not None else -1
    dev = int(dev_n or 0) if dev_n is not None else 1 << 62
    return tuple(nums), pre, post, dev


def suggested_fixes(raw: Any) -> list:
    """The draft's suggested_fixes, checked (wrong items dropped)."""
    out = []
    for s in raw[:DRAFT_SUGGESTED_MAX] if isinstance(raw, list) else []:
        if not isinstance(s, dict):
            continue
        fid, comp, fixed = s.get("id"), s.get("component"), s.get("fixed_version")
        if not isinstance(fid, str) or not _FIX_ID_RE.match(fid) or not isinstance(comp, str) \
                or not _COMPONENT_RE.match(comp) or not comp.startswith("python:") \
                or py_version_key(fixed) is None:
            continue
        n = s.get("instances")
        out.append({"id": fid, "component": comp,
                    "severity": s.get("severity") if s.get("severity") in FIX_SEVERITIES else "unknown",
                    "fixed_version": fixed,
                    "instances": n if isinstance(n, int) and not isinstance(n, bool) and n >= 0 else 0})
    return out


def fixes_for(suggested: Any, python: Any) -> list:
    """The index fixes [{id, component, severity}] of a release whose venv has
    these versions ({name: version}, manifest.python): the suggested fixes
    whose package it carries at fixed_version or newer. Most severe first."""
    have = {}
    for name, version in (python.items() if isinstance(python, dict) else ()):
        key = py_version_key(version) if isinstance(version, str) else None
        if key is not None:
            have[pypi_name(name)] = key
    fixes, seen = [], set()
    for s in suggested_fixes(suggested):
        mine = have.get(pypi_name(s["component"][len("python:"):]))
        if mine is None or mine < py_version_key(s["fixed_version"]) or (s["id"], s["component"]) in seen:
            continue
        seen.add((s["id"], s["component"]))
        fixes.append({"id": s["id"], "component": s["component"], "severity": s["severity"]})
    fixes.sort(key=lambda f: (_SEVERITY_RANK.get(f["severity"], 4), f["component"], f["id"]))
    return fixes[:INDEX_FIXES_MAX]


def security_for(fixes: list) -> str:
    """The security level the fixes call for: critical, high or none."""
    severities = {f.get("severity") for f in fixes if isinstance(f, dict)}
    return "critical" if "critical" in severities else "high" if "high" in severities else "none"


# --- Release signatures (manifest.json.sig, index.json.sig) ---
#
# A signature file is either the raw signature of one Ed25519 key (64 bytes:
# the only form updaters before MADMIN 2.52.0 read) or a container of
# several signatures, one per line after the first:
#   MADMIN-SIG 1
#   <alg> <key id> <base64 signature>
# alg: SIG_ALGS (ML-DSA pure, empty context), always over the exact bytes of
# the file; key id = first 16 hex of the sha256 of the DER public key
# (release-key.sh prints it). The signing scripts write the raw form when
# there is a single Ed25519 key, the container otherwise.
#
# A file is accepted when, for every algorithm the verifier has trusted keys
# of, a signature of that algorithm verifies with one of them
# (check_signatures). Trusting Ed25519 and ML-DSA keys therefore needs both
# signatures (hybrid: both algorithms must be broken to forge one), and the
# way from one to the other is a release signed by both that brings the new
# keys (scripts/release-keys/). Every verifier applies this rule: the
# updater (scripts/madmin-update, its own copy, standard library and
# openssl), the backend for the index, the manager for its uploads.

SIG_MAGIC = b"MADMIN-SIG 1\n"
SIG_MAX = 16384
SIG_ALGS = {"ed25519": 64, "ml-dsa-44": 2420, "ml-dsa-65": 3309, "ml-dsa-87": 4627}
# The OID of the AlgorithmIdentifier of a SubjectPublicKeyInfo, DER-encoded
_KEY_OIDS = {
    bytes.fromhex("06032b6570"): "ed25519",
    bytes.fromhex("0609608648016503040311"): "ml-dsa-44",
    bytes.fromhex("0609608648016503040312"): "ml-dsa-65",
    bytes.fromhex("0609608648016503040313"): "ml-dsa-87",
}
_KEY_ID_RE = re.compile(r"^[0-9a-f]{16}$")


class SignatureError(ValueError):
    """A signature file that is not one, or not signed as the rule asks."""


def _der_len(der: bytes, i: int) -> Tuple[int, int]:
    """(length, index of the content) of the DER element whose length byte is at i."""
    first = der[i]
    if first < 0x80:
        return first, i + 1
    n = first & 0x7F
    if not 1 <= n <= 3 or i + 1 + n > len(der):
        raise SignatureError("DER non valido")
    return int.from_bytes(der[i + 1:i + 1 + n], "big"), i + 1 + n


def key_algorithm(der: bytes) -> Optional[str]:
    """SIG_ALGS name of a DER SubjectPublicKeyInfo, None when it is not a
    key of one of them."""
    try:
        if der[0] != 0x30:
            return None
        _, i = _der_len(der, 1)            # SubjectPublicKeyInfo
        if der[i] != 0x30:
            return None
        _, j = _der_len(der, i + 1)        # AlgorithmIdentifier
        if der[j] != 0x06:
            return None
        oid_len, k = _der_len(der, j + 1)
        return _KEY_OIDS.get(bytes(der[j:k + oid_len]))
    except (IndexError, SignatureError):
        return None


def key_id(der: bytes) -> str:
    return hashlib.sha256(der).hexdigest()[:16]


def parse_signatures(raw: bytes) -> list:
    """[(alg, key id or "", signature)] of a signature file. Raises SignatureError."""
    if not isinstance(raw, (bytes, bytearray)) or len(raw) > SIG_MAX:
        raise SignatureError("firma troppo grande")
    if not raw.startswith(SIG_MAGIC):
        if len(raw) != SIG_ALGS["ed25519"]:
            raise SignatureError("firma non riconosciuta")
        return [("ed25519", "", bytes(raw))]
    out = []
    for line in raw[len(SIG_MAGIC):].decode("ascii", "replace").splitlines():
        if not line.strip():
            continue
        parts = line.split()
        if len(parts) != 3 or parts[0] not in SIG_ALGS or not _KEY_ID_RE.match(parts[1]):
            raise SignatureError("riga di firma non valida")
        try:
            sig = base64.b64decode(parts[2], validate=True)
        except (ValueError, binascii.Error):
            raise SignatureError("firma non in base64")
        if len(sig) != SIG_ALGS[parts[0]]:
            raise SignatureError(f"firma {parts[0]} di lunghezza errata")
        out.append((parts[0], parts[1], sig))
    if not out:
        raise SignatureError("nessuna firma")
    return out


def build_signatures(items: list) -> bytes:
    """The signature file of [(alg, key id, signature)]: raw for a single
    Ed25519 signature, the container otherwise."""
    if len(items) == 1 and items[0][0] == "ed25519":
        return bytes(items[0][2])
    lines = [f"{alg} {kid} {base64.b64encode(sig).decode()}" for alg, kid, sig in items]
    return SIG_MAGIC + ("\n".join(lines) + "\n").encode()


def check_signatures(raw: bytes, keys: list, verify) -> list:
    """The names of the trusted keys that signed (one per algorithm), when
    the file is signed as the rule asks. keys: [(name, alg, key id, key)];
    verify(key, alg, signature) -> bool over the signed data. Raises
    SignatureError."""
    sigs = parse_signatures(raw)
    families = sorted({k[1] for k in keys if k[1] in SIG_ALGS})
    if not families:
        raise SignatureError("nessuna chiave di release fidata")
    signers = []
    for alg in families:
        found = None
        for s_alg, s_kid, sig in sigs:
            if s_alg != alg:
                continue
            for name, k_alg, k_id, key in keys:
                if k_alg == alg and (not s_kid or s_kid == k_id) and verify(key, alg, sig):
                    found = name
                    break
            if found:
                break
        if found is None:
            raise SignatureError(f"manca una firma {alg} valida di una chiave fidata")
        signers.append(found)
    return signers


# --- Automatic updates (security, end of support) ---
#
# An instance with a repository (managed, presence, disconnected) installs by
# itself, from the repository's signed index and never anything it does not
# list:
#   security   the newest release newer than its own with security != none
#              (stable, or candidate where /etc/madmin/channel says so), in
#              the first night window on or after published_at + ring days
#   eol        once its own release is past supported_until + EOL_GRACE_DAYS:
#              the newest release newer than its own, in the next window; the
#              customer may postpone it once by EOL_POSTPONE_DAYS
# The night window is the instance's apt-daily-upgrade time, minutes spread
# per instance. The answer to a report may carry
#   updates    {ring, hold: [release_id]}: ring 0 (canaries) to
#              UPDATE_RINGS_MAX - 1; hold = releases not to install
#              automatically for now, honoured until UPDATE_HOLD_MAX_DAYS
#              after their published_at, never longer
# Without it (disconnected, or an older manager) ring = update_ring(id).
# The report's state.autoupdate says what is planned and what happened last:
#   {planned: {release_id, reason, at} | null, last: {release_id, reason, at, result} | null}

UPDATE_RINGS_DEFAULT = 4
UPDATE_RINGS_MAX = 8
UPDATE_HOLD_MAX_DAYS = 7
EOL_WARN_DAYS = 30
EOL_GRACE_DAYS = 14
EOL_POSTPONE_DAYS = 14
AUTOUPDATE_REASONS = ("security", "eol")


def is_canary(value: Any) -> bool:
    """The manager label canary of an instance (any value but missing, empty,
    0, false, no, off): ring 0 of the automatic updates and first in a
    rollout."""
    return value is not None and str(value).strip().lower() not in ("", "0", "false", "no", "off")


def update_ring(instance_id: str, rings: int = UPDATE_RINGS_DEFAULT, canary: bool = False) -> int:
    """Ring of an instance: 0 for canaries, the others spread over 1..rings-1."""
    rings = max(1, min(UPDATE_RINGS_MAX, int(rings)))
    if canary or rings == 1:
        return 0
    return 1 + int(hashlib.sha256(instance_id.encode()).hexdigest()[:8], 16) % (rings - 1)


def parse_updates(raw: Any) -> Optional[Dict[str, Any]]:
    """The answer's updates: {ring, hold}, or None when missing or wrong."""
    if not isinstance(raw, dict):
        return None
    ring = raw.get("ring")
    if not isinstance(ring, int) or isinstance(ring, bool) or not 0 <= ring < UPDATE_RINGS_MAX:
        return None
    hold = raw.get("hold") if isinstance(raw.get("hold"), list) else []
    return {"ring": ring, "hold": [h for h in hold[:INDEX_RELEASES_MAX]
                                   if isinstance(h, str) and _RELEASE_ID_RE.match(h)]}
