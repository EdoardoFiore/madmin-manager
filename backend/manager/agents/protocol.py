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
import hashlib
import json
import time
import uuid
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
#   state                  {support, licenses, commands {running}, ca, update, kernel};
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
