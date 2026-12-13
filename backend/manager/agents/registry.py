"""
What the manager knows about live agents (in memory: the manager runs as one
process). Nothing here is persisted: after a restart every instance is
offline until its next report.

- AgentState: what the last report said (capabilities, when it came, when
  the next one is due), plus what the manager wants from that instance at
  its next report (want, open_session, a shorter next_in).
- AgentSession: the WSS /agent/session of an instance, open only while the
  manager needs it (support). One per instance and the newest wins: an agent
  whose previous socket is still half-open on our side replaces it at once
  (the old one is closed with 4409).

An instance is online while its reports keep coming (the last one within
three times the next_in it was given) or while its session is open.
"""
import asyncio
import logging
import re
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, Optional, Set

from fastapi import WebSocket

from . import protocol

logger = logging.getLogger(__name__)

# A report is late after 3 * next_in, plus this margin (network, a slow answer)
ONLINE_MARGIN = 15
# How long the manager keeps asking for a session it wanted, and how long a
# session nobody uses stays open
SESSION_WANT_SECONDS = 180
# A page about the instance was open: reports come every FAST_NEXT_IN for this long
WATCH_SECONDS = 120


@dataclass(eq=False)
class AgentSession:
    instance_id: str
    ws: WebSocket
    source_ip: str
    connected_at: datetime = field(default_factory=datetime.utcnow)
    outbox: asyncio.Queue = field(default_factory=lambda: asyncio.Queue(maxsize=1000))
    last_used: float = field(default_factory=time.monotonic)

    def send(self, text: str) -> bool:
        try:
            self.outbox.put_nowait(text)
        except asyncio.QueueFull:
            logger.warning("Session outbox of %s full: frame dropped", self.instance_id)
            return False
        self.last_used = time.monotonic()
        return True

    async def close(self, code: int, reason: str = "") -> None:
        try:
            await self.ws.close(code=code, reason=reason[:100])
        except Exception:
            pass


@dataclass(eq=False)
class AgentState:
    instance_id: str
    source_ip: str = ""
    capabilities: Dict[str, int] = field(default_factory=dict)   # command -> version
    features: Set[str] = field(default_factory=set)
    caps_digest: str = ""
    revision: int = protocol.PROTOCOL_REVISION
    # Link mode of the last report (protocol.LINK_MODES)
    mode: str = protocol.MODE_MANAGED
    # TLS key exchange group of the last report, as nginx saw it ($ssl_curve):
    # "X25519MLKEM768" is hybrid post-quantum, "X25519" classic; "" unknown
    tls_group: str = ""
    connected_at: datetime = field(default_factory=datetime.utcnow)   # first report of this online streak
    last_report: float = 0.0          # monotonic
    next_in: int = 60
    state_digest: str = ""
    reconciled_at: float = 0.0
    # Asked for in the next answer (protocol.WANT_*)
    want: dict = field(default_factory=dict)
    watched_until: float = 0.0
    session_wanted_until: float = 0.0
    # An operator's open support request, sent in every answer until it is
    # closed (answer.support_request): {id, operator, reason, kinds, expires_at}
    support_request: Optional[dict] = None
    # Fine stats history from the last report that carried one: (monotonic, hours, data)
    stats_detail: Optional[tuple] = None
    session: Optional[AgentSession] = None

    def supports(self, name: str, min_version: int = 1) -> bool:
        return self.capabilities.get(name, 0) >= min_version

    def reporting(self, now: Optional[float] = None) -> bool:
        now = time.monotonic() if now is None else now
        return bool(self.last_report) and now - self.last_report < 3 * self.next_in + ONLINE_MARGIN

    def online(self, now: Optional[float] = None) -> bool:
        return self.session is not None or self.reporting(now)


_TLS_GROUP_RE = re.compile(r"[A-Za-z0-9_.:-]{1,48}")


def tls_group(raw: str) -> str:
    """The group name nginx passed (X-SSL-Group), "" if missing or odd."""
    raw = (raw or "").strip()
    return raw if _TLS_GROUP_RE.fullmatch(raw) else ""


def tls_pq(group: str) -> bool:
    """A hybrid or pure ML-KEM group (X25519MLKEM768, SecP256r1MLKEM768,
    SecP384r1MLKEM1024, MLKEM768...): the key exchange resists a quantum
    attacker recording the traffic today."""
    return "MLKEM" in group.upper()


class Registry:
    def __init__(self) -> None:
        self._states: Dict[str, AgentState] = {}
        # (instance id, cmd id) -> future resolved with the cmd_result payload
        self._waiters: Dict[tuple, asyncio.Future] = {}
        # instance id -> event set when a session registers
        self._session_events: Dict[str, asyncio.Event] = {}

    # --- Reports ---

    def state(self, instance_id: str) -> AgentState:
        """The entry of an instance that is reporting (created at its first report)."""
        st = self._states.get(instance_id)
        if st is None:
            st = self._states[instance_id] = AgentState(instance_id=instance_id)
        return st

    def get(self, instance_id: str) -> Optional[AgentState]:
        """The instance's state if it is online, else None."""
        st = self._states.get(instance_id)
        return st if st is not None and st.online() else None

    def known(self, instance_id: str) -> Optional[AgentState]:
        """The last state reported since this manager started, online or not."""
        return self._states.get(instance_id)

    def is_online(self, instance_id: str) -> bool:
        return self.get(instance_id) is not None

    def online_ids(self) -> Set[str]:
        now = time.monotonic()
        return {i for i, st in self._states.items() if st.online(now)}

    def watch(self, instance_id: str) -> None:
        """Someone is looking at this instance: its reports come more often for a while."""
        st = self._states.get(instance_id)
        if st is not None:
            st.watched_until = time.monotonic() + WATCH_SECONDS

    def want(self, instance_id: str, key: str, value=True) -> None:
        st = self._states.get(instance_id)
        if st is not None:
            st.want[key] = value

    def want_session(self, instance_id: str, seconds: int = SESSION_WANT_SECONDS) -> None:
        st = self.state(instance_id)
        st.session_wanted_until = max(st.session_wanted_until, time.monotonic() + seconds)

    def forget(self, instance_id: str) -> None:
        self._states.pop(instance_id, None)

    # --- Sessions ---

    def session(self, instance_id: str) -> Optional[AgentSession]:
        st = self._states.get(instance_id)
        return st.session if st is not None else None

    def sessions(self) -> list:
        return [st.session for st in self._states.values() if st.session is not None]

    async def register_session(self, sess: AgentSession) -> None:
        st = self.state(sess.instance_id)
        old, st.session = st.session, sess
        event = self._session_events.pop(sess.instance_id, None)
        if event is not None:
            event.set()
        if old is not None:
            logger.info("Instance %s: new session, the previous one replaced", sess.instance_id)
            await old.close(protocol.CLOSE_SUPERSEDED, "superseded")

    def unregister_session(self, sess: AgentSession) -> None:
        st = self._states.get(sess.instance_id)
        if st is not None and st.session is sess:
            st.session = None

    async def wait_session(self, instance_id: str, timeout: float) -> Optional[AgentSession]:
        """The instance's session, asked for and waited up to `timeout` seconds."""
        sess = self.session(instance_id)
        if sess is not None:
            return sess
        self.want_session(instance_id)
        event = self._session_events.setdefault(instance_id, asyncio.Event())
        try:
            await asyncio.wait_for(event.wait(), timeout)
        except asyncio.TimeoutError:
            return None
        return self.session(instance_id)

    async def disconnect(self, instance_id: str, code: int, reason: str = "") -> None:
        """Revoked, suspended or re-enrolled: the session closes and what the
        reports said is forgotten (the next report, if any, starts over)."""
        st = self._states.pop(instance_id, None)
        if st is not None and st.session is not None:
            await st.session.close(code, reason)

    # --- Waiting for results ---
    # Keyed by instance and command id: a result resolves a waiter only when
    # it comes from the instance the command was sent to.

    def waiter(self, instance_id: str, cmd_id: str) -> asyncio.Future:
        key = (instance_id, cmd_id)
        fut = self._waiters.get(key)
        if fut is None or fut.done():
            fut = asyncio.get_running_loop().create_future()
            self._waiters[key] = fut
            # A caller that gives up (wait_for timeout cancels the future) must
            # not leave the entry behind until a result that may never come
            fut.add_done_callback(lambda f, k=key: self._forget(k, f))
        return fut

    def _forget(self, key: tuple, fut: asyncio.Future) -> None:
        if self._waiters.get(key) is fut:
            del self._waiters[key]

    def resolve(self, instance_id: str, cmd_id: str, payload: dict) -> None:
        fut = self._waiters.pop((instance_id, cmd_id), None)
        if fut is not None and not fut.done():
            fut.set_result(payload)

    def drop_waiter(self, instance_id: str, cmd_id: str) -> None:
        self._waiters.pop((instance_id, cmd_id), None)

    def has_waiters(self, instance_id: str) -> bool:
        return any(k[0] == instance_id for k in self._waiters)


registry = Registry()
