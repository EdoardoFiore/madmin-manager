"""
Instances: facts, address history, link modes, revocation.
"""
import json
import logging
from datetime import datetime
from typing import Iterable, Optional, Tuple

from sqlalchemy import delete, func, update
from sqlmodel import select

from manager.models import (AgentCertificate, Command, Finding, Instance, InstanceAddress, InstanceInventory,
                            InventoryChange, License, SupportRequest, SupportSession)
from manager.agents import protocol
from manager.agents.registry import registry

logger = logging.getLogger(__name__)

_MAX_FACTS = 64 * 1024
# Interface addresses taken from one report: every new one is a history row
# that stays, so a report must not be able to add thousands at a time
_MAX_ADDRESSES = 64
# Lifetime cap on the stored address history per instance. The per-report cap
# above bounds a single report, but without this a managed instance could grow
# its instance_address history in the shared DB without end (and make
# record_addresses re-read an ever-larger set each report). Current rows (the
# live set, ~_MAX_ADDRESSES + 1 source) are always kept; the oldest non-current
# history beyond the cap is pruned. (security audit run-1, lead 1)
_MAX_HISTORY = 512


def _clip(value, n: int) -> str:
    return str(value or "")[:n]


def _interface_addresses(facts: dict) -> Iterable[Tuple[str, str]]:
    found = 0
    interfaces = facts.get("interfaces")
    for iface in interfaces if isinstance(interfaces, list) else []:
        if not isinstance(iface, dict):
            continue
        name = _clip(iface.get("name"), 50)
        ipv4 = iface.get("ipv4")
        addrs = [_clip(a, 64) for a in (ipv4 if isinstance(ipv4, list) else [])]
        if iface.get("ipv6"):
            addrs.append(_clip(iface["ipv6"], 64))
        for addr in addrs:
            if found >= _MAX_ADDRESSES:
                return
            found += 1
            yield name, addr


async def record_addresses(session, instance: Instance, source_ip: Optional[str],
                           facts: Optional[dict]) -> None:
    """Upsert the seen addresses; those no longer seen stop being current
    (kept as history)."""
    if facts is not None and len(json.dumps(facts)) > _MAX_FACTS:
        facts = None   # ignored by apply_facts too
    now = datetime.utcnow()
    seen = set()
    if source_ip:
        seen.add(("source", "", source_ip[:64]))
    if facts is not None:
        seen.update(("interface", n, a) for n, a in _interface_addresses(facts))
    rows = (await session.execute(
        select(InstanceAddress).where(InstanceAddress.instance_id == instance.id)
    )).scalars().all()
    by_key = {(r.kind, r.interface, r.address): r for r in rows}
    for key in seen:
        row = by_key.get(key)
        if row is None:
            session.add(InstanceAddress(instance_id=instance.id, kind=key[0], interface=key[1],
                                        address=key[2], first_seen=now, last_seen=now))
            if key[0] == "source" and instance.last_ip and instance.last_ip != key[2]:
                logger.info("Instance %s (%s) now connects from %s (was %s)",
                            instance.name, instance.id, key[2], instance.last_ip)
        else:
            row.last_seen = now
            row.current = True
            session.add(row)
    for key, row in by_key.items():
        if key in seen or not row.current:
            continue
        # A new source IP replaces the old one; interfaces are replaced only
        # when facts were reported in this update
        if (key[0] == "source" and source_ip) or (key[0] == "interface" and facts is not None):
            row.current = False
            session.add(row)
    if source_ip:
        instance.last_ip = source_ip[:45]
    await _prune_address_history(session, instance.id)


async def _prune_address_history(session, instance_id: str) -> None:
    """Keep the address history bounded per instance: never prune current rows,
    delete the oldest non-current rows beyond _MAX_HISTORY (security audit lead 1)."""
    await session.flush()   # make this report's new/flipped rows visible to the count
    total = (await session.execute(
        select(func.count()).select_from(InstanceAddress)
        .where(InstanceAddress.instance_id == instance_id)
    )).scalar_one()
    if total <= _MAX_HISTORY:
        return
    # oldest non-current rows first; delete only enough to get back under the cap
    victims = (await session.execute(
        select(InstanceAddress.id)
        .where(InstanceAddress.instance_id == instance_id, InstanceAddress.current == False)  # noqa: E712
        .order_by(InstanceAddress.last_seen.asc())
        .limit(total - _MAX_HISTORY)
    )).scalars().all()
    if victims:
        await session.execute(delete(InstanceAddress).where(InstanceAddress.id.in_(victims)))


def apply_facts(instance: Instance, facts: dict) -> None:
    raw = json.dumps(facts)
    if len(raw) > _MAX_FACTS:
        logger.warning("Facts of %s too large (%d bytes): ignored", instance.id, len(raw))
        return
    try:
        old_kernel = json.loads(instance.facts_json or "{}").get("kernel")
    except ValueError:
        old_kernel = None
    if old_kernel and facts.get("kernel") and facts.get("kernel") != old_kernel:
        # Another kernel running: its findings change (and whether a reboot is worth it)
        from manager.inventory import osv
        osv.mark_dirty(instance.id)
    instance.facts_json = raw
    instance.hostname = _clip(facts.get("hostname"), 255)
    instance.machine_id = _clip(facts.get("machine_id"), 64)
    instance.madmin_version = _clip(facts.get("version"), 30)
    instance.build = _clip(facts.get("build"), 40)
    layout = facts.get("layout")
    instance.layout = layout if isinstance(layout, int) and not isinstance(layout, bool) else 0
    instance.os = _clip(facts.get("os"), 100)


async def clone_suspects(session, instance: Instance) -> list:
    """Other active instances with the same machine-id (a cloned VM)."""
    if not instance.machine_id:
        return []
    rows = (await session.execute(select(Instance.id, Instance.name).where(
        Instance.machine_id == instance.machine_id, Instance.id != instance.id,
        Instance.status == "active",
    ))).all()
    return [{"id": r[0], "name": r[1]} for r in rows]


async def revoke_certificates(session, instance_id: str) -> None:
    await session.execute(update(AgentCertificate).where(
        AgentCertificate.instance_id == instance_id, AgentCertificate.revoked == False  # noqa: E712
    ).values(revoked=True))


async def close_support_sessions(session, instance_id: str, by: str) -> None:
    from manager.support.service import stop_listener
    rows = (await session.execute(select(SupportSession).where(
        SupportSession.instance_id == instance_id, SupportSession.status == "open"
    ))).scalars().all()
    for s in rows:
        stop_listener(s.id)
        s.status = "closed"
        s.closed_at = datetime.utcnow()
        s.closed_by = by
        session.add(s)
    await session.execute(update(SupportRequest).where(
        SupportRequest.instance_id == instance_id, SupportRequest.status == "open"
    ).values(status="cancelled", closed_at=datetime.utcnow()))
    known = registry.known(instance_id)
    if known is not None:
        known.support_request = None


async def suspend_instance(session, instance: Instance, by: str) -> None:
    """No connection and no command until resumed; the instance keeps its
    identity (it may still renew its certificate). Support sessions close."""
    instance.status = "suspended"
    session.add(instance)
    await close_support_sessions(session, instance.id, by)
    await session.commit()
    await registry.disconnect(instance.id, protocol.CLOSE_SUSPENDED, "suspended")
    logger.info("Instance %s (%s) suspended by %s", instance.name, instance.id, by)


async def resume_instance(session, instance: Instance, by: str) -> None:
    """Active again: the agent connects at its next attempt (within 15 minutes)."""
    instance.status = "active"
    session.add(instance)
    await session.commit()
    logger.info("Instance %s (%s) resumed by %s", instance.name, instance.id, by)


async def forget_managed_data(session, instance: Instance) -> None:
    """What only a managed instance shares, dropped when it goes presence-only
    or leaves: facts beyond protocol.PRESENCE_FACTS, stats, inventory and its
    history, findings, interface addresses, the support consent. Kept: name,
    group, labels, hostname, version, the source addresses, last seen."""
    try:
        facts = json.loads(instance.facts_json or "{}")
    except ValueError:
        facts = {}
    instance.facts_json = json.dumps(protocol.presence_facts(facts))
    instance.facts_digest = ""
    instance.machine_id = ""
    instance.stats_json = "{}"
    instance.stats_history_json = "{}"
    instance.support_consent_json = "{}"
    session.add(instance)
    for model in (InstanceInventory, InventoryChange, Finding):
        await session.execute(delete(model).where(model.instance_id == instance.id))
    await session.execute(delete(InstanceAddress).where(
        InstanceAddress.instance_id == instance.id, InstanceAddress.kind != "source"))
    known = registry.known(instance.id)
    if known is not None:
        known.stats_detail = None
        known.support_request = None


async def revoke_instance(session, instance: Instance, by: str, status: str = "revoked") -> None:
    """status: revoked (by an operator), decommissioned (the instance left),
    disconnected (left keeping the release repository: its repo certificate
    is issued by the caller after this)."""
    instance.status = status
    if status in ("decommissioned", "disconnected"):
        instance.left_at = datetime.utcnow()
        await forget_managed_data(session, instance)
    # Licenses live only with the manager (the instance refuses to leave
    # with one active; these are what its last word did not say)
    await session.execute(update(License).where(
        License.instance_id == instance.id, License.active == True  # noqa: E712
    ).values(active=False, revoked_at=datetime.utcnow()))
    # Commands still waiting would reach the instance if it enrolled again
    await session.execute(update(Command).where(
        Command.instance_id == instance.id, Command.status.in_(("queued", "sent"))
    ).values(status="failed", finished_at=datetime.utcnow(), error_code=protocol.ERR_PRECONDITION,
             error=f"istanza {status}"))
    session.add(instance)
    await revoke_certificates(session, instance.id)
    await close_support_sessions(session, instance.id, by)
    await session.commit()
    await registry.disconnect(instance.id, protocol.CLOSE_REVOKED, status)
    logger.info("Instance %s (%s) %s by %s", instance.name, instance.id, status, by)
