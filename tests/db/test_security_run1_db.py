"""Regressions for the manager security audit run-1 (availability leads).

- Lead 1: instance_address history is bounded per instance (record_addresses prune).
- Lead 2: the OsvQuery cache is pruned by age (_prune_osv_cache).
"""
from datetime import datetime, timedelta

import pytest
from sqlalchemy import func
from sqlmodel import select

from manager.instances import service as isvc
from manager.inventory import osv
from manager.models import InstanceAddress, OsvQuery
from dbhelpers import make_instance


def _facts(addrs):
    return {"interfaces": [{"name": "eth0", "ipv4": list(addrs)}]}


async def _addr_count(session, iid):
    return (await session.execute(
        select(func.count()).select_from(InstanceAddress).where(InstanceAddress.instance_id == iid)
    )).scalar_one()


@pytest.mark.asyncio
async def test_address_history_is_bounded(session):
    inst = await make_instance(session)
    # Each report brings 60 fresh fabricated addresses; the previous ones flip to
    # non-current history. Without a lifetime cap this would grow ~60*N.
    for i in range(40):
        addrs = [f"10.{i}.{j}.1" for j in range(60)]
        await isvc.record_addresses(session, inst, None, _facts(addrs))
        await session.commit()
    total = await _addr_count(session, inst.id)
    assert total <= isvc._MAX_HISTORY, f"history unbounded: {total} > {isvc._MAX_HISTORY}"
    # the most recent report's addresses are still current (live set preserved)
    current = (await session.execute(
        select(func.count()).select_from(InstanceAddress)
        .where(InstanceAddress.instance_id == inst.id, InstanceAddress.current == True)  # noqa: E712
    )).scalar_one()
    assert current == 60


@pytest.mark.asyncio
async def test_osv_cache_pruned_by_age(session):
    import uuid
    tag = uuid.uuid4().hex[:8]
    now = datetime.utcnow()
    fkey, skey = f"PyPI|real-{tag}|1.0", f"PyPI|fab-{tag}|9.9"
    session.add(OsvQuery(key=fkey, vulns_json="[]", queried_at=now))
    session.add(OsvQuery(key=skey, vulns_json="[]",
                         queried_at=now - osv.OSVQUERY_TTL - timedelta(days=1)))
    await session.commit()
    await osv._prune_osv_cache()
    keys = set((await session.execute(select(OsvQuery.key))).scalars().all())
    assert fkey in keys, "fresh entry must survive"
    assert skey not in keys, "stale entry must be pruned"
