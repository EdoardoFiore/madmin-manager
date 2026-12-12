"""What a user may see (manager/scope.py): a partner its subtree, a customer
its group, superusers everything. Out of scope is 404, never 403."""
import uuid

import pytest
from fastapi import HTTPException
from sqlmodel import select

from core.auth.models import User
from manager import scope
from manager.models import Instance, InstanceGroup

from dbhelpers import make_instance


async def _group(session, kind, parent=None):
    g = InstanceGroup(name=f"{kind}-{uuid.uuid4().hex[:6]}", kind=kind, parent_id=parent.id if parent else None)
    session.add(g)
    await session.commit()
    return g


def _user(role, group=None, access="rw"):
    return User(username=f"{role}-{uuid.uuid4().hex[:6]}", hashed_password="x", role=role, access=access,
                group_id=group.id if group else None)


@pytest.fixture
async def tree(session):
    p = await _group(session, "partner")
    c1 = await _group(session, "customer", p)
    c2 = await _group(session, "customer", p)
    other = await _group(session, "customer")
    inst = {name: await make_instance(session, group_id=g.id if g else None)
            for name, g in (("p", p), ("c1", c1), ("c2", c2), ("other", other), ("none", None))}
    return {"p": p, "c1": c1, "c2": c2, "other": other, "inst": inst}


async def test_group_ids(session, tree):
    assert await scope.group_ids(session, _user("superuser")) is None
    assert await scope.group_ids(session, _user("partner", tree["p"])) == {tree["p"].id, tree["c1"].id, tree["c2"].id}
    assert await scope.group_ids(session, _user("customer", tree["c1"])) == {tree["c1"].id}
    assert await scope.group_ids(session, _user("customer")) == set()   # no group: nothing


async def test_filter_instances(session, tree):
    ids = {i.id for i in tree["inst"].values()}

    async def visible(user):
        q = scope.filter_instances(select(Instance.id), await scope.group_ids(session, user))
        return {r[0] for r in (await session.execute(q)).all()} & ids

    inst = tree["inst"]
    assert await visible(_user("superuser")) == ids
    assert await visible(_user("partner", tree["p"])) == {inst["p"].id, inst["c1"].id, inst["c2"].id}
    assert await visible(_user("customer", tree["c1"])) == {inst["c1"].id}
    assert await visible(_user("customer")) == set()


async def test_out_of_scope_is_404(session, tree):
    inst = tree["inst"]
    customer = _user("customer", tree["c1"])
    assert (await scope.get_instance(session, customer, inst["c1"].id)).id == inst["c1"].id
    for name in ("c2", "p", "other", "none"):
        with pytest.raises(HTTPException) as e:
            await scope.get_instance(session, customer, inst[name].id)
        assert e.value.status_code == 404
    partner = _user("partner", tree["p"])
    for name in ("other", "none"):
        with pytest.raises(HTTPException) as e:
            await scope.get_instance(session, partner, inst[name].id)
        assert e.value.status_code == 404
    with pytest.raises(HTTPException) as e:
        await scope.get_instance(session, _user("superuser"), str(uuid.uuid4()))
    assert e.value.status_code == 404


async def test_check_group(session, tree):
    partner = _user("partner", tree["p"])
    assert (await scope.check_group(session, partner, tree["c2"].id)).id == tree["c2"].id
    with pytest.raises(HTTPException) as e:
        await scope.check_group(session, partner, tree["other"].id)
    assert e.value.status_code == 400
    with pytest.raises(HTTPException) as e:
        await scope.check_group(session, partner, None)          # "no group": superusers only
    assert e.value.status_code == 403
    assert await scope.check_group(session, _user("superuser"), None) is None
