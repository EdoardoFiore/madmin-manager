"""Shared by the e2e tests, once per run: the superuser's token, a partner
with two customers and a user for each, an enrolled fake agent in the first
customer. nginx allows 10 logins a minute: every user logs in once."""
import uuid

import pytest

from manager_client import admin_login, api, enroll_agent, login

USER_PASSWORD = "E2e-User-2026!"


@pytest.fixture(scope="session")
def admin():
    return admin_login()


@pytest.fixture(scope="session")
def tree(admin):
    suffix = uuid.uuid4().hex[:6]
    _, partner = api("POST", "/api/groups", admin, {"name": f"Partner {suffix}", "kind": "partner"}, expect=201)
    _, c1 = api("POST", "/api/groups", admin, {"name": f"Cliente A {suffix}", "kind": "customer",
                                               "parent_id": partner["id"]}, expect=201)
    _, c2 = api("POST", "/api/groups", admin, {"name": f"Cliente B {suffix}", "kind": "customer",
                                               "parent_id": partner["id"]}, expect=201)
    _, other = api("POST", "/api/groups", admin, {"name": f"Altro {suffix}", "kind": "customer"}, expect=201)
    users = {}
    for name, role, access, group in (("partner", "partner", "rw", partner), ("cust_a", "customer", "ro", c1),
                                      ("cust_b_rw", "customer", "rw", c2), ("other", "customer", "rw", other)):
        username = f"e2e-{name}-{suffix}".replace("_", "-")
        api("POST", "/api/auth/users", admin, {"username": username, "password": USER_PASSWORD, "role": role,
                                               "access": access, "group_id": group["id"]}, expect=201)
        users[name] = login(username, USER_PASSWORD)
    return {"partner": partner, "c1": c1, "c2": c2, "other": other, "tokens": users}


@pytest.fixture(scope="session")
def agent(admin, tree, tmp_path_factory):
    return enroll_agent(admin, tmp_path_factory, "fw-e2e", tree["c1"]["id"],
                        labels={"env": "ci"}, external_ref=f"E2E-{uuid.uuid4().hex[:8]}")

