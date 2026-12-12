"""Every GET route the backend serves (openapi.json, DEBUG on in e2e.yml):
never a 5xx; without a token 401; a read-only customer is refused the
manager's routes (403) and sees nothing out of its scope (404)."""
import re
import uuid

import pytest

from manager_client import api, request

# Public
PUBLIC = {"/api/health"}
# API keys only: covered by test_provisioning.py. Not called here: every
# refused attempt counts towards the per-address block of the API keys
API_KEY_ONLY = "/api/provisioning/"
# Routes whose answer is a file or a stream: status only
STREAMS = {"/api/logs/audit/export", "/api/vulnerabilities/export.csv", "/api/backups/{backup_id}/download"}


@pytest.fixture(scope="module")
def routes(admin):
    status, spec, _ = request("GET", "/api/openapi.json")
    assert status == 200, "DEBUG must be on (e2e.yml) for openapi.json"
    out = []
    for path, ops in spec["paths"].items():
        if "get" in ops and path.startswith("/api/") and not path.startswith(API_KEY_ONLY):
            out.append(path)
    assert len(out) > 30, out
    return sorted(out)


def _fill(path, agent):
    def value(m):
        name = m.group(1)
        if name == "instance_id":
            return agent.instance_id
        if name == "section":
            return "packages"
        if name == "username":
            return "admin"
        return str(uuid.uuid4())
    return re.sub(r"\{([a-z_]+)\}", value, path)


def test_every_get_route_as_superuser(admin, agent, routes):
    bad = []
    for path in routes:
        url = _fill(path, agent)
        status, out, _ = request("GET", url, token=admin, raw=path in STREAMS)
        if status >= 500 or status in (401, 403):
            bad.append((url, status, str(out)[:200]))
    assert not bad, bad


def test_every_get_route_needs_a_token(routes, agent):
    bad = []
    for path in routes:
        if path in PUBLIC:
            continue
        status, _, _ = request("GET", _fill(path, agent), raw=True)
        if status != 401:
            bad.append((path, status))
    assert not bad, bad


def test_read_only_customer(tree, agent, routes):
    token = tree["tokens"]["cust_a"]
    bad = []
    for path in routes:
        url = _fill(path, agent)
        status, out, _ = request("GET", url, token=token, raw=path in STREAMS)
        if status >= 500:
            bad.append((url, status, str(out)[:200]))
    assert not bad, bad
    for path in ("/api/support", "/api/enrollment/tokens", "/api/enrollment/info", "/api/apikeys",
                 "/api/logs/audit", "/api/releases", "/api/ssh-keys", "/api/settings/ui-certificate"):
        assert request("GET", path, token=token)[0] == 403, path


def test_customer_out_of_scope_sees_404(tree, agent, routes):
    """404 where its role may look (as if the instance did not exist), 403
    only where its role may not look at all (manager routes)."""
    token = tree["tokens"]["other"]
    bad = []
    for path in routes:
        if "{instance_id}" not in path:
            continue
        status, _, _ = request("GET", _fill(path, agent), token=token, raw=True)
        if status not in (403, 404):
            bad.append((path, status))
    assert not bad, bad
    assert request("GET", f"/api/instances/{agent.instance_id}", token=token)[0] == 404


def test_api_routes_need_a_bearer_not_a_cookie(admin):
    """The token travels in Authorization only: never in a cookie or the query string."""
    assert request("GET", "/api/instances", headers={"Cookie": f"madmin_token={admin}"})[0] == 401
    assert request("GET", f"/api/instances?access_token={admin}")[0] == 401


def test_menu_follows_the_role(admin, tree):
    def routes_of(token):
        return {e["route"] for e in api("GET", "/api/ui/menu", token, expect=200)[1]["core"]}
    assert "#settings" in routes_of(admin)
    # the menu lists entries with their permission; the SPA filters them
    entries = api("GET", "/api/ui/menu", tree["tokens"]["cust_a"], expect=200)[1]["core"]
    assert all("permission" in e for e in entries)
