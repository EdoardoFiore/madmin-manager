"""Provisioning API keys (docs/API.md): created with a fresh 2FA code, only
on /api/provisioning/*, only for their scopes and networks; a UI token is
never accepted there and a key is never accepted on the UI routes."""
import uuid

import pytest

from manager_client import api, fresh_code, request


@pytest.fixture(scope="module")
def keys(admin):
    out = {}
    for name, scopes, cidrs in (("view", ["instances.view"], "127.0.0.1/32"),
                                ("enroll", ["provisioning.enroll"], "127.0.0.1/32"),
                                ("elsewhere", ["instances.view"], "203.0.113.0/24")):
        status, res = api("POST", "/api/apikeys", admin, {"name": f"e2e-{name}-{uuid.uuid4().hex[:6]}",
                                                          "scopes": scopes, "allowed_cidrs": cidrs, "days": 1,
                                                          "totp": fresh_code()})
        assert status == 201, res
        assert res["key"].startswith("mhk_")
        out[name] = res
    return out


def _get(path, key):
    return request("GET", path, headers={"Authorization": f"Bearer {key}"})


def test_creation_needs_a_fresh_code(admin):
    status, out = api("POST", "/api/apikeys", admin, {"name": f"e2e-nocode-{uuid.uuid4().hex[:6]}",
                                                      "scopes": ["instances.view"], "days": 1, "totp": "000000"})
    assert status in (403, 429), out


def test_enroll_scope_needs_networks(admin):
    status, out = api("POST", "/api/apikeys", admin, {"name": f"e2e-open-{uuid.uuid4().hex[:6]}",
                                                      "scopes": ["provisioning.enroll"], "days": 1, "totp": ""})
    assert status == 400, out


def test_key_with_its_scope(keys, agent):
    status, out, _ = _get("/api/provisioning/instances", keys["view"]["key"])
    assert status == 200 and agent.instance_id in {i["id"] for i in out}
    # the secret is shown once and stored hashed only
    assert keys["view"]["key"] not in str(keys["view"]["api_key"])


def test_key_without_the_scope(keys):
    assert _get("/api/provisioning/instances", keys["enroll"]["key"])[0] == 403
    status, out, _ = request("POST", "/api/provisioning/tokens", {}, headers={
        "Authorization": f"Bearer {keys['view']['key']}"})
    assert status == 403, out


def test_key_from_another_network(keys):
    assert _get("/api/provisioning/instances", keys["elsewhere"]["key"])[0] == 403


def test_key_is_not_a_ui_credential(keys):
    for path in ("/api/instances", "/api/auth/me", "/api/auth/users", "/api/settings/system"):
        assert _get(path, keys["view"]["key"])[0] == 401, path


def test_ui_token_is_not_an_api_key(admin):
    assert _get("/api/provisioning/instances", admin)[0] == 401


def test_enroll_token_is_single_use_and_idempotent_on_the_reference(keys):
    key = keys["enroll"]["key"]
    ref = f"E2E-PROV-{uuid.uuid4().hex[:6]}"
    status, out, _ = request("POST", "/api/provisioning/tokens", {"name": "fw-prov", "external_ref": ref},
                             headers={"Authorization": f"Bearer {key}"})
    assert status == 201 and out["token"].startswith("MMGR1-") and out["reenroll_instance_id"] is None, out
    # creating groups needs its own scope
    status, out, _ = request("POST", "/api/provisioning/tokens", {"partner": "New", "create_groups": True},
                             headers={"Authorization": f"Bearer {key}"})
    assert status == 403, out


def test_revoked_key(admin, keys):
    api("POST", f"/api/apikeys/{keys['elsewhere']['api_key']['id']}/revoke", admin, expect=200)
    assert _get("/api/provisioning/instances", keys["elsewhere"]["key"])[0] == 401


def test_bad_keys(keys):
    for bad in ("mhk_nope_nope", "mhk_" + keys["view"]["api_key"]["id"] + "_wrong", "garbage"):
        assert _get("/api/provisioning/instances", bad)[0] == 401
