"""Validators and small rules: address lists, registration fields, API key
format, passwords, roles and capabilities, certificate names, Debian
versions, maintenance windows, release versions, group placement."""
from datetime import datetime

import pytest
from fastapi import HTTPException

from core.auth.models import CAPABILITIES, capabilities_for
from core.auth.service import validate_password_strength, validate_username
from manager import groups, netutil, registration
from manager.apikeys import service as apikeys
from manager.inventory.ubuntu import compare
from manager.models import InstanceGroup
from manager.releases import service as releases
from manager.rollouts.service import in_window
from manager.uicert import covers


# --- address lists ---

def test_parse_cidrs():
    nets = netutil.parse_cidrs("10.0.0.0/8, 192.168.1.5\n2001:db8::/32,,")
    assert [str(n) for n in nets] == ["10.0.0.0/8", "192.168.1.5/32", "2001:db8::/32"]
    assert [str(n) for n in netutil.parse_cidrs("10.1.2.3/8")] == ["10.0.0.0/8"]   # not strict
    with pytest.raises(ValueError):
        netutil.parse_cidrs("10.0.0.0/8, example.com")


@pytest.mark.parametrize("ip, cidrs, ok", [
    ("203.0.113.5", "", True),                       # empty list: anyone
    ("10.1.2.3", "10.0.0.0/8", True),
    ("11.1.2.3", "10.0.0.0/8", False),
    ("::ffff:10.1.2.3", "10.0.0.0/8", True),         # IPv4-mapped (dual-stack sockets)
    ("not-an-ip", "10.0.0.0/8", False),
    ("2001:db8::1", "2001:db8::/32", True),
])
def test_ip_allowed(ip, cidrs, ok):
    assert netutil.ip_allowed(ip, cidrs) is ok


# --- registration fields ---

def test_labels_are_normalised():
    assert registration.check_labels({" Env ": " prod ", "site.id": "x"}) == {"env": "prod", "site.id": "x"}
    assert registration.check_labels(None) == {}


@pytest.mark.parametrize("labels", [
    {"bad key": "x"},
    {"k" * 41: "x"},
    {"<script>": "x"},
    {"k": "v" * 201},
    {"k": "line\nbreak"},
    {f"k{n}": "v" for n in range(21)},
])
def test_bad_labels(labels):
    with pytest.raises(ValueError):
        registration.check_labels(labels)


def test_external_ref():
    assert registration.check_external_ref("  CRM-42 ") == "CRM-42"
    assert registration.check_external_ref("") is None
    assert registration.check_external_ref(None) is None
    for bad in ("x" * 101, "a\x00b", "tab\there"):
        with pytest.raises(ValueError):
            registration.check_external_ref(bad)


def test_registration_fields_model():
    f = registration.RegistrationFields(name="  ", labels={"A": "1"}, external_ref=" r ")
    assert f.name is None and f.labels == {"a": "1"} and f.external_ref == "r"
    with pytest.raises(ValueError):
        registration.RegistrationFields(labels={"bad key": "1"})


# --- API keys ---

def test_new_key_round_trip():
    key_id, secret, full = apikeys.new_key()
    assert full == f"mhk_{key_id}_{secret}"
    assert apikeys.parse(full) == (key_id, secret)
    assert apikeys.hash_secret(secret) != secret and len(apikeys.hash_secret(secret)) == 64


@pytest.mark.parametrize("raw", [
    "", "mhk_", "mhk_abc", "mhk__secret", "mhk_abc_", "xyz_abc_secret",
    "mhk_" + "a" * 17 + "_secret", "mhk_abc_" + "s" * 101,
    "eyJhbGciOiJIUzI1NiJ9.e30.x",          # a UI JWT is never an API key
])
def test_parse_refuses(raw):
    assert apikeys.parse(raw) is None


def test_require_scope_knows_its_scopes():
    with pytest.raises(RuntimeError):
        apikeys.require_scope("users.manage")
    assert callable(apikeys.require_scope("instances.view"))


def test_api_key_rate_limit(monkeypatch):
    monkeypatch.setattr(apikeys, "_usage", {})
    assert not any(apikeys._rate_limited("k") for _ in range(apikeys.RATE_LIMIT))
    assert apikeys._rate_limited("k")
    assert not apikeys._rate_limited("other")


# --- users ---

@pytest.mark.parametrize("password, ok", [
    ("Short1!", False), ("alllowercase1!", False), ("NoDigits!!", False), ("NoSpecial12", False),
    ("Eleven1!Abc", False),   # complex but 11 chars: below the 12 minimum (audit hardening)
    ("Good-Passw1!", True), ("Another$Pass9", True),
])
def test_password_strength(password, ok):
    assert validate_password_strength(password)[0] is ok


@pytest.mark.parametrize("username, ok", [
    ("admin", True), ("m.rossi_2-x", True), ("ab", False), ("a" * 51, False),
    ("<img>", False), ("with space", False), ("ünï", False), ("", False),
])
def test_username(username, ok):
    assert validate_username(username)[0] is ok


@pytest.mark.parametrize("role, access, caps", [
    ("superuser", "rw", set(CAPABILITIES)),
    ("superuser", "ro", {"scope.view", "users.view", "manager.view"}),
    ("partner", "rw", {"scope.view", "scope.manage", "users.view", "users.manage"}),
    ("partner", "ro", {"scope.view"}),
    ("customer", "rw", {"scope.view", "scope.manage", "users.view", "users.manage"}),
    ("customer", "ro", {"scope.view"}),
])
def test_capabilities(role, access, caps):
    assert capabilities_for(role, access) == caps


def test_only_superuser_rw_manages_the_manager():
    for role in ("superuser", "partner", "customer"):
        for access in ("rw", "ro"):
            assert ("manager.manage" in capabilities_for(role, access)) is (role == "superuser" and access == "rw")


# --- certificate names (UI certificate) ---

@pytest.mark.parametrize("names, host, ok", [
    (["manager.example.com"], "manager.example.com", True),
    (["manager.example.com"], "MANAGER.example.com.", True),
    (["*.example.com"], "manager.example.com", True),
    (["*.example.com"], "a.b.example.com", False),      # one label only
    (["*.example.com"], "example.com", False),
    (["10.0.0.5"], "10.0.0.5", True),
    (["10.0.0.5"], "10.0.0.6", False),
    (["manager.example.com"], "10.0.0.5", False),
    (["2001:db8::1"], "[2001:db8::1]", True),
])
def test_covers(names, host, ok):
    assert covers(names, host) is ok


# --- Debian versions (dpkg --compare-versions) ---

@pytest.mark.parametrize("a, op, b", [
    ("1.0", "<", "1.1"),
    ("1.0~rc1", "<", "1.0"),
    ("1.0", "<", "1.0-1"),
    ("1:1.0", ">", "2.0"),
    ("2.36-9+deb12u3", "<", "2.36-9+deb12u10"),
    ("1.2.3-1ubuntu1", ">", "1.2.3-1"),
    ("1.0a", ">", "1.0"),
    ("1.0+b1", ">", "1.0"),
    ("6.8.0-51.52", "<", "6.8.0-100.100"),
    ("3.0.13-0ubuntu3.4", "==", "3.0.13-0ubuntu3.4"),
])
def test_debian_version_order(a, op, b):
    result = compare(a, b)
    assert result == {"<": -1, "==": 0, ">": 1}[op]
    assert compare(b, a) == -result


# --- maintenance windows ---

def test_empty_window_is_always():
    assert in_window({}) and in_window({"start": "", "end": ""})


def test_window_same_day():
    w = {"days": [0], "start": "02:00", "end": "04:00"}        # Mondays
    assert in_window(w, datetime(2026, 12, 14, 3, 0))           # Monday 03:00
    assert not in_window(w, datetime(2026, 12, 14, 4, 0))       # end excluded
    assert not in_window(w, datetime(2026, 12, 15, 3, 0))       # Tuesday


def test_window_across_midnight_belongs_to_the_day_it_started():
    w = {"days": [0], "start": "22:00", "end": "04:00"}
    assert in_window(w, datetime(2026, 12, 14, 23, 0))          # Monday night
    assert in_window(w, datetime(2026, 12, 15, 3, 0))           # Tuesday early: Monday's window
    assert not in_window(w, datetime(2026, 12, 14, 3, 0))       # Monday early: Sunday's window


# --- releases ---

def test_semver():
    assert releases.semver("2.43.0+abc") == (2, 43, 0)
    assert releases.semver("garbage") == (0, 0, 0)
    assert releases.semver("") == (0, 0, 0)


def test_not_applicable():
    m = {"version": "2.43.0", "min_from": "2.40.0"}
    assert releases.not_applicable(m, "") == ""
    assert releases.not_applicable(m, "2.41.0") == ""
    assert "almeno" in releases.not_applicable(m, "2.39.9")
    assert "downgrade" in releases.not_applicable(m, "2.44.0")
    assert releases.not_applicable({**m, "allow_downgrade_from": ["2.44.0"]}, "2.44.0") == ""


@pytest.mark.parametrize("release_id", ["../etc/passwd", "a/b", "", "x" * 81, "a b", "rel;rm"])
def test_release_path_refuses_bad_ids(release_id):
    with pytest.raises(releases.ReleaseError):
        releases.release_path(release_id)


# --- groups ---

def _g(id_, name, kind, parent=None):
    return InstanceGroup(id=id_, name=name, kind=kind, parent_id=parent)


def test_group_paths():
    gs = [_g("p", "Partner", "partner"), _g("c", "Cliente", "customer", "p"), _g("t", "Solo", "customer")]
    assert groups.paths(gs) == {"p": "Partner", "c": "Partner / Cliente", "t": "Solo"}


def test_group_placement():
    partner, customer = _g("p", "P", "partner"), _g("c", "C", "customer")
    groups.check_placement("partner", None)
    groups.check_placement("customer", None)
    groups.check_placement("customer", partner)
    for kind, parent in (("partner", partner), ("customer", customer), ("reseller", None)):
        with pytest.raises(HTTPException):
            groups.check_placement(kind, parent)
