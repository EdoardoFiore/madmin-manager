"""Support access only with the customer's consent: what report.state.support
says is kept on the instance row (report._consent) and checked before any
opening (support/service.allowed_minutes); the instance list shows it."""
import json
import time

import pytest
from fastapi import HTTPException

from manager.agents import protocol
from manager.agents.registry import registry
from manager.agents.report import _consent
from manager.instances.router import support_out
from manager.models import Instance
from manager.support.service import allowed_minutes


def _instance(consent: dict) -> Instance:
    return Instance(id="00000000-0000-0000-0000-00000000c0de", name="fw", support_consent_json=json.dumps(consent))


# --- report._consent ---

def test_consent_kept_from_the_state():
    until = int(time.time()) + 3600
    out = _consent({"ui": [], "ssh": {"open": False},
                    "consent": {"ui": True, "ssh": False, "until": until, "request_id": "r", "by": "admin"},
                    "standing": {"ui": False, "ssh": True}, "rejected": ["x"]})
    assert out == {"consent": {"ui": True, "ssh": False, "until": until}, "standing": {"ui": False, "ssh": True}}


@pytest.mark.parametrize("consent", [None, "yes", {"ui": True, "until": "soon"}, {"ui": True, "until": True}, {"ui": True}])
def test_malformed_consent_is_none(consent):
    assert _consent({"consent": consent})["consent"] is None


def test_only_true_counts():
    out = _consent({"consent": {"ui": 1, "ssh": "true", "until": 10}, "standing": {"ui": "yes", "ssh": 1}})
    assert out == {"consent": {"ui": False, "ssh": False, "until": 10}, "standing": {"ui": False, "ssh": False}}


def test_missing_sections():
    assert _consent({}) == {"consent": None, "standing": {"ui": False, "ssh": False}}


# --- service.allowed_minutes ---

def test_refused_without_consent():
    for consent in ({}, {"consent": None, "standing": {"ui": False, "ssh": False}}):
        with pytest.raises(HTTPException) as e:
            allowed_minutes(_instance(consent), "ui", 60)
        assert e.value.status_code == 409 and "non consentita" in e.value.detail


def test_refused_for_the_kind_not_allowed():
    inst = _instance({"consent": {"ui": True, "ssh": False, "until": int(time.time()) + 3600}})
    assert allowed_minutes(inst, "ui", 30) == 30
    with pytest.raises(HTTPException):
        allowed_minutes(inst, "ssh", 30)


def test_expired_consent_refused():
    inst = _instance({"consent": {"ui": True, "ssh": True, "until": int(time.time()) - 1}})
    with pytest.raises(HTTPException):
        allowed_minutes(inst, "ui", 30)


def test_clipped_to_the_consent_end():
    inst = _instance({"consent": {"ui": True, "ssh": True, "until": int(time.time()) + 20 * 60 + 30}})
    assert allowed_minutes(inst, "ssh", 120) == 20
    assert allowed_minutes(inst, "ssh", 10) == 10


def test_consent_ending_soon_refused():
    inst = _instance({"consent": {"ui": True, "ssh": True,
                                  "until": int(time.time()) + (protocol.SUPPORT_MINUTES_MIN - 1) * 60}})
    with pytest.raises(HTTPException) as e:
        allowed_minutes(inst, "ui", 60)
    assert "scade" in e.value.detail


def test_standing_not_clipped():
    inst = _instance({"consent": None, "standing": {"ui": True, "ssh": False}})
    assert allowed_minutes(inst, "ui", protocol.SUPPORT_MINUTES_MAX) == protocol.SUPPORT_MINUTES_MAX
    with pytest.raises(HTTPException):
        allowed_minutes(inst, "ssh", 30)


def test_unreadable_column_refused():
    inst = Instance(id="00000000-0000-0000-0000-00000000c0de", name="fw", support_consent_json="not json")
    with pytest.raises(HTTPException):
        allowed_minutes(inst, "ui", 30)


# --- instances.support_out ---

def test_support_out():
    until = int(time.time()) + 3600
    inst = _instance({"consent": {"ui": True, "ssh": False, "until": until}, "standing": {"ui": False, "ssh": True}})
    registry.forget(inst.id)
    assert support_out(inst) == {"allowed": {"ui": until, "ssh": "standing"}, "request": None}
    registry.state(inst.id).support_request = {"id": "r1", "kinds": ["ui"]}
    try:
        assert support_out(inst)["request"]["id"] == "r1"
    finally:
        registry.forget(inst.id)
    assert support_out(_instance({}))["allowed"] == {"ui": None, "ssh": None}
