"""Regressions for the manager security audit run-1 (pure-code checks).

- Lead 2: _targets clips the distinct OSV target set per instance (_MAX_TARGETS).
- Hardening: operator password minimum raised to 12 (matches the instance policy).
"""
from manager.inventory import osv
from manager.models import Instance
from core.auth.service import validate_password_strength


def test_targets_capped_per_instance():
    inst = Instance(name="fw", facts_json='{"os_id":"ubuntu"}')
    inventory = {"python": [{"name": f"pkg{i}", "version": f"1.{i}"} for i in range(osv._MAX_TARGETS + 5000)]}
    targets = osv._targets(inst, inventory)
    assert len(targets) <= osv._MAX_TARGETS


def test_password_minimum_is_twelve():
    ok, _ = validate_password_strength("Aa1!aaaaaaaa")   # 12 chars, complexity ok
    assert ok
    bad, msg = validate_password_strength("Aa1!aaaaa")    # 9 chars
    assert not bad and "12" in msg
