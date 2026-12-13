"""protocol.py: the contract with MADMIN (docs/PROTOCOL.md). The file is
identical in both repositories (ci.yml, job protocol); these tests pin its
behaviour so a change to it is a decision, not an accident."""
import json
import re
from pathlib import Path

import pytest

from manager.agents import protocol as p

DOC = (Path(__file__).resolve().parents[2] / "docs" / "PROTOCOL.md").read_text()


def _frame(**over):
    msg = {"v": 1, "id": "abc", "type": "cmd", "ts": 1, "payload": {}}
    msg.update(over)
    return json.dumps(msg)


def test_frame_round_trip():
    raw = p.frame(p.CMD, {"name": p.CMD_PING, "args": {}}, "cmd-1")
    msg = p.parse(raw)
    assert msg["v"] == p.PROTOCOL_VERSION
    assert msg["id"] == "cmd-1" and msg["type"] == p.CMD
    assert msg["payload"] == {"name": p.CMD_PING, "args": {}}


def test_frame_without_id_gets_one():
    assert p.parse(p.frame(p.CMD_RESULT, {"ok": True}))["id"]


@pytest.mark.parametrize("raw", [
    b'{"v":1}',                               # binary frame
    "not json",
    "[]",
    _frame(v=2),
    _frame(v="1"),
    _frame(type=""),
    _frame(type="x" * 33),
    _frame(type=None),
    _frame(id=""),
    _frame(id="i" * 65),
    _frame(payload=[]),
    _frame(payload=None),
])
def test_parse_refuses_malformed_frames(raw):
    with pytest.raises(p.ProtocolError):
        p.parse(raw)


def test_parse_refuses_a_frame_over_the_limit():
    with pytest.raises(p.ProtocolError):
        p.parse(_frame(payload={"x": "a" * p.MAX_FRAME}))


def test_parse_keeps_unknown_frame_types_and_fields():
    msg = p.parse(_frame(type="frame_from_the_future", extra={"x": 1}))
    assert msg["type"] == "frame_from_the_future"


def test_parse_report():
    body = p.parse_report(p.dumps({"v": 1, "instance_id": "x", "unknown": [1]}))
    assert body["instance_id"] == "x" and body["unknown"] == [1]


@pytest.mark.parametrize("raw", [b"", b"\xff\xfe", b"[1]", b'"s"', b'{"v":2}', b'{"v":null}', b"{}"])
def test_parse_report_refuses(raw):
    with pytest.raises(p.ProtocolError):
        p.parse_report(raw)


def test_parse_report_refuses_over_the_limit():
    with pytest.raises(p.ProtocolError):
        p.parse_report(b'{"v":1,"x":"' + b"a" * p.MAX_REPORT + b'"}')


def test_dumps_is_compact():
    assert p.dumps({"a": 1, "b": [1, 2]}) == b'{"a":1,"b":[1,2]}'


@pytest.mark.parametrize("peer, expected", [
    ((1, 1), 1),
    ((1, 9), 1),           # a newer agent: the highest both speak
    ((0, 1), 1),
    ((2, 3), None),        # the ranges do not meet
    ((0, 0), None),
    (("x", 1), None),
    ((None, None), None),
    (("1", "1"), 1),
])
def test_negotiate_revision(peer, expected):
    assert p.negotiate_revision(*peer) == expected


def test_caps_digest_is_stable_and_ignores_order():
    a = p.caps_digest({"agent.ping": 1, "backup.run": 2}, ["b", "a"])
    b = p.caps_digest({"backup.run": 2, "agent.ping": 1}, ("a", "b"))
    assert a == b
    # Pinned: the agent computes the same digest from the same lists (MADMIN
    # tests/unit/test_manager_report.py); a different serialisation would make
    # every report carry the full lists again
    assert a == "7dbea119d9fcda247611618d65cd46d90c0574f024c6fff75c1523c530555129"


def test_caps_digest_changes_with_a_version_or_a_feature():
    base = p.caps_digest({"agent.ping": 1}, [])
    assert p.caps_digest({"agent.ping": 2}, []) != base
    assert p.caps_digest({"agent.ping": 1}, ["x"]) != base


def test_error_result_round_trip():
    res = p.error_result(p.ERR_INVALID_ARGS, "bad")
    assert res["ok"] is False
    assert p.error_parts(res) == (p.ERR_INVALID_ARGS, "bad")


@pytest.mark.parametrize("result, expected", [
    ({"ok": False, "error": "plain text"}, (p.ERR_FAILED, "plain text")),
    ({"ok": False}, (p.ERR_FAILED, "")),
    ({"ok": False, "error": {"message": "m"}}, (p.ERR_FAILED, "m")),
    ({"ok": False, "error": {"code": "c" * 50}}, ("c" * 30, "")),
])
def test_error_parts_of_odd_results(result, expected):
    assert p.error_parts(result) == expected


def test_clamp_config():
    out = p.clamp_config({"report_interval": 5, "facts_interval": 99999, "backoff_max": 45.7,
                          "presence_interval": True, "setting.from.the.future": 1})
    assert out == {"report_interval": 30, "facts_interval": 3600, "backoff_max": 45}


@pytest.mark.parametrize("value", [None, [], "x", 3])
def test_clamp_config_of_non_objects(value):
    assert p.clamp_config(value) == {}


def test_config_defaults_are_in_their_range():
    for key, (lo, hi, default) in p.CONFIG_LIMITS.items():
        assert lo <= default <= hi, key


@pytest.mark.parametrize("value, expected", [
    ("30", 30), (" 12 ", 12), ("12.7", 12), (1e9, 3600), (-5, 5), ("abc", 60), (None, 60), ("", 60),
])
def test_clamp_seconds(value, expected):
    assert p.clamp_seconds(value, p.NEXT_IN_RANGE, 60) == expected


def test_tunnel_targets_are_symbolic():
    # The manager never names a host or a port for the instance
    assert p.TUNNEL_TARGETS == ("ui", "ssh")


def test_frame_types_are_the_command_frames_only():
    # No hello, heartbeat or event frame: the report carries the state (1.13.0)
    assert p.FRAME_TYPES == {p.CMD, p.CMD_PROGRESS, p.CMD_RESULT}


def test_close_codes_are_in_the_application_range():
    codes = [v for k, v in vars(p).items() if k.startswith("CLOSE_")]
    assert codes and all(4000 <= c <= 4999 for c in codes)
    assert len(set(codes)) == len(codes)


def _constants(prefix):
    src = (Path(p.__file__)).read_text()
    return re.findall(rf'^{prefix}[A-Z_]+ = "([^"]+)"', src, re.M)


@pytest.mark.parametrize("value", _constants("CMD_") + _constants("ERR_") + _constants("WANT_"))
def test_every_command_error_and_want_is_documented(value):
    assert f"`{value}`" in DOC, f"{value} missing from docs/PROTOCOL.md"


def test_link_mode_defaults_to_managed():
    assert p.report_mode({}) == p.MODE_MANAGED
    assert p.report_mode({"mode": "everything"}) == p.MODE_MANAGED
    assert p.report_mode(None) == p.MODE_MANAGED
    assert p.report_mode({"mode": "presence"}) == p.MODE_PRESENCE


def test_presence_facts_are_few():
    facts = {"hostname": "fw", "version": "2.46.0", "machine_id": "m", "interfaces": [], "packages": {}}
    assert p.presence_facts(facts) == {"hostname": "fw", "version": "2.46.0"}
    assert p.presence_facts("x") == {}
    # Licenses and the link itself, nothing that reads or changes the instance
    assert set(p.PRESENCE_COMMANDS) == {p.CMD_PING, p.CMD_LICENSE_INSTALL,
                                        p.CMD_LICENSE_REVOKE, p.CMD_MANAGER_RELOCATE}
