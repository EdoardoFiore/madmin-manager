"""Fleet view of the updates and the count behind the automatic suspension."""
import json
import time
from types import SimpleNamespace

from manager.agents import protocol
from manager.releases import autohold, fleet

DAY = 86400
NOW = time.time()


def iso(days: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(NOW + days * DAY))


def entry(rid, security="none", supported=180, channel="stable", withdrawn=False):
    return {"release_id": rid, "version": rid.split("+")[0], "security": security, "channel": channel,
            "withdrawn": withdrawn, "supported_until": iso(supported), "published_at": iso(-1)}


INDEX = {"serial": 3, "expires": iso(100), "issued_at": iso(-1), "releases": [
    entry("2.0.0+a", supported=-20), entry("2.1.0+b", supported=10), entry("2.2.0+c", security="high"),
    entry("2.3.0+d", security="critical", channel="candidate"), entry("2.4.0+e", security="high", withdrawn=True),
]}


def inst(name, version, build, auto=None, labels=None):
    return SimpleNamespace(id=f"id-{name}", name=name, madmin_version=version, build=build, link_mode="managed",
                           labels_json=json.dumps(labels or {}), autoupdate_json=json.dumps(auto or {}))


def test_states_and_security():
    rows = [inst("old", "2.0.0", "a"), inst("near", "2.1.0", "b"), inst("new", "2.2.0", "c"),
            inst("odd", "2.2.0", "zzz"),
            inst("bad", "2.2.0", "c", auto={"last": {"release_id": "2.3.0+d", "result": "failed", "at": 1}})]
    out = fleet.fleet(INDEX, rows, 4, [], NOW)
    c = out["counts"]
    assert (c["total"], c["supported"], c["expiring"], c["expired"], c["unknown"]) == (5, 2, 1, 1, 1)
    # candidate and withdrawn releases are not offered
    assert c["security_pending"] == 2 and c["failed"] == 1
    listed = {r["name"]: r for r in out["instances"]}
    assert set(listed) == {"old", "near", "odd", "bad"}
    assert listed["old"]["security_pending"] == "2.2.0+c" and listed["old"]["eol_days"] < 0
    assert out["instances"][0]["name"] == "bad"
    assert [v["version"] for v in out["versions"]] == ["2.2.0", "2.1.0", "2.0.0"]


def test_without_an_index():
    out = fleet.fleet(None, [inst("x", "2.2.0", "c")], 4, [], NOW)
    assert out["index"] is None and out["counts"]["unknown"] == 1


def test_tally_counts_rings_0_and_1_only():
    rid = "2.2.0+c"
    rows = []
    for i in range(40):
        iid = f"inst-{i}"
        result = "rolled_back" if i % 2 else "ok"
        rows.append((iid, "{}", json.dumps({"last": {"release_id": rid, "result": result}})))
    rows.append(("canary", json.dumps({"canary": "yes"}), json.dumps({"last": {"release_id": rid, "result": "failed"}})))
    rows.append(("other", "{}", json.dumps({"last": {"release_id": "x", "result": "failed"}})))
    tried, failed = autohold.tally(rows, rid, 4)
    in_ring_1 = [r for r in rows[:40] if protocol.update_ring(r[0], 4) == 1]
    assert tried == len(in_ring_1) + 1
    assert failed == sum(1 for r in in_ring_1 if "rolled_back" in r[2]) + 1
    assert autohold.failed_release({"last": {"release_id": rid, "result": "failed"}}) == rid
    assert autohold.failed_release({"last": {"release_id": rid, "result": "ok"}}) is None
