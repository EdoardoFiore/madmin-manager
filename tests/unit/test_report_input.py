"""What a report may put in the manager (agents/report.py): an instance
controls its whole body, so everything it sends is checked for type and
size before the UI shows it (numbers stay numbers, names stay names)."""
from manager.agents import report


def _history(points=3, hours=24, **over):
    t = [f"2026-12-12T10:{m:02d}:00Z" for m in range(points)]
    h = {
        "hours": hours,
        "system": {"t": t, "cpu": [1.5] * points, "ram": [2] * points, "disk": [3] * points,
                   "ram_total": 4096, "disk_total": 10_000},
        "network": {"eth0": {"t": t, "rx": [10] * points, "tx": [20] * points}},
    }
    h.update(over)
    return h


def test_capabilities_keep_positive_integer_versions_only():
    caps = report._capabilities({"agent.ping": 1, "backup.run": 3, "a": True, "b": 0, "c": "1", "d": 1.5, "e": None})
    assert caps == {"agent.ping": 1, "backup.run": 3}


def test_capabilities_are_bounded():
    caps = report._capabilities({f"cmd.{n}": 1 for n in range(500)})
    assert len(caps) == 200
    long = report._capabilities({"x" * 300: 1})
    assert list(long) == ["x" * 50]


def test_capabilities_of_non_objects():
    assert report._capabilities(["agent.ping"]) == {}
    assert report._capabilities(None) == {}


def test_features_are_bounded_strings():
    assert report._features(["a", 1, "b"]) == {"a", "1", "b"}
    assert len(report._features([f"f{n}" for n in range(500)])) == 200
    assert report._features("abc") == set()
    assert report._features({"a": 1}) == set()


def test_stats_keep_numbers_only():
    stats = report._numeric_stats({"cpu_percent": 12.5, "mem_percent": 40, "x": "<script>", "y": True,
                                   "z": {"nested": 1}, "w": [1]})
    assert stats == {"cpu_percent": 12.5, "mem_percent": 40}


def test_stats_are_bounded():
    stats = report._numeric_stats({f"k{n}": n for n in range(100)})
    assert len(stats) == 20
    assert list(report._numeric_stats({"k" * 100: 1})) == ["k" * 40]


def test_history_passes():
    h = report.clean_history(_history())
    assert h["hours"] == 24
    assert h["system"]["cpu"] == [1.5] * 3 and h["system"]["ram_total"] == 4096
    assert h["network"]["eth0"]["rx"] == [10] * 3


def test_history_drops_unknown_keys():
    h = report.clean_history(_history(extra="x"))
    assert set(h) == {"hours", "system", "network"}


def test_history_hours_bounds():
    assert report.clean_history(_history(hours=0)) is None
    assert report.clean_history(_history(hours=25)) is None
    assert report.clean_history(_history(hours=True)) is None
    assert report.clean_history(_history(hours="24")) is None
    assert report.clean_history(_history(hours=1)) is not None


def test_history_refuses_non_numbers():
    h = _history()
    h["system"]["cpu"][1] = "<img src=x>"
    assert report.clean_history(h) is None
    h = _history()
    h["system"]["disk"][0] = True
    assert report.clean_history(h) is None


def test_history_refuses_series_of_different_lengths():
    h = _history()
    h["system"]["ram"] = [1]
    assert report.clean_history(h) is None


def test_history_refuses_markup_in_timestamps():
    h = _history()
    h["system"]["t"][0] = "<script>alert(1)</script>"
    assert report.clean_history(h) is None


def test_history_refuses_too_many_points():
    assert report.clean_history(_history(points=301)) is None
    assert report.clean_history(_history(points=300)) is not None


def test_history_totals_must_be_numbers():
    h = _history()
    h["system"]["ram_total"] = "a lot"
    assert report.clean_history(h)["system"]["ram_total"] == 0


def test_history_drops_bad_interfaces():
    h = _history()
    t = h["system"]["t"]
    h["network"] = {
        "eth1": {"t": t, "rx": [1, 2, 3], "tx": [1, 2, 3]},
        "<b>x</b>": {"t": t, "rx": [1, 2, 3], "tx": [1, 2, 3]},
        "eth2": {"t": t, "rx": ["1", 2, 3], "tx": [1, 2, 3]},
        "e" * 51: {"t": t, "rx": [1, 2, 3], "tx": [1, 2, 3]},
    }
    assert set(report.clean_history(h)["network"]) == {"eth1"}


def test_history_keeps_at_most_32_interfaces():
    h = _history()
    t = h["system"]["t"]
    h["network"] = {f"eth{n}": {"t": t, "rx": [1, 2, 3], "tx": [1, 2, 3]} for n in range(50)}
    assert len(report.clean_history(h)["network"]) == 32


def test_history_of_non_objects():
    for raw in (None, [], "x", {"hours": 1}, {"hours": 1, "system": []}):
        assert report.clean_history(raw) is None
