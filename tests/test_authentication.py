from datetime import datetime, timedelta, timezone
import json

import pytest

from analyzer import config, database
from analyzer.detections.engine import analyze, load_rules, sample_events, stored_events
from analyzer.validation import parse_log

DEFAULTS = {
    "AUTH-001": {"threshold": 5, "minutes": 5},
    "AUTH-002": {"threshold": 10, "minutes": 5},
    "AUTH-003": {"threshold": 5, "minutes": 10},
    "AUTH-004": {"threshold": 5, "minutes": 10},
}


def event(i, seconds, user="demo", ip="192.0.2.1", success=False):
    stamp = datetime(2026, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=seconds)
    return dict(event_id=i, timestamp=stamp.isoformat(), username=user, source_ip=ip,
                source_type="windows", hostname="lab",
                event_type="successful_login" if success else "failed_login")


def run(rule, rows):
    return analyze(rows, {rule: {"threshold": 2, "minutes": 1}})


@pytest.mark.parametrize("rule", list(DEFAULTS))
@pytest.mark.parametrize("seconds,expected", [(60, 1), (60.000001, 0)])
def test_boundary(rule, seconds, expected):
    rows = [event(1, 0), event(2, 1 if rule == "AUTH-003" else seconds,
                                user="other" if rule == "AUTH-004" else "demo")]
    if rule == "AUTH-003":
        rows.append(event(3, seconds, success=True))
    assert not run(rule, rows[:-1])
    # Logs can arrive out of order. The timestamps should still decide the result.
    results = run(rule, reversed(rows))
    assert len(results) == expected
    if results:
        assert results[0]["event_ids"] == [row["event_id"] for row in rows]


def test_grouping():
    rows = [event(1, 0), event(2, 1, user="DEMO", ip=None)]
    assert run("AUTH-001", rows)
    assert not run("AUTH-002", rows)
    rows[1]["hostname"] = "other"
    assert not run("AUTH-001", rows)
    assert not run("AUTH-004", [event(1, 0), event(2, 1, "DEMO"), event(3, 2, "-")])
    assert not run("AUTH-002", [event(1, 0), event(2, 1, ip="192.0.2.2")])


def test_suppression_and_reset():
    rows = [event(i, s) for i, s in enumerate([0, 1, 2, 90, 91], 1)]
    assert [r["event_ids"] for r in run("AUTH-002", rows)] == [[1, 2], [4, 5]]
    rows = [event(1, 0), event(2, 1), event(3, 2, success=True), event(4, 3, success=True)]
    assert len(run("AUTH-003", rows)) == 1
    assert not run("AUTH-003", [event(1, 0), event(2, 1), event(3, 1, success=True)])


def test_spray():
    rows = [event(1, 0), event(2, 1, "beta"), event(3, 2, "gamma")]
    assert len(run("AUTH-004", rows)) == 1
    rows[1]["source_ip"] = None
    rows[2]["source_ip"] = "192.0.2.2"
    assert not run("AUTH-004", rows)


@pytest.mark.parametrize("bad", [True, 0, -1, 2.5, "5"])
def test_invalid_config(tmp_path, bad):
    settings = load_rules()
    settings["AUTH-001"]["threshold"] = bad
    path = tmp_path / "test.json"
    path.write_text(json.dumps(settings))
    with pytest.raises(ValueError):
        load_rules(path)


def test_database_matches_demo():
    database.initialize()
    assert analyze(stored_events()) == []
    path = config.SAMPLES / "synthetic_authentication.csv"
    data = path.read_bytes()
    database.save_import(path.name, "windows_csv", data, parse_log(path.name, data, "windows_csv"))
    results = analyze(stored_events(), DEFAULTS)
    assert results == analyze(sample_events(), DEFAULTS)
    assert [r["rule_id"] for r in results] == list(DEFAULTS)
    assert [len(r["event_ids"]) for r in results] == [5, 10, 11, 5]
    assert all(database.event_details(i) for r in results for i in r["event_ids"])


def test_custom_threshold(tmp_path):
    settings = {**load_rules(), **DEFAULTS, "AUTH-002": {"threshold": 11, "minutes": 5}}
    path = tmp_path / "custom.json"
    path.write_text(json.dumps(settings))
    results = analyze(sample_events(), load_rules(path))
    assert [r["rule_id"] for r in results] == ["AUTH-001", "AUTH-003", "AUTH-004"]
