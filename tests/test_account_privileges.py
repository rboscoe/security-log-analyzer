import json

import pytest

from analyzer import config, database
from analyzer.detections.engine import analyze, load_rules, sample_events, stored_events
from analyzer.validation import parse_log


@pytest.fixture
def rules():
    return {"ACCT-001": {"expected_accounts": [], "expected_creators": []},
            "PRIV-001": {"groups": ["administrators"]},
            "PRIV-002": {"minutes": 15}, "AUDIT-001": {}}


def sample():
    return sample_events("synthetic_admin.csv")


def test_audit_xml(rules):
    data = b"""<Event><System><EventID>1102</EventID>
        <TimeCreated SystemTime="2026-02-01T00:00:00Z"/></System>
        <UserData><LogFileCleared xmlns="urn:synthetic">
        <SubjectUserName>operator</SubjectUserName></LogFileCleared></UserData></Event>"""
    row = parse_log("audit.xml", data, "windows_xml").events.iloc[0].to_dict()
    result = analyze([dict(row, event_id=7)], rules)[0]
    assert result["actor_username"] == "operator"
    assert result["event_ids"] == [7]


def test_admin_database(rules):
    database.initialize()
    path = config.SAMPLES / "synthetic_admin.csv"
    data = path.read_bytes()
    database.save_import(path.name, "windows_csv", data, parse_log(path.name, data, "windows_csv"))
    results = analyze(stored_events(), rules)
    assert results == analyze(reversed(sample()), rules)
    assert [r["rule_id"] for r in results] == list(rules)
    assert [r["event_ids"] for r in results] == [[1], [2], [1, 3], [4]]
    assert results[1]["accounts"] == ["demo.new"]
    assert results[3]["actor_username"] == "demo.new"


@pytest.mark.parametrize("key,value", [("expected_accounts", "DEMO.NEW"), ("expected_creators", "Demo.Admin")])
def test_expected_creation_still_correlates(rules, key, value):
    rules["ACCT-001"][key] = [value]
    assert [r["rule_id"] for r in analyze(sample(), rules)] == ["PRIV-001", "PRIV-002", "AUDIT-001"]


@pytest.mark.parametrize("code", [4729, 4733, 4757])
def test_removal(rules, code):
    data = ("Timestamp,Id,TargetUserName,MemberName,MemberSid\n"
            f"2026-02-01T00:00:00Z,{code},Administrators,-,S-1-5-21-1").encode()
    event = parse_log("lab.csv", data, "windows_csv").events.iloc[0].to_dict()
    result = analyze([dict(event, event_id=1)], rules)[0]
    assert "removed" in result["explanation"]
    assert result["accounts"] == ["S-1-5-21-1"]


@pytest.mark.parametrize("stamp,count", [("10:00:00", 0), ("10:15:00", 1), ("10:15:00.000001", 0)])
def test_window(rules, stamp, count):
    new, _, logon, *_ = sample()
    logon["timestamp"] = f"2026-02-02T{stamp}+00:00"
    events = [new, logon, dict(logon, event_id=6)]
    assert len(analyze(events, {"PRIV-002": rules["PRIV-002"]})) == count


@pytest.mark.parametrize("change", [{"hostname": "elsewhere"}, {"hostname": None},
                                    {"actor_username": "other"}, {"actor_username": "-"}])
def test_unrelated_privileges(rules, change):
    new, _, logon, *_ = sample()
    assert len(analyze([new, dict(logon, **change)], rules)) == 1


def test_linux(rules):
    data = (b"2026-01-01T00:00:00Z lab useradd: new user: name=test, UID=1234\n"
            b"2026-01-01T00:01:00Z lab sudo: Test : TTY=pts/0 ; USER=root ; COMMAND=/usr/bin/id\n"
            b"2026-01-01T00:02:00Z lab sudo: test : TTY=pts/0 ; USER=guest ; COMMAND=/usr/bin/id\n"
            b"2026-01-01T00:03:00Z lab sudo: test : TTY=pts/0 ; USER=root ; COMMAND=/usr/bin/id")
    # Linux treats Test and test as different users. Only the last sudo entry qualifies.
    rows = parse_log("auth.log", data, "linux_auth").events.to_dict("records")
    results = analyze([dict(row, event_id=i) for i, row in enumerate(rows, 1)], rules)
    assert [r["event_ids"] for r in results] == [[1], [1, 4]]


@pytest.mark.parametrize("groups", [[], "admins", [None], [" "], ["-"]])
def test_bad_groups(tmp_path, groups):
    settings = load_rules()
    settings["PRIV-001"]["groups"] = groups
    path = tmp_path / "custom.json"
    path.write_text(json.dumps(settings))
    with pytest.raises(ValueError):
        load_rules(path)
