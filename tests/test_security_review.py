import pytest
from streamlit.testing.v1 import AppTest

from analyzer import config, database, reporting
from analyzer.detections import engine
from analyzer.validation import parse_log


def test_blank_first_line():
    with pytest.raises(ValueError):
        parse_log("test.csv", b"\nTimestamp,Id\n", "windows_csv")


def test_padded_id():
    data = b"Timestamp,Id\n2026-01-01T00:00:00Z,04625"
    assert parse_log("a.csv", data, "windows_csv").events.iloc[0].event_type == "failed_login"


@pytest.mark.parametrize("body", [
    "<Events>" + "<Event>" * 70 + "</Event>" * 70 + "</Events>",
    "<!DOCTYPE Event><Event/>",
    "<Events><Event/></Events><bad>",
])
def test_xml_limits(body):
    with pytest.raises(ValueError):
        parse_log("a.xml", body.encode(), "windows_xml")


def test_conflicting_settings(tmp_path):
    path = tmp_path / "rules.json"
    text = engine.SETTINGS.read_text().replace('"threshold": 5', '"threshold": 6, "threshold": 5')
    path.write_text(text)
    with pytest.raises(ValueError):
        engine.load_rules(path)


def test_no_cross_host_privileges():
    events = engine.sample_events("synthetic_admin.csv")
    events[0]["hostname"] = events[2]["hostname"] = "-"
    assert "PRIV-002" not in {r["rule_id"] for r in engine.analyze(events)}


def test_local_settings():
    import tomllib
    config_file = config.ROOT / ".streamlit" / "config.toml"
    settings = tomllib.loads(config_file.read_text())
    assert settings["server"]["address"] == "127.0.0.1"
    assert settings["browser"]["gatherUsageStats"] is False


def test_xml_elements_and_record_limits(monkeypatch):
    from analyzer import validation

    with pytest.raises(ValueError, match="element limits"):
        parse_log("test.xml", b"<Event>" + b"<Data/>" * 4096 + b"</Event>", "windows_xml")
    monkeypatch.setattr(validation, "MAX_RECORDS", 1)
    with pytest.raises(ValueError, match="Too many"):
        parse_log("test.xml", b"<Events><Event/><Event/></Events>", "windows_xml")


def test_damaged_db():
    config.DATABASE.parent.mkdir()
    content = b"synthetic damaged database" * 30
    config.DATABASE.write_bytes(content)
    app = AppTest.from_file(str(config.ROOT / "app.py"), default_timeout=20).run()
    for page in ("Import Logs", "Security Alerts", "Event Explorer", "Reports", "Overview Dashboard"):
        app.radio[0].set_value(page).run()
        assert app.error and not app.exception
    assert config.DATABASE.read_bytes() == content


def test_untrusted_fields_roundtrip():
    import csv
    from io import StringIO
    from analyzer import alerts

    database.initialize()
    data = (b"Timestamp,Id,Computer,SubjectUserName,Message\r\n"
            b"2026-01-01T00:00:00Z,1102,=1+1,O'Brien,synthetic\r\n")
    parsed = parse_log("log.csv", data, "windows_csv")
    database.save_import("log.csv", "windows_csv", data, parsed)
    alerts.run_detection()
    note = 'Review",=1+1\r\n# test\n<img src="example">'
    alerts.update_review(1, "Closed", note)
    report = reporting.build()
    csv_file = StringIO(reporting.csv_bytes(report).decode("utf-8-sig"), newline="")
    row, = csv.DictReader(csv_file)
    assert row["hostname"] == "'=1+1" and row["notes"] == note
    assert b"\n    <img" in reporting.markdown_bytes(report)
    assert database.event_details(1)["hostname"] == "=1+1"


def test_complete_workflow():
    app = AppTest.from_file(str(config.ROOT / "app.py"), default_timeout=20).run()
    path = config.SAMPLES / "synthetic_authentication.csv"
    app.file_uploader[0].set_value((path.name, path.read_bytes(), "text/csv")).run()
    app.button[0].click().run()
    app.button[0].click().run()
    assert "already imported" in app.info[0].value
    app.radio[0].set_value("Event Explorer").run()
    assert len(app.dataframe[0].value) == 16
    app.radio[0].set_value("Detection Rules").run()
    # Submit the change with the form before running detection.
    app.checkbox[0].uncheck()
    app.button[0].click().run()
    assert engine.load_rules()["AUTH-001"]["enabled"] is False
    app.radio[0].set_value("Security Alerts").run()
    app.button[0].click().run()
    assert "3 new" in app.success[0].value
    app.selectbox[-1].select("Closed")
    app.text_area[0].set_value("Synthetic review")
    app.button[-1].click().run()
    app.radio[0].set_value("Overview Dashboard").run()
    assert app.metric[-1].value == "2"
    app.radio[0].set_value("Reports").run()
    app.selectbox[1].select("Closed").run()
    assert len(app.dataframe[0].value) == 1
    report = reporting.build(status="Closed")
    assert b"Synthetic review" in reporting.csv_bytes(report)
    assert b"Synthetic review" in reporting.markdown_bytes(report)
    assert not app.exception
    with database.connection() as db:
        assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        assert not db.execute("PRAGMA foreign_key_check").fetchall()
