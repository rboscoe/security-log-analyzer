import sqlite3

import pytest
from streamlit.testing.v1 import AppTest

from analyzer import alerts, config, database
from analyzer.detections import engine


def test_empty():
    database.initialize()
    assert alerts.run_detection() == (0, 0)
    assert alerts.list_alerts()[0] == 0


def test_review_and_repeat(imported):
    assert alerts.run_detection() == (8, 0)
    total, rows = alerts.list_alerts("High", "New")
    assert total == 5
    selected = int(rows.loc[rows.rule_id == "AUTH-003", "alert_id"].iloc[0])
    alert, evidence = alerts.investigation(selected)
    assert alert["status"] == "New"
    assert evidence.event_id.tolist() == list(range(1, 12))
    assert evidence.iloc[-1].event_type == "successful_login"
    notes = "Analyst's review\n<script>example</script>"
    alerts.update_review(selected, "False Positive", notes)
    database.initialize()
    assert alerts.run_detection() == (0, 8)
    assert alerts.list_alerts("High", "False Positive")[0] == 1
    assert alerts.list_alerts("Medium", "False Positive")[0] == 0
    saved, linked = alerts.investigation(selected)
    assert saved["notes"] == notes and saved["reviewed_at"]
    assert linked.equals(evidence)


def test_identity_and_rollback(imported):
    finding = engine.analyze(engine.stored_events())[0]
    # This event doesn't exist, so the whole batch should roll back.
    bad = dict(finding, event_ids=[9999])
    with pytest.raises(sqlite3.IntegrityError):
        alerts.save_findings([finding, bad])
    assert alerts.list_alerts()[0] == 0
    assert alerts.save_findings([finding, dict(finding, event_ids=finding["event_ids"][::-1])]) == 1
    with pytest.raises(ValueError):
        alerts.update_review(1, "Invalid", "")
    with pytest.raises(ValueError):
        alerts.update_review(9999, "Closed", "")


def test_pages(imported, monkeypatch):
    monkeypatch.setattr(alerts, "PAGE_SIZE", 4)
    alerts.run_detection()
    first = alerts.list_alerts()[1]
    second = alerts.list_alerts(page=2)[1]
    assert len(set(first.alert_id) | set(second.alert_id)) == 8


def open_alerts():
    app = AppTest.from_file(str(config.ROOT / "app.py"), default_timeout=15).run()
    app.radio[0].set_value("Security Alerts").run()
    return app


def test_review_ui(imported):
    app = open_alerts()
    app.button[0].click().run()
    assert "8 new" in app.success[0].value
    assert app.dataframe[1].value.iloc[0].event_type == "audit_log_cleared"
    app.selectbox[-1].select("In Progress")
    app.text_area[0].set_value("Checking authorization")
    app.button[-1].click().run()
    assert "Saved investigation" in app.success[0].value
    app = open_alerts()
    app.selectbox[1].select("In Progress").run()
    assert len(app.dataframe[0].value) == 1
    assert app.text_area[0].value == "Checking authorization"
    app.button[0].click().run()
    assert "8 already saved" in app.success[0].value
    app.selectbox[-1].select("Closed")
    app.button[-1].click().run()
    assert "No matching" in app.info[0].value
    assert alerts.list_alerts(status="Closed")[0] == 1
    assert not app.exception
