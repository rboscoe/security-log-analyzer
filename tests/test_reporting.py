import csv
from datetime import date
from io import StringIO

import pytest
from streamlit.testing.v1 import AppTest

from analyzer import alerts, config, database, reporting


def read_csv(report):
    data = reporting.csv_bytes(report).decode("utf-8-sig")
    return list(csv.DictReader(StringIO(data, newline="")))


def test_filtered_exports(imported):
    alerts.run_detection()
    report = reporting.build()
    assert len(read_csv(report)) == 8
    target = next(row for row in report.rows if row["rule_id"] == "AUTH-003")
    notes = 'Reviewed, "demo" ✓\n\n# heading\n<script>text</script>\n```'
    alerts.update_review(target["alert_id"], "In Progress", notes)
    day = date(2026, 2, 1)
    selected = reporting.build(day, day, "High", "In Progress", "AUTH-003")
    row, = read_csv(selected)
    assert row["notes"] == notes
    assert len(row["event_ids"].split("; ")) == 11
    assert row["generated_utc"] == selected.generated
    assert not row["technique_id"]
    md = reporting.markdown_bytes(selected).decode()
    assert selected.generated in md and "In Progress" in md
    assert "\n    # heading\n    <script>" in md
    assert md.count("\n    Event ") == 11
    assert read_csv(reporting.build(alert_id=target["alert_id"]))[0]["notes"] == notes
    assert "AUTH-004" not in md
    assert not reporting.build(status="' OR 1=1 --").rows
    assert not reporting.build(start=date(2026, 2, 2), rule_id="AUTH-003").rows
    with pytest.raises(ValueError):
        reporting.build(date(2026, 2, 2), day)


@pytest.mark.parametrize("text", ["=1+1", " +2", "\t-2", "\r\n@x", "\ufeff=1", "＝2"])
def test_formula(text):
    assert reporting.safe_cell(text) == "'" + text


def test_mapping_and_cells(imported):
    alerts.run_detection()
    with database.connection() as db:
        db.execute("UPDATE alerts SET hostname=?, notes=?", ("@host", "=1+2"))
        db.execute("UPDATE events SET event_type='group_member_removed' WHERE event_type='group_member_added'")
    report = reporting.build()
    rows = {row["rule_id"]: row for row in read_csv(report)}
    assert rows["AUTH-004"]["reference"].endswith("T1110/003/")
    assert rows["AUTH-004"]["hostname"] == "'@host"
    assert rows["AUTH-004"]["notes"] == "'=1+2"
    assert not rows["PRIV-001"]["reference"]
    assert b"T1098.007" not in reporting.markdown_bytes(report)


def test_reports_page(imported):
    app = AppTest.from_file(str(config.ROOT / "app.py"), default_timeout=20).run()
    app.radio[0].set_value("Reports").run()
    assert not app.exception and app.info
    alerts.run_detection()
    app.run()
    assert len(app.get("download_button")) == 2
    assert len(app.dataframe[0].value) == 8
    app.selectbox[2].select("AUTH-002").run()
    assert len(app.dataframe[0].value) == 1
    app.selectbox[0].select("Low").run()
    assert not app.get("download_button")
    assert not app.exception


def test_evidence_before_trigger_date(imported):
    alerts.run_detection()
    with database.connection() as db:
        # Move the alert to the next day while keeping its evidence on the original date.
        db.execute("UPDATE alerts SET timestamp='2026-02-02T00:00:00+00:00'")
    report = reporting.build(start=date(2026, 2, 2))
    assert len(report.rows) == 8
    assert any(e["timestamp"].startswith("2026-02-01") for e in report.rows[-1]["evidence"])


def test_export_beyond_preview(imported):
    alerts.run_detection()
    with database.connection() as db:
        db.executemany("""
            INSERT INTO alerts(fingerprint, rule_id, name, severity, timestamp, accounts,
                               source_ips, explanation)
            SELECT ?, rule_id, name, severity, timestamp, accounts, source_ips, explanation
            FROM alerts WHERE alert_id=1
        """, [(str(i),) for i in range(20)])
    report = reporting.build()
    assert len(read_csv(report)) == 28
    assert reporting.markdown_bytes(report).count(b"## Alert ") == 28
