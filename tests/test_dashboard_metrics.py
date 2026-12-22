from datetime import date

import pytest
from streamlit.testing.v1 import AppTest

from analyzer import alerts, config, dashboard


FIRST = date(2026, 2, 1)
SECOND = date(2026, 2, 2)


def overview():
    app = AppTest.from_file(str(config.ROOT / "app.py"), default_timeout=20).run()
    app.radio[0].set_value("Overview Dashboard").run()
    assert not app.exception
    return app


def test_empty():
    app = overview()
    assert [m.value for m in app.metric] == ["0"] * 6
    assert not app.get("plotly_chart")


def test_snapshot(imported):
    assert dashboard.snapshot()["metrics"]["Total alerts"] == 0
    alerts.run_detection()
    result = dashboard.snapshot()
    assert list(result["metrics"].values()) == [21, 15, 1, 8, 5, 8]
    assert result["timeline"].Events.tolist() == [16, 5]
    assert result["ips"].iloc[0].tolist() == ["192.0.2.10", 11]
    assert result["accounts"].iloc[0].tolist() == ["demo", 10]
    assert result["severity"].Alerts.tolist() == [5, 3]
    assert len(result["rules"]) == 8
    assert result["recent"].iloc[0].rule_id == "AUDIT-001"
    # An investigation in progress still counts as open.
    alerts.update_review(1, "In Progress", "")
    alerts.update_review(2, "Closed", "")
    assert dashboard.snapshot()["metrics"]["Open investigations"] == 7


def test_dates(imported):
    alerts.run_detection()
    assert list(dashboard.snapshot(FIRST, FIRST)["metrics"].values()) == [16, 15, 1, 4, 3, 4]
    assert list(dashboard.snapshot(SECOND)["metrics"].values()) == [5, 0, 0, 4, 2, 4]
    assert dashboard.snapshot(end=FIRST)["recent"].shape[0] == 4
    with pytest.raises(ValueError):
        dashboard.snapshot(SECOND, FIRST)


def test_ui(imported):
    alerts.run_detection()
    app = overview()
    assert len(app.get("plotly_chart")) == 6
    assert len(app.dataframe[0].value) == 8
    app.date_input[0].set_value(SECOND).run()
    assert [m.value for m in app.metric] == ["5", "0", "0", "4", "2", "4"]
    assert len(app.dataframe[0].value) == 4
    app.date_input[1].set_value(FIRST).run()
    assert app.warning and not app.exception
