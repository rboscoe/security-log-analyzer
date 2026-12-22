from datetime import datetime

import pytest
from streamlit.testing.v1 import AppTest

from analyzer import config, database
from analyzer.database import Filters, find_events
from analyzer.validation import parse_log


@pytest.fixture
def events():
    database.initialize()
    data = (b"timestamp,id,computer,username,subjectusername,ipaddress,message\n"
            b"2026-01-01T00:00:00Z,4625,LAB,demo,admin,192.0.2.1,100%_test\n"
            b"2026-01-01T00:00:00.123Z,4624,LAB,demo,,192.0.2.2,Welcome\n"
            b"2026-01-01T00:00:01Z,1102,OTHER,,,,Cleared\n")
    database.save_import("lab.csv", "windows_csv", data,
                         parse_log("lab.csv", data, "windows_csv"))


def test_combined(events):
    filters = Filters("100%_", "ADMIN", "lab", "192.0.2.1", "windows", "failed_login", "failure")
    total, rows = find_events(filters)
    assert total == 1
    assert rows.event_id.tolist() == [1]
    assert find_events(Filters(username="demo"))[0] == 2
    assert find_events(Filters(source_type="linux"))[0] == 0
    assert find_events(Filters(username="demo", outcome="unknown"))[0] == 0


@pytest.mark.parametrize("text,count", [("%", 1), ("_test", 1), ("_elcome", 0), ("WELCOME", 1), ("' OR 1=1 --", 0)])
def test_literal_search(events, text, count):
    assert find_events(Filters(keyword=text))[0] == count


def test_dates(events):
    first = datetime(2026, 1, 1)
    next_second = datetime(2026, 1, 1, 0, 0, 1)
    assert find_events(Filters(start=first, end=first))[1].event_id.tolist() == [2, 1]
    assert find_events(Filters(start=next_second))[0] == 1
    with pytest.raises(ValueError):
        find_events(Filters(start=next_second, end=first))


def test_detail(events):
    detail = database.event_details(1)
    assert detail["filename"] == "lab.csv"
    assert detail["message"] == "100%_test"
    assert database.event_details(99) is None


def explorer():
    app = AppTest.from_file(str(config.ROOT / "app.py"), default_timeout=15).run()
    app.radio[0].set_value("Event Explorer").run()
    assert not app.exception
    return app


def test_empty():
    assert "No events" in explorer().info[0].value


def test_import_to_details():
    app = AppTest.from_file(str(config.ROOT / "app.py"), default_timeout=15).run()
    app.checkbox[0].check().run()
    app.button[0].click().run()
    app.radio[0].set_value("Event Explorer").run()
    app.selectbox[-1].select(1).run()
    assert app.text[0].value == "Synthetic failed login"
    app.selectbox(key="filter_outcome").select("success").run()
    assert app.text[0].value == "Synthetic successful login"
    assert not app.exception


def test_pages_and_clear(events):
    data = b"timestamp,id\n" + b"2026-02-01T00:00:00Z,1102\n" * 26
    database.save_import("more.csv", "windows_csv", data,
                         parse_log("more.csv", data, "windows_csv"))
    app = explorer()
    assert app.dataframe[0].value.event_id.tolist() == list(range(29, 4, -1))
    # Most rows share a timestamp. Changing pages should never repeat or skip an ID.
    app.button[2].click().run()
    assert app.dataframe[0].value.event_id.tolist() == [4, 3, 2, 1]
    app.text_input(key="filter_keyword").set_value("welcome").run()
    assert app.text[0].value == "Welcome"
    app.text_input(key="filter_host").set_value("missing").run()
    assert "No matching" in app.info[0].value
    app.button[0].click().run()
    assert len(app.dataframe[0].value) == 25
    assert not app.exception
