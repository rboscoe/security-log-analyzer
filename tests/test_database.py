import sqlite3
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from analyzer import config, database
from analyzer.validation import parse_log


def setup_function():
    database.initialize()


def save(data):
    name = "O'Brien.csv"
    return database.save_import(name, "windows_csv", data, parse_log(name, data, "windows_csv"))


HEADER = b"Timestamp,Id,Username\n"
ROW = b"2026-01-01T00:00:00Z,4625,O'Brien\n"


def test_counts_and_persistence():
    data = HEADER + ROW * 2 + b"bad\n"
    assert save(data) == database.Summary(2, 0, 1)
    database.initialize()
    assert save(data).repeated_file
    assert save(HEADER + ROW * 3) == database.Summary(1, 2, 0)
    assert len(database.recent_imports()) == 2
    with sqlite3.connect(config.DATABASE) as db:
        assert db.execute("SELECT username FROM events").fetchall() == [("O'Brien",)] * 3


def test_atomic_rollback():
    data = HEADER + ROW * 2
    result = parse_log("test.csv", data, "windows_csv")
    # Break the second insert to check that the first one rolls back too.
    result.events.loc[1, "event_type"] = None
    with pytest.raises(sqlite3.IntegrityError):
        database.save_import("test.csv", "windows_csv", data, result)
    assert database.recent_imports().empty
    assert save(data).added == 2


def test_no_valid_rows():
    with pytest.raises(ValueError):
        save(HEADER + b"bad\n")
    assert database.recent_imports().empty


def test_sample_ui():
    app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py"), default_timeout=15)
    app.run()
    app.checkbox[0].check().run()
    assert database.recent_imports().empty
    app.button[0].click().run()
    assert "2 added" in app.success[0].value
    app.button[0].click().run()
    assert "already imported" in app.info[0].value
    app.selectbox[0].select("Windows XML").run()
    app.button[0].click().run()
    assert "1 added · 1 duplicates" in app.success[0].value
    app.selectbox[0].select("Linux authentication").run()
    app.button[0].click().run()
    assert "5 added" in app.success[0].value
    assert not app.exception
    assert database.recent_imports().Added.sum() == 8


def test_uploaded_csv():
    app = AppTest.from_file(str(config.ROOT / "app.py"), default_timeout=15).run()
    app.file_uploader[0].set_value(("test.csv", HEADER + ROW + b"bad\n", "text/csv")).run()
    assert database.recent_imports().empty
    app.button[0].click().run()
    assert "1 added · 0 duplicates skipped · 1 rejected" in app.success[0].value
    app = AppTest.from_file(str(config.ROOT / "app.py"), default_timeout=15).run()
    assert app.dataframe[0].value.iloc[0]["File"] == "test.csv"
