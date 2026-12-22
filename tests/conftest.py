import pytest

from analyzer import config, database
from analyzer.detections import engine
from analyzer.validation import parse_log


@pytest.fixture(autouse=True)
def isolated_database(tmp_path, monkeypatch):
    # Tests that save rules or import logs should only touch temporary files.
    monkeypatch.setattr(engine, "LOCAL", tmp_path / "data" / "rules.local.json")
    monkeypatch.setattr(config, "DATABASE", tmp_path / "data" / "test.sqlite3")


@pytest.fixture
def imported(monkeypatch):
    # Keep scenario counts stable when users tune their local settings.
    defaults = {
        "AUTH-001": {"threshold": 5, "minutes": 5},
        "AUTH-002": {"threshold": 10, "minutes": 5},
        "AUTH-003": {"threshold": 5, "minutes": 10},
        "AUTH-004": {"threshold": 5, "minutes": 10},
        "ACCT-001": {"expected_accounts": [], "expected_creators": []},
        "PRIV-001": {"groups": ["Administrators"]},
        "PRIV-002": {"minutes": 15},
        "AUDIT-001": {},
    }
    monkeypatch.setattr(engine, "load_rules", lambda: defaults)
    database.initialize()
    for filename in ("synthetic_authentication.csv", "synthetic_admin.csv"):
        data = (config.SAMPLES / filename).read_bytes()
        result = parse_log(filename, data, "windows_csv")
        database.save_import(filename, "windows_csv", data, result)
