"""Local synthetic workload. All writes go to a temporary database."""
from datetime import datetime, timedelta
from tempfile import TemporaryDirectory
from pathlib import Path
from time import perf_counter
from unittest.mock import patch

from analyzer import alerts, config, dashboard, database, reporting
from analyzer.detections import engine
from analyzer.validation import parse_log


def measure(name, function, *args):
    start = perf_counter()
    result = function(*args)
    print(f"{name}: {perf_counter() - start:.3f} s", flush=True)
    return result


def run(count):
    start = datetime(2026, 1, 1)
    lines = ["Timestamp,Id,Computer,Username,IpAddress"]
    for i in range(count):
        stamp = (start + timedelta(seconds=i)).isoformat()
        # Give each account ten early failures and then normal logins.
        code = 4625 if i % 1000 < 10 else 4624
        lines.append(f"{stamp}Z,{code},LAB,demo{i // 1000},192.0.2.10")
    data = "\n".join(lines).encode()
    print(count, "records,", len(data), "bytes")
    parsed = measure("Parse", parse_log, "lab.csv", data, "windows_csv")
    assert not parsed.errors and len(parsed.events) == count
    database.initialize()
    saved = measure("Store", database.save_import, "lab.csv", "windows_csv", data, parsed)
    assert saved.added == count
    found = measure("Detect and save", alerts.run_detection)
    assert found == (3 * (count // 1000), 0)
    assert measure("Repeat scan", alerts.run_detection) == (0, found[0])
    assert measure("Dashboard", dashboard.snapshot)["metrics"]["Total events"] == count
    measure("Keyword search", database.find_events, database.Filters(keyword="demo1"))
    report = measure("Report query", reporting.build)
    assert len(report.rows) == found[0]
    measure("CSV", reporting.csv_bytes, report)
    measure("Markdown", reporting.markdown_bytes, report)
    with database.connection() as db:
        assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        assert not db.execute("PRAGMA foreign_key_check").fetchall()
    print("Integrity OK,", found[0], "alerts")


if __name__ == "__main__":
    for size in (10_000, 100_000):
        # Start each run with an empty database and leave the user's logs untouched.
        with TemporaryDirectory() as folder:
            root = Path(folder)
            with patch.object(config, "DATABASE", root / "test.db"), patch.object(engine, "LOCAL", root / "rules.json"):
                run(size)
