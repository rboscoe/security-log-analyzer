"""SQLite imports, history and event investigation queries."""
from collections import Counter
from contextlib import closing, contextmanager
from dataclasses import dataclass
from datetime import datetime
from hashlib import sha256
import json
import sqlite3

import pandas as pd

from . import config
from .normalization import COLUMNS
from .validation import ParseResult


@contextmanager
def connection():
    config.DATABASE.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(config.DATABASE)) as db:
        # SQLite needs foreign key checks turned on for each connection.
        db.execute("PRAGMA foreign_keys = ON")
        with db:
            yield db


def initialize():
    with connection() as db:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS imports (
                import_id INTEGER PRIMARY KEY,
                filename TEXT NOT NULL,
                source TEXT NOT NULL,
                file_hash TEXT UNIQUE NOT NULL,
                imported_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                added INTEGER NOT NULL DEFAULT 0,
                duplicates INTEGER NOT NULL DEFAULT 0,
                rejected INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS events (
                event_id INTEGER PRIMARY KEY,
                import_id INTEGER NOT NULL REFERENCES imports(import_id),
                event_hash TEXT UNIQUE NOT NULL,
                timestamp TEXT NOT NULL, source_type TEXT NOT NULL,
                source_event_id TEXT, event_type TEXT NOT NULL, hostname TEXT,
                username TEXT, actor_username TEXT, source_ip TEXT,
                outcome TEXT NOT NULL, target_group TEXT, message TEXT
            );
            CREATE INDEX IF NOT EXISTS events_time ON events(timestamp);
            CREATE INDEX IF NOT EXISTS events_import ON events(import_id);
            CREATE INDEX IF NOT EXISTS events_type_time ON events(event_type, timestamp);
            CREATE TABLE IF NOT EXISTS alerts (
                alert_id INTEGER PRIMARY KEY,
                fingerprint TEXT UNIQUE NOT NULL,
                rule_id TEXT NOT NULL, name TEXT NOT NULL, severity TEXT NOT NULL,
                timestamp TEXT NOT NULL, detected_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                hostname TEXT, accounts TEXT NOT NULL, source_ips TEXT NOT NULL,
                explanation TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'New' CHECK(status IN
                    ('New','In Progress','True Positive','False Positive','Closed')),
                notes TEXT NOT NULL DEFAULT '', reviewed_at TEXT
            );
            CREATE TABLE IF NOT EXISTS alert_events (
                alert_id INTEGER NOT NULL REFERENCES alerts(alert_id),
                event_id INTEGER NOT NULL REFERENCES events(event_id),
                PRIMARY KEY(alert_id, event_id)
            );
            CREATE INDEX IF NOT EXISTS alert_time ON alerts(timestamp, alert_id);
        """)


@dataclass
class Summary:
    added: int
    duplicates: int
    rejected: int
    repeated_file: bool = False


def event_rows(import_id, events):
    # Count occurrences so repeated identical logins in one file survive.
    counts = Counter()
    for values in events[COLUMNS].itertuples(index=False, name=None):
        fields = dict(zip(COLUMNS, values))
        if fields["source_event_id"] in ("4624", "4625") and all(
            fields[key] for key in ("hostname", "username", "source_ip")
        ):
            # CSV and XML can describe the same login with different messages.
            del fields["message"]
        digest = sha256(json.dumps(fields, sort_keys=True).encode()).hexdigest()
        counts[digest] += 1
        yield (import_id, f"{digest}:{counts[digest]}", *values)


def save_import(filename, source, data, result: ParseResult):
    if result.events.empty:
        raise ValueError("No valid events to import")
    rejected = len(result.errors)
    total = len(result.events)
    with connection() as db:
        cursor = db.execute("""
            INSERT INTO imports(filename, source, file_hash, rejected)
            VALUES (?, ?, ?, ?) ON CONFLICT(file_hash) DO NOTHING
        """, (filename, source, sha256(data).hexdigest(), rejected))
        # A renamed copy still has the same file hash.
        if not cursor.rowcount:
            return Summary(0, total, rejected, True)
        import_id = cursor.lastrowid
        inserted = db.executemany("""
            INSERT INTO events(import_id, event_hash, timestamp, source_type,
                source_event_id, event_type, hostname, username, actor_username,
                source_ip, outcome, target_group, message)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(event_hash) DO NOTHING
        """, event_rows(import_id, result.events))
        added = inserted.rowcount
        db.execute("UPDATE imports SET added=?, duplicates=? WHERE import_id=?",
                   (added, total - added, import_id))
        return Summary(added, total - added, rejected)


def recent_imports():
    with connection() as db:
        return pd.read_sql_query("""
            SELECT imported_at AS "Imported (UTC)", filename AS File, source AS Format,
                   added AS Added, duplicates AS Duplicates, rejected AS Rejected
            FROM imports ORDER BY import_id DESC LIMIT 25
        """, db)


@dataclass(frozen=True)
class Filters:
    keyword: str = ""
    username: str = ""
    hostname: str = ""
    source_ip: str = ""
    source_type: str = ""
    event_type: str = ""
    outcome: str = ""
    start: datetime | None = None
    end: datetime | None = None


def event_types():
    with connection() as db:
        return [row[0] for row in db.execute(
            "SELECT DISTINCT event_type FROM events ORDER BY event_type"
        )]


def find_events(filters, page=1, size=25):
    """Return total matches and one page. Both UTC bounds include the full second."""
    if page < 1 or not 1 <= size <= 100:
        raise ValueError("Invalid page or page size")
    if filters.start and filters.end and filters.start > filters.end:
        raise ValueError("Start must be at or before end.")
    clauses, params = [], []
    for field in ("hostname", "source_ip", "source_type", "event_type", "outcome"):
        value = getattr(filters, field)
        if value:
            clauses.append(f"{field} = ? COLLATE NOCASE")
            params.append(value)
    if filters.username:
        clauses.append("(username = ? COLLATE NOCASE OR actor_username = ? COLLATE NOCASE)")
        params.extend([filters.username] * 2)
    if filters.keyword:
        # Only schema constants enter SQL. instr treats % and _ as literal text.
        clauses.append("(" + " OR ".join(
            f"instr(lower({field}), lower(?)) > 0" for field in COLUMNS
        ) + ")")
        params.extend([filters.keyword] * len(COLUMNS))
    if filters.start:
        clauses.append("timestamp >= ?")
        params.append(filters.start.isoformat(timespec="seconds"))
    # Include events with fractional seconds right up to the end of the selected second.
    if filters.end:
        clauses.append("substr(timestamp, 1, 19) <= ?")
        params.append(filters.end.isoformat(timespec="seconds"))
    where = " WHERE " + " AND ".join(clauses) if clauses else ""
    with connection() as db:
        db.execute("BEGIN")
        total = db.execute("SELECT COUNT(*) FROM events" + where, params).fetchone()[0]
        rows = pd.read_sql_query("""
            SELECT event_id, timestamp, source_type, event_type, username,
                   actor_username, source_ip, hostname, outcome, source_event_id
            FROM events
        """ + where + " ORDER BY timestamp DESC, event_id DESC LIMIT ? OFFSET ?",
            db, params=[*params, size, (page - 1) * size])
    return total, rows


def event_details(event_id):
    with connection() as db:
        db.row_factory = sqlite3.Row
        row = db.execute("""
            SELECT events.*, imports.filename, imports.imported_at
            FROM events JOIN imports USING (import_id) WHERE event_id = ?
        """, (event_id,)).fetchone()
        return dict(row) if row else None
