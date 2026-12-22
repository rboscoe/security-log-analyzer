"""Persist detection results and their supporting events in one transaction."""
from hashlib import sha256
import json
import sqlite3

import pandas as pd

from . import database
from .detections import engine

STATUSES = ("New", "In Progress", "True Positive", "False Positive", "Closed")
PAGE_SIZE = 25


def run_detection():
    findings = engine.analyze(engine.stored_events())
    added = save_findings(findings)
    return added, len(findings) - added


def save_findings(findings):
    added = 0
    with database.connection() as db:
        for item in findings:
            ids = sorted(set(item["event_ids"]))
            if not ids:
                raise ValueError("Missing supporting events")
            # The same evidence can come back in a different order on the next scan.
            identity = json.dumps([item["rule_id"], ids]).encode()
            cursor = db.execute("""
                INSERT INTO alerts(fingerprint, rule_id, name, severity, timestamp,
                                   hostname, accounts, source_ips, explanation)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(fingerprint) DO NOTHING
            """, (sha256(identity).hexdigest(), item["rule_id"], item["name"],
                  item["severity"], item["timestamp"], item["hostname"],
                  ", ".join(item["accounts"]), ", ".join(item["source_ips"]),
                  item["explanation"]))
            # Leave the original evidence and review notes alone if the alert already exists.
            if cursor.rowcount:
                db.executemany("INSERT INTO alert_events(alert_id, event_id) VALUES (?, ?)",
                               [(cursor.lastrowid, event_id) for event_id in ids])
                added += 1
    return added


def list_alerts(severity=None, status=None, page=1):
    conditions, params = [], []
    for field, value in (("severity", severity), ("status", status)):
        if value:
            conditions.append(field + " = ?")
            params.append(value)
    where = " WHERE " + " AND ".join(conditions) if conditions else ""
    with database.connection() as db:
        total = db.execute("SELECT COUNT(*) FROM alerts" + where, params).fetchone()[0]
        rows = pd.read_sql_query("""
            SELECT alert_id, severity, status, rule_id, name, timestamp, hostname, accounts, source_ips
            FROM alerts
        """ + where + " ORDER BY timestamp DESC, alert_id DESC LIMIT ? OFFSET ?",
            db, params=[*params, PAGE_SIZE, (page - 1) * PAGE_SIZE])
    return total, rows


def investigation(alert_id):
    with database.connection() as db:
        db.row_factory = sqlite3.Row
        alert = db.execute("SELECT * FROM alerts WHERE alert_id=?", (alert_id,)).fetchone()
        if not alert:
            raise ValueError("Unknown alert")
        evidence = pd.read_sql_query("""
            SELECT event_id, timestamp, event_type, source_type, hostname, username,
                   actor_username, target_group, source_ip, source_event_id
            FROM alert_events JOIN events USING(event_id)
            WHERE alert_id=? ORDER BY timestamp, event_id
        """, db, params=[alert_id])
        return dict(alert), evidence


def update_review(alert_id, status, notes):
    if status not in STATUSES:
        raise ValueError("Unknown status")
    with database.connection() as db:
        cursor = db.execute("""
            UPDATE alerts SET status=?, notes=?, reviewed_at=CURRENT_TIMESTAMP
            WHERE alert_id=?
        """, (status, notes, alert_id))
        if not cursor.rowcount:
            raise ValueError("Unknown alert")
