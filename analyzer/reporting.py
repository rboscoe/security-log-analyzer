"""Generate both exports from the same local snapshot."""
import csv
from dataclasses import dataclass
from datetime import datetime, timezone
from io import StringIO
import sqlite3
import unicodedata

from . import database
from .detections.catalog import mapping_for


@dataclass
class Report:
    generated: str
    filters: dict
    rows: list


def build(start=None, end=None, severity=None, status=None, rule_id=None, alert_id=None):
    if start and end and start > end:
        raise ValueError("Start date must be on or before the end date.")
    filters = {}
    conditions, values = [], []
    for field, value in (("severity", severity), ("status", status), ("rule_id", rule_id),
                         ("alert_id", alert_id)):
        if value:
            conditions.append(f"a.{field} = ?")
            values.append(value)
            filters[field] = value
    for label, op, day in (("from", ">=", start), ("through", "<=", end)):
        if day:
            conditions.append(f"substr(a.timestamp,1,10) {op} ?")
            values.append(day.isoformat())
            filters[label] = day.isoformat()
    where = " WHERE " + " AND ".join(conditions) if conditions else ""
    rows = {}
    with database.connection() as db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN")
        for row in db.execute("""
            SELECT alert_id, rule_id, name, severity, status, timestamp, detected_at,
                   hostname, accounts, source_ips, explanation, notes, reviewed_at
            FROM alerts a
        """ + where + " ORDER BY a.timestamp DESC, alert_id DESC", values):
            rows[row["alert_id"]] = dict(row, evidence=[])
        # Filter by alert time so earlier events that explain the alert stay in the report.
        for event in db.execute("""
            SELECT a.alert_id, e.event_id, e.timestamp, e.source_type, e.source_event_id,
                   e.event_type, e.hostname, e.username, e.actor_username, e.target_group, e.source_ip
            FROM alerts a JOIN alert_events x ON x.alert_id=a.alert_id
            JOIN events e ON e.event_id=x.event_id
        """ + where + " ORDER BY e.timestamp, e.event_id", values):
            rows[event["alert_id"]]["evidence"].append(dict(event))
    for row in rows.values():
        mapping = mapping_for(row["rule_id"], {e["event_type"] for e in row["evidence"]})
        code, name, tactic = mapping or ("", "", "")
        url = "https://attack.mitre.org/techniques/" + code.replace(".", "/") + "/" if code else ""
        row.update(technique_id=code, technique=name, tactic=tactic, reference=url)
    return Report(datetime.now(timezone.utc).isoformat(timespec="seconds"), filters, list(rows.values()))


def safe_cell(value):
    if not isinstance(value, str):
        return value
    # Guard formula prefixes even behind spaces, controls or invisible format marks.
    for char in unicodedata.normalize("NFKC", value):
        if char.isspace() or unicodedata.category(char) in ("Cc", "Cf"):
            continue
        if char in "=+-@":
            return "'" + value
        break
    return value


def csv_bytes(report):
    output = StringIO(newline="")
    writer = csv.writer(output, quoting=csv.QUOTE_ALL)
    fields = ("alert_id", "rule_id", "name", "severity", "status", "timestamp", "detected_at",
              "hostname", "accounts", "source_ips", "explanation", "notes", "reviewed_at",
              "technique_id", "technique", "tactic", "reference")
    writer.writerow(["generated_utc", *fields, "event_ids"])
    for row in report.rows:
        ids = "; ".join(str(e["event_id"]) for e in row["evidence"])
        writer.writerow([report.generated, *(safe_cell(row[key]) for key in fields), ids])
    # The UTF-8 marker helps Windows spreadsheet readers recognize names with accents.
    return output.getvalue().encode("utf-8-sig")


def literal(text):
    # Indent every line to keep imported text out of Markdown and HTML syntax.
    return "\n".join("    " + line for line in text.splitlines())


def markdown_bytes(report):
    scope = ", ".join(f"{key} = {value}" for key, value in report.filters.items())
    parts = ["# Security investigation report", f"Generated {report.generated} · All times UTC",
             f"{len(report.rows)} alerts · Filters apply to triggering events",
             literal(scope or "All saved alerts"),
             "Findings require analyst review. ATT&CK references describe possible behavior."]
    for row in report.rows:
        parts.append(f"## Alert {row['alert_id']}")
        parts.append(literal("\n".join([
            f"{row['rule_id']} · {row['name']}",
            f"Severity {row['severity']} | Status {row['status']}",
            f"Triggered {row['timestamp']} | Detected {row['detected_at']}",
            f"Host {row['hostname'] or 'Unknown'} | Accounts {row['accounts'] or 'Unknown'}",
            f"Source IPs {row['source_ips'] or 'Unknown'}", row["explanation"]])))
        if row["reference"]:
            parts.append(f"[{row['technique_id']} · {row['technique']}]({row['reference']}) · {row['tactic']}")
        else:
            parts.append("No ATT&CK mapping assigned.")
        parts.extend(["### Investigation notes", literal("Last review " + (row["reviewed_at"] or "pending")),
                      literal(row["notes"] or "No notes recorded."), "### Supporting events"])
        for event in row["evidence"]:
            lines = [f"Event {event['event_id']} · {event['timestamp']} · {event['event_type']}"]
            for key, label in (("source_type", "Source"), ("source_event_id", "Source ID"),
                               ("hostname", "Host"), ("username", "Account"),
                               ("actor_username", "Actor"), ("target_group", "Group"),
                               ("source_ip", "Source IP")):
                if event[key]:
                    lines.append(f"{label}  {event[key]}")
            parts.append(literal("\n".join(lines)))
    return ("\n\n".join(parts) + "\n").encode("utf-8")
