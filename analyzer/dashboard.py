"""Read a consistent snapshot of events and saved alerts."""
import pandas as pd

from . import database


def snapshot(start=None, end=None):
    if start and end and start > end:
        raise ValueError("Start date must be on or before the end date.")
    bounds, params = [], []
    if start:
        bounds.append("timestamp >= ?")
        params.append(start.isoformat())
    if end:
        bounds.append("substr(timestamp, 1, 10) <= ?")
        params.append(end.isoformat())
    where = " AND ".join(bounds) or "1"

    with database.connection() as db:
        # Read the totals and charts together so a new import can't put them out of sync.
        db.execute("BEGIN")

        def query(sql):
            return pd.read_sql_query(sql, db, params=params)

        events = f" FROM events WHERE {where}"
        alerts = f" FROM alerts WHERE {where}"
        counts = db.execute("""
            SELECT COUNT(*), COUNT(CASE WHEN event_type='failed_login' THEN 1 END),
                   COUNT(CASE WHEN event_type='successful_login' THEN 1 END)
        """ + events, params).fetchone()
        reviews = db.execute("""
            SELECT COUNT(*), COUNT(CASE WHEN severity='High' THEN 1 END),
                   COUNT(CASE WHEN status IN ('New','In Progress') THEN 1 END)
        """ + alerts, params).fetchone()
        return {
            "metrics": dict(zip(("Total events", "Failed logins", "Successful logins",
                                 "Total alerts", "High severity", "Open investigations"),
                                counts + reviews)),
            "timeline": query("SELECT substr(timestamp,1,10) AS Day, COUNT(*) AS Events"
                              + events + " GROUP BY Day ORDER BY Day"),
            "ips": query("SELECT source_ip AS IP, COUNT(*) AS Events" + events + """
                AND source_ip IS NOT NULL GROUP BY source_ip
                ORDER BY Events DESC, source_ip LIMIT 10"""),
            "accounts": query("SELECT username AS Account, COUNT(*) AS Failures" + events + """
                AND event_type='failed_login' AND username IS NOT NULL AND username != '-'
                GROUP BY username ORDER BY Failures DESC, username LIMIT 10"""),
            "severity": query("SELECT severity AS Severity, COUNT(*) AS Alerts" + alerts
                              + " GROUP BY severity ORDER BY severity"),
            "rules": query("SELECT rule_id AS Rule, COUNT(*) AS Alerts" + alerts
                           + " GROUP BY rule_id ORDER BY Alerts DESC, rule_id"),
            "recent": query("SELECT alert_id, timestamp, severity, rule_id, name, hostname, status"
                            + alerts + " ORDER BY timestamp DESC, alert_id DESC LIMIT 10"),
        }
