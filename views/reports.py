"""Filtered local downloads, with no server-side report files."""
import sqlite3

import streamlit as st

from analyzer import alerts, database, reporting
from analyzer.detections.engine import NAMES, SEVERITIES


def render():
    st.header("Reports")
    st.caption("Export saved alerts by trigger date (UTC, inclusive). Blank filters include all values.")
    left, right = st.columns(2)
    start = left.date_input("From", value=None, min_value="1900-01-01", max_value="2100-12-31")
    end = right.date_input("Through", value=None, min_value="1900-01-01", max_value="2100-12-31")
    a, b, c, d = st.columns(4)
    severity = a.selectbox("Severity", SEVERITIES, index=None, placeholder="All")
    status = b.selectbox("Status", alerts.STATUSES, index=None, placeholder="All")
    rule = c.selectbox("Detection rule", list(NAMES), index=None, placeholder="All")
    alert_id = d.number_input("Alert ID", min_value=1, value=None, placeholder="All")
    try:
        database.initialize()
        report = reporting.build(start, end, severity, status, rule, alert_id)
    except ValueError as error:
        st.warning(str(error))
        return
    except (sqlite3.Error, OSError):
        st.error("Cannot read saved alerts. Check local database access.")
        return
    if not report.rows:
        st.info("No matching alerts. Clear filters or run detection under Security Alerts.")
        return
    st.subheader(f"{len(report.rows)} matching alerts")
    st.caption(f"Generated {report.generated} · Preview shows the first 25 matches. Downloads include all matches.")
    fields = ("alert_id", "timestamp", "severity", "status", "rule_id", "name", "hostname")
    st.dataframe([{key: row[key] for key in fields} for row in report.rows[:25]], hide_index=True)
    st.warning("Downloads include investigation notes and account details. Store them privately.")
    # Use one timestamp for both downloads and keep colons out of Windows filenames.
    stamp = report.generated[:19].replace(":", "") + "Z"
    csv_col, md_col = st.columns(2)
    csv_col.download_button("Download alerts (CSV)", reporting.csv_bytes(report),
                            f"alerts-{stamp}.csv", "text/csv", on_click="ignore")
    md_col.download_button("Download investigation report (Markdown)", reporting.markdown_bytes(report),
                           f"investigation-{stamp}.md", "text/markdown", on_click="ignore")
