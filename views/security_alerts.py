"""Manual detection and investigation of saved findings."""
import sqlite3

import pandas as pd
import streamlit as st

from analyzer import alerts, database
from analyzer.detections.engine import SEVERITIES
from views.detection_rules import show_mapping


def show_investigation(alert_id):
    alert, evidence = alerts.investigation(alert_id)
    st.subheader(f"#{alert_id} · {alert['rule_id']} · {alert['name']}")
    st.caption(f"{alert['severity']} severity · Detected {alert['detected_at']} UTC")
    st.text(alert["explanation"])
    show_mapping(alert["rule_id"], set(evidence.event_type))
    st.markdown("**Supporting events**")
    st.dataframe(evidence, hide_index=True, width="stretch")
    event_id = st.selectbox("Inspect event ID", evidence.event_id.tolist())
    event = database.event_details(event_id)
    with st.expander("Source file and stored message"):
        st.text(event["filename"])
        st.text(event["message"] or "No message supplied by the source.")

    st.subheader("Investigation")
    if alert["reviewed_at"]:
        st.caption(f"Last saved {alert['reviewed_at']} UTC")
    with st.form(f"review_{alert_id}"):
        status = st.selectbox("Investigation status", alerts.STATUSES,
                              index=alerts.STATUSES.index(alert["status"]), key=f"status_{alert_id}")
        notes = st.text_area("Investigation notes", value=alert["notes"], key=f"notes_{alert_id}")
        if st.form_submit_button("Save investigation", type="primary"):
            alerts.update_review(alert_id, status, notes)
            st.session_state.saved_review = alert_id
            st.rerun()


def show_queue():
    st.header("Security Alerts")
    st.caption("Run all eight rules against imported events. Findings require analyst review.")
    if st.button("Run detection", type="primary"):
        with st.spinner("Checking imported events…"):
            added, existing = alerts.run_detection()
        st.success(f"{added} new alerts · {existing} already saved")
    saved = st.session_state.pop("saved_review", None)
    if saved:
        st.success(f"Saved investigation for alert #{saved}.")
    left, right = st.columns(2)
    severity = left.selectbox("Severity", SEVERITIES, index=None, placeholder="All")
    status = right.selectbox("Status", alerts.STATUSES, index=None, placeholder="All")
    state = st.session_state
    if state.get("alert_filters") != (severity, status):
        state.alert_filters = (severity, status)
        state.alert_page = 1
    total, rows = alerts.list_alerts(severity, status, state.alert_page)
    if not total:
        st.info("No matching alerts." if severity or status else
                "No alerts saved. Import logs and run detection to check for findings.")
        return
    pages = (total + alerts.PAGE_SIZE - 1) // alerts.PAGE_SIZE
    # Closing the last alert on a filtered page can make that page disappear.
    if state.alert_page > pages:
        state.alert_page = pages
        st.rerun()
    prev, count, nxt = st.columns([1, 3, 1])
    count.write(f"{total} alerts · Page {state.alert_page} of {pages} · Event times in UTC")
    if prev.button("Previous", disabled=state.alert_page == 1):
        state.alert_page -= 1
        st.rerun()
    if nxt.button("Next", disabled=state.alert_page >= pages):
        state.alert_page += 1
        st.rerun()
    st.dataframe(rows, hide_index=True, width="stretch")
    selected = st.selectbox("Investigate alert ID", rows.alert_id.tolist())
    show_investigation(selected)


def render():
    try:
        database.initialize()
        show_queue()
    except (OSError, sqlite3.Error, pd.errors.DatabaseError, ValueError):
        st.error("Could not complete the operation. Check database access and detection settings.")
