"""Streamlit entry point for the local Security Log Analyzer."""

import streamlit as st

from views import detection_rules, event_explorer, import_logs, overview, reports, security_alerts

st.set_page_config(page_title="Security Log Analyzer", layout="wide")
st.title("Security Log Analyzer")
# Start on Import Logs so a first-time user can load the sample data.
page = st.sidebar.radio("Navigation", ["Overview Dashboard", "Import Logs", "Event Explorer",
                                       "Security Alerts", "Detection Rules", "Reports"], index=1)
if page == "Overview Dashboard":
    overview.render()
elif page == "Import Logs":
    import_logs.render()
elif page == "Event Explorer":
    event_explorer.render()
elif page == "Security Alerts":
    security_alerts.render()
elif page == "Detection Rules":
    detection_rules.render()
else:
    reports.render()
