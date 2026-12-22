"""Interactive overview of local security activity."""
from datetime import date
from html import escape
import sqlite3

import pandas as pd
import plotly.express as px
import streamlit as st

from analyzer import dashboard, database

BLUE = "#3984D6"
TEAL = "#159D91"
RED = "#D64F59"


def chart(title, data, kind, colors=None):
    st.subheader(title)
    if data.empty:
        st.caption("No matching records.")
        return
    label, count = data.columns
    if kind == "donut":
        fig = px.pie(data, names=label, values=count, hole=0.58, color=label,
                     color_discrete_map=colors)
        fig.update_traces(textinfo="value+percent")
    elif kind == "timeline":
        fig = px.bar(data, x=label, y=count, color_discrete_sequence=[BLUE])
        fig.update_yaxes(rangemode="tozero", tickformat=",d")
        fig.update_xaxes(type="category" if len(data) == 1 else "date")
    else:
        data = data.copy()
        # Account names come from logs and can contain characters Plotly treats as markup.
        data[label] = data[label].map(escape)
        fig = px.bar(data, y=label, x=count, orientation="h", text_auto=True,
                     color_discrete_sequence=[TEAL if label == "IP" else BLUE])
        fig.update_yaxes(type="category", autorange="reversed", automargin=True)
        fig.update_xaxes(rangemode="tozero", tickformat=",d")
    fig.update_layout(height=310, margin=dict(t=12, b=15, l=15, r=15),
                      xaxis_title=None, yaxis_title=None, legend_orientation="h")
    st.plotly_chart(fig, width="stretch", key=title)


def show(data):
    metrics = data["metrics"]
    for i, (label, value) in enumerate(metrics.items()):
        if i % 3 == 0:
            columns = st.columns(3)
        columns[i % 3].metric(label, f"{value:,}", border=True)
    if not metrics["Total events"] and not metrics["Total alerts"]:
        st.info("No records in this range. Check the dates or choose Import Logs.")
        return
    if not metrics["Total alerts"]:
        st.info("No saved alerts in this range. Use Security Alerts to run detection.")
    chart("Daily event volume", data["timeline"], "timeline")
    outcomes = pd.DataFrame({"Outcome": ["Failure", "Success"],
                             "Logins": [metrics["Failed logins"], metrics["Successful logins"]]})
    left, right = st.columns(2)
    with left:
        chart("Authentication outcomes", outcomes[outcomes.Logins > 0], "donut",
              {"Failure": RED, "Success": TEAL})
        chart("Most active source IPs", data["ips"], "bar")
    with right:
        chart("Alerts by severity", data["severity"], "donut", {"High": RED, "Medium": "#E9A23B"})
        chart("Accounts with the most failed logins", data["accounts"], "bar")
    chart("Alerts by detection rule", data["rules"], "bar")
    st.subheader("Recent alerts")
    if not data["recent"].empty:
        st.dataframe(data["recent"], hide_index=True, width="stretch")
    else:
        st.caption("No saved alerts in this range.")


def render():
    st.header("Overview Dashboard")
    st.caption("Inclusive UTC dates use event time, including the event that triggered each alert. "
               "Open investigations include New and In Progress.")
    left, right = st.columns(2)
    options = dict(value=None, min_value=date(1900, 1, 1), max_value=date(2100, 12, 31))
    start = left.date_input("From", **options)
    end = right.date_input("Through", **options)
    if start and end and start > end:
        st.warning("Choose an end date on or after the start date.")
        return
    try:
        database.initialize()
        show(dashboard.snapshot(start, end))
    except (OSError, sqlite3.Error, pd.errors.DatabaseError):
        st.error("Could not read dashboard data. Check local database access.")
