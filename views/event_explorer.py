"""Read-only investigation of imported events."""
from datetime import date, datetime, time
import sqlite3

import pandas as pd
import streamlit as st

from analyzer import database


def reset():
    for key in list(st.session_state):
        if key.startswith("filter_"):
            del st.session_state[key]


def move(delta):
    st.session_state.page_number += delta


def read_filters(types):
    st.button("Clear filters", on_click=reset)
    keyword = st.text_input("Keyword across event fields", key="filter_keyword")
    a, b, c = st.columns(3)
    user = a.text_input("Username (target or actor)", key="filter_user")
    host = b.text_input("Hostname", key="filter_host")
    ip = c.text_input("Source IP", key="filter_ip")
    source = a.selectbox("Source", ["windows", "linux"], index=None, placeholder="All",
                         key="filter_source")
    kind = b.selectbox("Event type", types, index=None, placeholder="All", key="filter_kind")
    outcome = c.selectbox("Outcome", ["success", "failure", "unknown"], index=None,
                          placeholder="All", key="filter_outcome")
    with st.expander("UTC time range · inclusive to the second"):
        bounds = []
        for label, default in [("Start", time.min), ("End", time(23, 59, 59))]:
            left, right = st.columns(2)
            day = left.date_input(label + " date", value=None, min_value=date(1900, 1, 1),
                                  max_value=date(2100, 12, 31), key="filter_" + label)
            clock = right.time_input(label + " time", value=default, step=1,
                                     disabled=day is None, key="filter_time" + label)
            bounds.append(datetime.combine(day, clock or default) if day else None)
    return database.Filters(keyword.strip(), user.strip(), host.strip(), ip.strip(),
                            source or "", kind or "", outcome or "", *bounds)


def show_details(ids):
    st.subheader("Event details")
    selected = st.selectbox("Event ID on this page", ids)
    event = database.event_details(selected)
    if not event:
        st.warning("Event no longer available.")
        return
    message = event.pop("message")
    event.pop("event_hash")
    st.json(event, expanded=True)
    st.markdown("**Stored event message**")
    st.text(message or "No message supplied by the source.")


def render():
    st.header("Event Explorer")
    st.caption("Combine exact filters or search for part of a value. All times are UTC.")
    state = st.session_state
    try:
        database.initialize()
        types = database.event_types()
        if not types:
            st.info("No events yet. Choose Import Logs to load a file or synthetic sample.")
            return
        filters = read_filters(types)
        size = st.selectbox("Rows per page", [10, 25, 50, 100], index=1)
        # A narrower search might have fewer pages, so start over on page one.
        if state.get("query") != (filters, size):
            state.query = (filters, size)
            state.page_number = 1
        page = state.page_number
        total, rows = database.find_events(filters, page, size)
        if not total:
            st.info("No matching events. Try clearing a filter.")
            return
        pages = (total + size - 1) // size
        left, middle, right = st.columns([1, 3, 1])
        left.button("Previous", disabled=page == 1, on_click=move, args=(-1,))
        middle.write(f"{total:,} matching events · Page {page} of {pages}")
        right.button("Next", disabled=page >= pages, on_click=move, args=(1,))
        st.dataframe(rows, hide_index=True, width="stretch")
        show_details(rows.event_id.tolist())
    except ValueError as error:
        st.warning(str(error))
    except (OSError, sqlite3.Error, pd.errors.DatabaseError):
        st.error("Cannot read local events. Check database access and try again.")
