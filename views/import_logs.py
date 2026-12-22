"""Preview files in memory and save only on explicit confirmation."""
from datetime import timedelta, timezone
from pathlib import Path
import sqlite3

import pandas as pd
import streamlit as st

from analyzer import config, database
from analyzer.validation import parse_log

FORMATS = {
    "Windows CSV": ("windows_csv", "synthetic_windows_events.csv"),
    "Windows XML": ("windows_xml", "synthetic_windows_events.xml"),
    "Linux authentication": ("linux_auth", "synthetic_linux_auth.log"),
}


def preview():
    label = st.selectbox("Log format", list(FORMATS))
    source, filename = FORMATS[label]
    sample = st.checkbox("Use synthetic sample")
    year = offset = None
    if sample:
        data = (config.SAMPLES / filename).read_bytes()
        st.caption(f"{filename} · Synthetic data · 2026 UTC")
        year, offset = 2026, timezone.utc
    else:
        upload = st.file_uploader("Choose a local log (20 MiB maximum)")
        if upload is None:
            return
        filename = Path(upload.name).name
        data = upload.getvalue()
        if source == "linux_auth":
            year = st.number_input("Year for entries without a year", 1, 9999, value=None)
        minutes = st.number_input("UTC offset in minutes for local timestamps (UTC = 0)",
                                  -720, 840, value=None)
        if minutes is not None:
            offset = timezone(timedelta(minutes=minutes))

    try:
        result = parse_log(filename, data, source, year=year, offset=offset)
    except ValueError as error:
        st.error(str(error))
        return
    st.subheader("Preview")
    st.caption(f"{len(result.events):,} valid · {len(result.errors):,} rejected · First 10 valid records")
    if result.errors:
        with st.expander("Rejected records (first 10)"):
            st.text("\n".join(result.errors[:10]))
    if result.events.empty:
        st.warning("No valid events. Check the format and time settings.")
        return
    st.dataframe(result.events.head(10), hide_index=True)
    # Previewing a file should never save it. Wait for the import button.
    if st.button("Import valid events", type="primary"):
        summary = database.save_import(filename, source, data, result)
        if summary.repeated_file:
            st.info("Identical file already imported. No changes made.")
        else:
            st.success(f"{summary.added} added · {summary.duplicates} duplicates skipped · "
                       f"{summary.rejected} rejected")


def render():
    st.header("Import Logs")
    st.caption("Check timestamps before saving. The local database is unencrypted.")
    try:
        database.initialize()
        preview()
        st.subheader("Recent imports")
        history = database.recent_imports()
        if history.empty:
            st.caption("No files imported yet.")
        else:
            st.dataframe(history, hide_index=True)
    except (OSError, sqlite3.Error, pd.errors.DatabaseError):
        st.error("Could not access local storage. Check file permissions and database availability.")
