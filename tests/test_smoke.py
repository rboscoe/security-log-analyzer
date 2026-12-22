"""Verify the development environment and initial Streamlit page."""

from pathlib import Path

from streamlit.testing.v1 import AppTest


def test_dependencies_import():
    import sqlite3

    import pandas
    import plotly.express

    import analyzer


def test_start_page():
    entry_point = Path(__file__).resolve().parents[1] / "app.py"
    app = AppTest.from_file(str(entry_point)).run()
    assert not app.exception
    assert app.title[0].value == "Security Log Analyzer"
