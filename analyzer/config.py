"""Project-relative local storage."""
from pathlib import Path

# Resolve paths from this file so the data stays in the same folder wherever Python starts.
ROOT = Path(__file__).resolve().parents[1]
DATABASE = ROOT / "data" / "security.sqlite3"
SAMPLES = ROOT / "samples"
