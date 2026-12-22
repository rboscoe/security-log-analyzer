"""Validate untrusted input before handing records to the normalizer."""
from dataclasses import dataclass
from datetime import timezone
from pathlib import Path

import pandas as pd

from .normalization import COLUMNS, normalize
from .parsers import linux_auth, windows_csv, windows_xml

MAX_BYTES = 20 * 1024 * 1024
MAX_RECORDS = 100_000
FORMATS = {
    "windows_csv": ({".csv"}, windows_csv.rows),
    "windows_xml": ({".xml"}, windows_xml.rows),
    "linux_auth": ({".log", ".txt", ""}, linux_auth.rows),
}


@dataclass
class ParseResult:
    events: pd.DataFrame
    errors: list[str]


def parse_log(filename, data, source, *, year=None, offset=None):
    """Parse bytes in memory. The supplied name is never opened as a path."""
    if source not in FORMATS:
        raise ValueError("Unsupported source")
    extensions, parser = FORMATS[source]
    if Path(filename).suffix.lower() not in extensions:
        raise ValueError("Unexpected file extension")
    if not isinstance(data, bytes) or len(data) > MAX_BYTES:
        raise ValueError("Expected at most 20 MiB of bytes")
    if offset is not None and not isinstance(offset, timezone):
        raise ValueError("Use a fixed datetime.timezone offset")
    # Windows exports sometimes start with a UTF-16 byte order mark.
    encoding = "utf-16" if data.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
    try:
        text = data.decode(encoding)
    except UnicodeError:
        raise ValueError("Invalid encoding") from None
    if not text.strip() or "\x00" in text:
        raise ValueError("Empty or binary file")

    # Keep valid rows and show the user which records failed.
    events, errors = [], []
    for number, fields in enumerate(parser(text, year), 1):
        if number > MAX_RECORDS:
            raise ValueError("Too many records")
        try:
            if isinstance(fields, str):
                raise ValueError(fields)
            events.append(normalize(fields, offset))
        except (ValueError, OverflowError) as error:
            errors.append(f"Record {number}: {error}")
    if not events and not errors:
        raise ValueError("No records")
    return ParseResult(pd.DataFrame(events, columns=COLUMNS, dtype=object), errors)
