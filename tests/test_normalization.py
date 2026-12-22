from datetime import timedelta, timezone

import pytest

from analyzer.normalization import parse_time


def test_utc_conversion():
    east = timezone(timedelta(hours=2))
    expected = "2025-12-31T22:00:00+00:00"
    assert parse_time("2026-01-01T00:00:00", east) == expected
    assert parse_time("2026-01-01T00:00:00+02:00", timezone.utc) == expected


def test_missing_offset():
    with pytest.raises(ValueError, match="offset"):
        parse_time("2026-01-01T00:00:00", None)
