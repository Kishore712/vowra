from datetime import UTC, datetime

import pytest

from vowra.util.clock import DAY, ManualClock, iso, iso_week, parse_time, start_of_next_day


def test_iso_weeks_including_year_boundaries() -> None:
    assert iso_week(datetime(2027, 3, 1, 9, tzinfo=UTC)) == "2027-W09"
    assert iso_week(datetime(2027, 1, 1, tzinfo=UTC)) == "2026-W53"
    assert iso_week(datetime(2024, 12, 30, tzinfo=UTC)) == "2025-W01"


def test_manual_clock_moves_only_when_told() -> None:
    c = ManualClock("2027-03-01T00:00:00+00:00")
    c.advance(DAY)
    assert iso(c.now()) == "2027-03-02T00:00:00.000Z"
    c.set("2027-01-01T00:00:00Z")
    assert c.now().year == 2027


def test_parse_time_requires_a_timezone() -> None:
    assert parse_time("2027-03-01T10:00:00Z") == datetime(2027, 3, 1, 10, tzinfo=UTC)
    with pytest.raises(ValueError):
        parse_time("2027-03-01T10:00:00")


def test_start_of_next_day_is_midnight_utc() -> None:
    assert start_of_next_day(datetime(2027, 3, 1, 23, 59, tzinfo=UTC)) == datetime(2027, 3, 2, tzinfo=UTC)
