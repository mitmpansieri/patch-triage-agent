import pandas as pd
import pytest

from analyst import clock

TZ = "America/New_York"


def ts(s):
    return pd.Timestamp(s)


def test_date_means_brief_time_local():
    assert clock.parse_ts("2026-09-15", TZ) == ts("2026-09-15T12:00Z")      # 08:00 EDT = 12:00 UTC


def test_tuesday_window_is_previous_day():
    as_of = clock.parse_ts("2026-09-15", TZ)
    assert clock.brief_window(as_of, TZ) == (ts("2026-09-14T12:00Z"), ts("2026-09-15T12:00Z"))


def test_monday_window_includes_weekend():
    as_of = clock.parse_ts("2026-09-14", TZ)                                # Monday
    since, until = clock.brief_window(as_of, TZ)
    assert since == ts("2026-09-11T12:00Z")                                 # Friday 08:00 EDT
    assert (until - since).days == 3


def test_monday_after_dst_change():
    as_of = clock.parse_ts("2026-11-02", TZ)                                # first Monday after DST ends (Nov 1)
    since, until = clock.brief_window(as_of, TZ)
    assert since == ts("2026-10-30T12:00Z") and until == ts("2026-11-02T13:00Z")


def test_missed_brief_extends_window_back():
    as_of = clock.parse_ts("2026-09-17", TZ)
    since, _ = clock.brief_window(as_of, TZ, last_brief_until=clock.parse_ts("2026-09-15", TZ))
    assert since == ts("2026-09-15T12:00Z")


def test_business_days_left_counts_today():
    assert clock.business_days_left(clock.parse_ts("2026-09-15", TZ), TZ) == 12   # Tue 15 .. Wed 30 Sep
    assert clock.business_days_left(clock.parse_ts("2026-09-30", TZ), TZ) == 1


def test_replay_clock_clamps_later_as_of(monkeypatch):
    monkeypatch.setenv("ANALYST_AS_OF", "2026-09-15")
    used, note = clock.resolve_as_of("2026-12-03", TZ)
    assert used == ts("2026-09-15T12:00Z") and "replay clock" in note
    used, note = clock.resolve_as_of(None, TZ)
    assert used == ts("2026-09-15T12:00Z") and note == ""
    used, note = clock.resolve_as_of("2026-09-10", TZ)                      # earlier is allowed
    assert used == ts("2026-09-10T12:00Z") and note == ""


def test_clamp_date_with_lag():
    as_of = clock.parse_ts("2026-09-15", TZ)
    d, note = clock.clamp_date("2026-09-20", as_of, TZ, lag_days=1)
    assert str(d) == "2026-09-14" and note
    d, note = clock.clamp_date(None, as_of, TZ, lag_days=1)
    assert str(d) == "2026-09-14" and not note


# ------------------------------------------------------------------ weekends (America/New_York, not UTC)
NY = "America/New_York"


@pytest.mark.parametrize("utc,weekend", [
    ("2026-12-04T13:00:00Z", False),   # Fri 08:00 New York
    ("2026-12-05T03:30:00Z", False),   # Fri 22:30 New York = already SATURDAY in UTC: still a weekday here
    ("2026-12-05T13:00:00Z", True),    # Sat 08:00 New York
    ("2026-12-06T13:00:00Z", True),    # Sun 08:00 New York
    ("2026-12-07T04:30:00Z", True),    # Sun 23:30 New York = Monday in UTC: still the weekend here
    ("2026-12-07T13:00:00Z", False),   # Mon 08:00 New York
])
def test_weekends_are_skipped_in_new_york_time(utc, weekend):
    ts = clock.parse_ts(utc, NY)
    assert (clock.weekend_note(ts, NY) is not None) == weekend


def test_server_skips_weekend_brief(monkeypatch):
    import importlib, sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "mcp_server"))
    server = importlib.import_module("server")
    r = server.fetch_new_cves(as_of="2026-12-05")               # Saturday 08:00 New York
    assert r["weekend"] is True and r["count"] == 0 and "Saturday" in r["summary"]
    s = server.save_brief(headlines=["a", "b", "c"], investigations=[], what_changed=[], uncertainties=[], as_of="2026-12-06")
    assert s["weekend"] is True and s["saved"] is False
