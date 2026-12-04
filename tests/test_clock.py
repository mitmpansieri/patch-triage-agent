import pandas as pd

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
