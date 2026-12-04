"""Time handling: as_of, the replay clamp, brief windows and business days.

`as_of` is the moment the brief is written. Everything is stored in UTC; the company time zone is only used
to turn "08:00 on a weekday" into UTC and to count business days. US public holidays are ignored (limitation).
"""
from __future__ import annotations

import math
from datetime import date, datetime, time, timedelta
from zoneinfo import ZoneInfo

import pandas as pd

from . import config

UTC = ZoneInfo("UTC")


def parse_ts(value: str | datetime | pd.Timestamp, tz: str, brief_time: str = "08:00") -> pd.Timestamp:
    """'2026-09-15' -> that day at brief_time in tz; '2026-09-15T08:00' -> local tz; with Z/offset -> as given.
    Returns a tz-aware UTC timestamp."""
    if isinstance(value, str) and len(value.strip()) == 10:
        d = date.fromisoformat(value.strip())
        hh, mm = (int(x) for x in brief_time.split(":"))
        return pd.Timestamp(datetime.combine(d, time(hh, mm), tzinfo=ZoneInfo(tz))).tz_convert(UTC)
    ts = pd.Timestamp(value)
    if ts.tzinfo is None:
        ts = ts.tz_localize(ZoneInfo(tz))
    return ts.tz_convert(UTC)


def resolve_as_of(as_of: str | None, tz: str, brief_time: str = "08:00") -> tuple[pd.Timestamp, str]:
    """The as_of a tool actually uses, plus a note. In replay (ANALYST_AS_OF set) nothing later than the replay
    clock is allowed: a later as_of is cut back to it, and the note says so."""
    replay = config.replay_as_of()
    limit = parse_ts(replay, tz, brief_time) if replay else None
    if as_of is None:
        ts = limit if limit is not None else pd.Timestamp.now(tz=UTC)
        return ts, ""
    ts = parse_ts(as_of, tz, brief_time)
    if limit is not None and ts > limit:
        return limit, f"as_of {ts.isoformat()} is after the replay clock; used {limit.isoformat()} instead."
    return ts, ""


def clamp_date(d: str | date | None, as_of: pd.Timestamp, tz: str, lag_days: int = 0) -> tuple[date, str]:
    """A calendar date no later than (as_of local date - lag_days)."""
    latest = as_of.tz_convert(ZoneInfo(tz)).date() - timedelta(days=lag_days)
    if d is None:
        return latest, ""
    d = d if isinstance(d, date) else date.fromisoformat(str(d))
    if d > latest:
        return latest, f"date {d} is later than allowed for as_of; used {latest}."
    return d, ""


def local_date(ts: pd.Timestamp, tz: str) -> date:
    return ts.tz_convert(ZoneInfo(tz)).date()


def weekend_note(as_of: pd.Timestamp, tz: str) -> str | None:
    """No brief on Saturday or Sunday, judged in the CISO's time zone (not UTC: Friday 22:00 in New York is
    already Saturday in UTC). Monday's brief covers the weekend."""
    d = local_date(as_of, tz)
    if d.weekday() < 5:
        return None
    return (f"{d:%A} {d.isoformat()} in {tz}: no brief on weekends. Monday's brief covers Friday {local_date(as_of, tz) - timedelta(days=d.weekday() - 4)} "
            f"08:00 to Monday 08:00. Stop here and say so.")


def previous_business_day(d: date) -> date:
    d -= timedelta(days=1)
    while d.weekday() >= 5:
        d -= timedelta(days=1)
    return d


def previous_brief_time(as_of: pd.Timestamp, tz: str, brief_time: str = "08:00") -> pd.Timestamp:
    """The brief before this one: previous business day at brief_time (Monday -> Friday)."""
    return parse_ts(previous_business_day(local_date(as_of, tz)).isoformat(), tz, brief_time)


def brief_window(as_of: pd.Timestamp, tz: str, brief_time: str = "08:00",
                 last_brief_until: pd.Timestamp | None = None) -> tuple[pd.Timestamp, pd.Timestamp]:
    """(since, until). since = the previous business day's brief time; if the last saved brief is OLDER than
    that (a missed morning) and within 10 days, start from it instead, so nothing falls into a gap."""
    since = previous_brief_time(as_of, tz, brief_time)
    if last_brief_until is not None and last_brief_until < since and (as_of - last_brief_until).days <= 10:
        since = last_brief_until
    return since, as_of


def business_days_left(as_of: pd.Timestamp, tz: str) -> int:
    """Weekdays from as_of's local date to the end of its month, both included."""
    d = local_date(as_of, tz)
    end = (d.replace(day=28) + timedelta(days=4)).replace(day=1) - timedelta(days=1)
    return sum(1 for i in range((end - d).days + 1) if (d + timedelta(days=i)).weekday() < 5)


def add_days(as_of: pd.Timestamp, tz: str, days: int) -> str:
    return (local_date(as_of, tz) + timedelta(days=days)).isoformat()


def ceil_div(a: float, b: float) -> int:
    return int(math.ceil(a / b)) if b > 0 else int(a)


def next_cycle_date(as_of: pd.Timestamp, tz: str, week_of_month: int, weekday: str) -> str:
    """The regular patch cycle's next date on or after as_of's local date, e.g. the third Saturday of the month."""
    from .profile import WEEKDAYS
    wd = WEEKDAYS.index(weekday)
    today = local_date(as_of, tz)
    y, m = today.year, today.month
    for _ in range(3):
        first = date(y, m, 1)
        d = first + timedelta(days=(wd - first.weekday()) % 7 + 7 * (week_of_month - 1))
        if d >= today:
            return d.isoformat()
        y, m = (y + 1, 1) if m == 12 else (y, m + 1)
    raise ValueError("no cycle date found")
