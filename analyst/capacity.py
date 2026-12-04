"""plan_capacity: how many emergency patches today, and which shortlist CVEs get them.

Rules (agreed 2026-12-03):
  * today's limit = remaining monthly capacity / remaining business days in the month (today included), rounded up;
  * a CVE qualifies only if its percentile is at least Project 1's Watch level;
  * PATCH NOW = the first `limit` qualifying CVEs in the ordered shortlist;
  * qualifying CVEs beyond today's limit are NOT dropped: tier WATCH, flagged "Over today's budget — CISO decision";
  * non-qualifying CVEs: MONITOR (normal patch cycle).
Ordering: by risk band (percentile in bands of `tiebreak_band_pct`, default 1 point), then exposure
(internet-facing first), then criticality (high first), then exact score. When the tiebreak moves a CVE ahead
of a higher-scoring one, the reason is written next to it.
Used capacity = approvals recorded in the state folder (approvals.csv) BEFORE as_of in as_of's month.
"""
from __future__ import annotations

import csv
import math

import pandas as pd

from . import clock, config

EXPOSURE_RANK = {"internet-facing": 0, "internal": 1}
CRIT_RANK = {"high": 0, "medium": 1, "low": 2}
OVER_BUDGET = "Over today's budget — CISO decision"


def approvals() -> list[dict]:
    path = config.state_dir() / "approvals.csv"
    if not path.exists():
        return []
    with path.open(newline="") as f:
        return list(csv.DictReader(f))


def record_approval(approved_at: str, ticket_id: str, cve_id: str, asset_id: str) -> None:
    path = config.state_dir() / "approvals.csv"
    new = not path.exists()
    with path.open("a", newline="") as f:
        w = csv.writer(f)
        if new:
            w.writerow(["approved_at", "ticket_id", "cve_id", "asset_id"])
        w.writerow([approved_at, ticket_id, cve_id, asset_id])


def used_this_month(as_of: pd.Timestamp, tz: str) -> int:
    month = clock.local_date(as_of, tz).strftime("%Y-%m")
    n = 0
    for a in approvals():
        ts = pd.Timestamp(a["approved_at"])
        ts = ts.tz_localize("UTC") if ts.tzinfo is None else ts
        if ts < as_of and clock.local_date(ts, tz).strftime("%Y-%m") == month:
            n += 1
    return n


def costs(n: int, s: dict) -> dict:
    hours = n * float(s["hours_per_patch"])
    return {"patches": n, "hours": hours, "cost_usd": round(hours * float(s["cost_per_hour_usd"]), 2)}


def budget(profile, as_of: pd.Timestamp, capacity: float | None = None) -> dict:
    s = profile.settings
    cap = int(s["emergency_patches_per_month"] if capacity is None else capacity)
    used = used_this_month(as_of, profile.tz)
    remaining = max(0, cap - used)
    days = clock.business_days_left(as_of, profile.tz)
    limit = math.ceil(remaining / days) if days > 0 else remaining
    return {"month": clock.local_date(as_of, profile.tz).strftime("%Y-%m"), "capacity": cap, "used_before": used,
            "remaining": remaining, "business_days_left": days, "today_limit": limit,
            "rule": f"today's limit = ceil({remaining} remaining / {days} business days left) = {limit}",
            "month_cost_at_capacity": costs(cap, s)}


def order_and_tier(rows: list[dict], profile, as_of: pd.Timestamp, limit: int, watch_pct: float) -> list[dict]:
    """rows: shortlist CVEs with percentile, score, exposure, criticality. Returns them ordered, with tiers."""
    s = profile.settings
    band = float(s.get("tiebreak_band_pct", 1.0)) or 1.0

    def key(r):
        return (-math.floor(r["percentile"] / band), EXPOSURE_RANK.get(r["exposure"], 9),
                CRIT_RANK.get(r["criticality"], 9), -r["score"])

    by_score = sorted(rows, key=lambda r: -r["score"])
    pos_score = {r["cve_id"]: i for i, r in enumerate(by_score)}
    ordered = sorted(rows, key=key)
    n_patch = 0
    for i, r in enumerate(ordered):
        r["order"] = i + 1
        jumped = [o["cve_id"] for o in ordered[i + 1:] if pos_score[o["cve_id"]] < pos_score[r["cve_id"]]]
        if jumped:
            why = [w for w, ok in ((r["exposure"], r["exposure"] == "internet-facing"),
                                   (f"{r['criticality']} criticality", r["criticality"] == "high")) if ok]
            r["order_note"] = (f"ordered ahead of higher-scoring {', '.join(jumped[:3])} (same {band:g}-point risk band) "
                               f"because {' and '.join(why) or 'of exposure/criticality'}")
        qualifies = r["percentile"] >= watch_pct
        r["qualifies"] = qualifies
        if qualifies and n_patch < limit:
            n_patch += 1
            r.update(tier="PATCH NOW", tier_label="Emergency patch (PATCH NOW)",
                     due_date=clock.add_days(as_of, profile.tz, int(s["due_days"]["patch_now"])))
        elif qualifies:
            r.update(tier="WATCH", tier_label=f"Watch — {OVER_BUDGET}", over_budget=True,
                     due_date_if_approved=clock.add_days(as_of, profile.tz, int(s["due_days"]["patch_now"])),
                     recheck_by=clock.add_days(as_of, profile.tz, int(s["due_days"]["watch"])))
        else:
            r.update(tier="MONITOR", tier_label="Monitor", note=f"below Project 1 Watch level ({watch_pct:.1f} pct)")
    return ordered


def summary(ordered: list[dict], profile, b: dict) -> dict:
    s = profile.settings
    n = {t: sum(1 for r in ordered if r["tier"] == t and not r.get("over_budget")) for t in ("PATCH NOW", "MONITOR")}
    over = sum(1 for r in ordered if r.get("over_budget"))
    return {"patch_now": n["PATCH NOW"], "over_budget": over, "monitor": n["MONITOR"],
            "today_cost": costs(n["PATCH NOW"], s), "cost_if_all_over_budget_approved": costs(n["PATCH NOW"] + over, s),
            "budget": b}
