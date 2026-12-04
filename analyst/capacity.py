"""plan_capacity: how many emergency patches today, and which shortlist CVEs get them.

Rules (agreed 2026-12-03, sections reshaped 2026-12-04):
  * capacity = EMERGENCY out-of-cycle patches per month (few; derived from team hours in settings.toml). The
    regular monthly patch cycle applies vendor updates in bulk and is not counted per CVE;
  * today's limit = remaining monthly emergency capacity / remaining business days (today included), rounded up;
  * emergency level = percentile at or above Project 1's PATCH NOW threshold (95.77 at default capacity);
  * PATCH NOW = the first `limit` emergency-level CVEs in the ordered shortlist;
  * CISO DECISION = the next emergency-level CVEs, at most `ciso_decision_max` (5): approve an extra emergency
    patch, or they go first into the next cycle;
  * NEXT CYCLE (prioritised) = any further emergency-level CVEs, ranked; no decision needed;
  * WATCH = at or above Project 1's Watch level; regular cycle, re-checked daily;  MONITOR = below.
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
# brief sections (agreed 2026-12-04): Project 1's PATCH NOW tier is split by capacity into three sections
TIERS = {
    "PATCH NOW": "Emergency patch (PATCH NOW)",
    "CISO DECISION": "CISO decision — emergency level, over today's limit",
    "NEXT CYCLE": "Next patch cycle — prioritised",
    "WATCH": "Watch",
    "MONITOR": "Monitor",
}
TIER_ORDER = list(TIERS)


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


def order_and_tier(rows: list[dict], profile, as_of: pd.Timestamp, limit: int, th: dict) -> list[dict]:
    """rows: shortlist CVEs with percentile, score, exposure, criticality. Returns them ordered, with sections:
    PATCH NOW / CISO DECISION / NEXT CYCLE (emergency level, i.e. >= Project 1's PATCH NOW percentile),
    WATCH (>= Project 1's Watch percentile), MONITOR (below)."""
    s = profile.settings
    band = float(s.get("tiebreak_band_pct", 1.0)) or 1.0
    pn_pct, watch_pct = th["patch_now_percentile"], th["watch_percentile"]
    max_ciso = int(s.get("ciso_decision_max", 5))
    tz = profile.tz
    due_pn = clock.add_days(as_of, tz, int(s["due_days"]["patch_now"]))
    pc = s["patch_cycle"]
    cycle = clock.next_cycle_date(as_of, tz, int(pc["week_of_month"]), pc["weekday"])

    def key(r):
        return (-math.floor(r["percentile"] / band), EXPOSURE_RANK.get(r["exposure"], 9),
                CRIT_RANK.get(r["criticality"], 9), -r["score"])

    by_score = sorted(rows, key=lambda r: -r["score"])
    pos_score = {r["cve_id"]: i for i, r in enumerate(by_score)}
    ordered = sorted(rows, key=key)
    n = {t: 0 for t in TIERS}
    for i, r in enumerate(ordered):
        r["order"] = i + 1
        jumped = [o["cve_id"] for o in ordered[i + 1:] if pos_score[o["cve_id"]] < pos_score[r["cve_id"]]]
        if jumped:
            why = [w for w, ok in ((r["exposure"], r["exposure"] == "internet-facing"),
                                   (f"{r['criticality']} criticality", r["criticality"] == "high")) if ok]
            r["order_note"] = (f"ordered ahead of higher-scoring {', '.join(jumped[:3])} (same {band:g}-point risk band) "
                               f"because {' and '.join(why) or 'of exposure/criticality'}")
        emergency = r["percentile"] >= pn_pct
        r["emergency_level"] = emergency
        if emergency and n["PATCH NOW"] < limit:
            tier = "PATCH NOW"
            r.update(due_date=due_pn)
        elif emergency and n["CISO DECISION"] < max_ciso:
            tier = "CISO DECISION"
            r.update(due_date_if_approved=due_pn, due_date=cycle,
                     note="emergency level but over today's limit: approve an extra emergency patch, or it goes "
                          "first into the next patch cycle")
        elif emergency:
            tier = "NEXT CYCLE"
            r.update(due_date=cycle, cycle_rank=n["NEXT CYCLE"] + 1,
                     note=f"emergency level; today's limit and the {max_ciso} CISO-decision slots are used; "
                          f"prioritised in the {cycle} patch cycle")
        elif r["percentile"] >= watch_pct:
            tier = "WATCH"
            r.update(due_date=cycle, recheck_by=clock.add_days(as_of, tz, int(s["due_days"]["watch"])),
                     note="patched in the regular cycle; re-checked daily for KEV / EPSS changes")
        else:
            tier = "MONITOR"
            r.update(due_date=cycle, note=f"below Project 1 Watch level ({watch_pct:.1f} pct): regular cycle")
        n[tier] += 1
        r.update(tier=tier, tier_label=TIERS[tier])
    return ordered


def summary(ordered: list[dict], profile, b: dict) -> dict:
    s = profile.settings
    n = {t: sum(1 for r in ordered if r["tier"] == t) for t in TIERS}
    pc = s["patch_cycle"]
    return {"patch_now": n["PATCH NOW"], "ciso_decision": n["CISO DECISION"], "next_cycle": n["NEXT CYCLE"],
            "watch": n["WATCH"], "monitor": n["MONITOR"],
            "emergency_level": n["PATCH NOW"] + n["CISO DECISION"] + n["NEXT CYCLE"],
            "today_cost": costs(n["PATCH NOW"], s),
            "cost_if_all_ciso_decisions_approved": costs(n["PATCH NOW"] + n["CISO DECISION"], s),
            "next_cycle_date": next((r["due_date"] for r in ordered if r["tier"] in ("NEXT CYCLE", "WATCH", "MONITOR")),
                                    None),
            "regular_cycle": {"week_of_month": pc["week_of_month"], "weekday": pc["weekday"],
                              "hours_per_month": pc.get("regular_hours_per_month")},
            "budget": b}
