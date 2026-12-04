"""plan_capacity: how many emergency patches today, and which shortlist CVEs get them.

Rules (agreed 2026-12-03, sections reshaped 2026-12-04):
  * capacity = EMERGENCY out-of-cycle patches per month (few; derived from team hours in settings.toml). The
    regular monthly patch cycle applies vendor updates in bulk and is not counted per CVE;
  * today's limit = remaining monthly emergency capacity / remaining business days (today included), rounded up;
  * emergency level = percentile at or above Project 1's PATCH NOW threshold (95.77 at default capacity);
  * capacity is counted in PATCHES (2026-12-05): one emergency patch = one vendor update on one asset, which
    fixes all of that asset's emergency-level CVEs;
  * PATCH NOW = the first `limit` patches (ranked by their best CVE in the ordered shortlist);
  * CISO DECISION = the next patches, at most `ciso_decision_max` (5): approve an extra emergency patch, or they
    go first into the next cycle;
  * NEXT CYCLE (prioritised) = any further emergency-level patches, ranked; no decision needed;
  * WATCH = at or above Project 1's Watch level; regular cycle, re-checked daily;  MONITOR = below.
Ordering: by risk band (percentile in bands of `tiebreak_band_pct`, default 1 point), then exposure
(internet-facing first), then criticality (high first), then exact score. When the tiebreak moves a CVE ahead
of a higher-scoring one, the reason is written next to it.
Used capacity = approvals recorded in the state folder (approvals.csv) BEFORE as_of in as_of's month, of the
SAME mode (2026-12-05): a live brief counts only approvals of live briefs, a replay only approvals of replayed
briefs. (A click on a September pilot brief in the console must never spend December's live budget.) Rows
without a mode (written before this rule) are not counted.
"""
from __future__ import annotations

import csv
import math
from datetime import datetime, timezone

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


def current_mode() -> str:
    """'replay' when the server's clock is fixed to a past morning (ANALYST_AS_OF), else 'live'."""
    return "replay" if config.replay_as_of() else "live"


APPROVAL_COLUMNS = ["approved_at", "ticket_id", "cve_id", "asset_id", "brief_id", "mode"]


def record_approval(approved_at: str, ticket_id: str, cve_id: str, asset_id: str, brief_id: str = "",
                    mode: str | None = None) -> None:
    path = config.state_dir() / "approvals.csv"
    if path.exists():
        with path.open(newline="") as f:
            header = next(csv.reader(f), [])
        if header != APPROVAL_COLUMNS:                 # old 4-column file: keep it, start a new one
            path.rename(path.with_name(f"approvals_old_format_{datetime.now(timezone.utc):%Y%m%dT%H%M%S}.csv"))
    new = not path.exists()
    with path.open("a", newline="") as f:
        w = csv.writer(f)
        if new:
            w.writerow(APPROVAL_COLUMNS)
        w.writerow([approved_at, ticket_id, cve_id, asset_id, brief_id, mode or current_mode()])


def used_this_month(as_of: pd.Timestamp, tz: str) -> int:
    """Emergency patches used this month before as_of: one per asset per day (approvals of several CVEs on the
    same asset on the same day are one vendor update)."""
    month = clock.local_date(as_of, tz).strftime("%Y-%m")
    mode = current_mode()
    used = set()
    for a in approvals():
        if a.get("mode") != mode:
            continue
        ts = pd.Timestamp(a["approved_at"])
        ts = ts.tz_localize("UTC") if ts.tzinfo is None else ts
        if ts < as_of and clock.local_date(ts, tz).strftime("%Y-%m") == month:
            used.add((clock.local_date(ts, tz), a["asset_id"]))
    return len(used)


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
    """rows: shortlist CVEs with percentile, score, exposure, criticality, asset_id. Returns them ordered, with
    sections. Capacity is counted in PATCHES: one emergency patch = one vendor update on one asset today, which
    fixes all of that asset's emergency-level CVEs. Patches are ranked by their best CVE.
      PATCH NOW     = the first `limit` patches;
      CISO DECISION = the next patches, at most `ciso_decision_max`;
      NEXT CYCLE    = any further emergency-level patches, ranked (cycle_rank);
      WATCH / MONITOR per CVE (>= Project 1 Watch percentile / below)."""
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
    patch_of: dict[str, tuple[str, str]] = {}          # asset_id -> (patch_id, tier)
    n_patches = {t: 0 for t in ("PATCH NOW", "CISO DECISION", "NEXT CYCLE")}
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
        if emergency:
            aid = r["asset_id"]
            if aid not in patch_of:                    # a new patch (vendor update) for this asset
                if n_patches["PATCH NOW"] < limit:
                    t = "PATCH NOW"
                elif n_patches["CISO DECISION"] < max_ciso:
                    t = "CISO DECISION"
                else:
                    t = "NEXT CYCLE"
                n_patches[t] += 1
                patch_of[aid] = (f"P{len(patch_of) + 1}", t)
            pid, tier = patch_of[aid]
            r["patch_id"] = pid
            if tier == "PATCH NOW":
                r.update(due_date=due_pn)
            elif tier == "CISO DECISION":
                r.update(due_date_if_approved=due_pn, due_date=cycle,
                         note="emergency level but over today's limit: approve an extra emergency patch, or it goes "
                              "first into the next patch cycle")
            else:
                r.update(due_date=cycle, cycle_rank=int(pid[1:]) - n_patches["PATCH NOW"] - n_patches["CISO DECISION"],
                         note=f"emergency level; today's limit and the {max_ciso} CISO-decision patches are used; "
                              f"prioritised in the {cycle} patch cycle")
        elif r["percentile"] >= watch_pct:
            tier = "WATCH"
            r.update(due_date=cycle, recheck_by=clock.add_days(as_of, tz, int(s["due_days"]["watch"])),
                     note="patched in the regular cycle; re-checked daily for KEV / EPSS changes")
        else:
            tier = "MONITOR"
            r.update(due_date=cycle, note=f"below Project 1 Watch level ({watch_pct:.1f} pct): regular cycle")
        r.update(tier=tier, tier_label=TIERS[tier])
    for r in ordered:                                   # lower-tier CVEs on a patched asset: same vendor update
        if not r["emergency_level"] and r["asset_id"] in patch_of:
            r["also_fixed_by_patch"] = patch_of[r["asset_id"]][0]
    return ordered


def patches(ordered: list[dict]) -> list[dict]:
    """The emergency-level patches (one per asset), in rank order, with the CVEs each one fixes."""
    out: dict[str, dict] = {}
    for r in ordered:
        pid = r.get("patch_id")
        if pid and pid not in out:
            out[pid] = {"patch_id": pid, "tier": r["tier"], "tier_label": TIERS[r["tier"]], "asset_id": r["asset_id"],
                        "asset": r.get("asset"), "owner_team": r.get("owner_team"), "exposure": r["exposure"],
                        "criticality": r["criticality"], "due_date": r.get("due_date"),
                        "due_date_if_approved": r.get("due_date_if_approved"), "cycle_rank": r.get("cycle_rank"),
                        "top_percentile": r["percentile"], "cves": [], "also_fixes": [], "kev_listed": []}
        if pid:
            out[pid]["cves"].append(r["cve_id"])
    for r in ordered:
        if r.get("also_fixed_by_patch") in out:
            out[r["also_fixed_by_patch"]]["also_fixes"].append(r["cve_id"])
    for r in ordered:                                  # set by pipeline.mark_kev_in_patches (tool-side, no Claude)
        p = out.get(r.get("patch_id") or r.get("also_fixed_by_patch"))
        if p is not None and r.get("in_kev"):
            p["kev_listed"].append({"cve_id": r["cve_id"], "date_added": r["in_kev"]})
    for p in out.values():
        if p["kev_listed"]:
            p["kev_note"] = ("this patch fixes a CVE already in CISA KEV: " +
                             ", ".join(f"{k['cve_id']} (added {k['date_added']})" for k in p["kev_listed"]))
    return sorted(out.values(), key=lambda p: int(p["patch_id"][1:]))


def summary(ordered: list[dict], profile, b: dict) -> dict:
    s = profile.settings
    pats = patches(ordered)
    np_ = {t: sum(1 for p in pats if p["tier"] == t) for t in ("PATCH NOW", "CISO DECISION", "NEXT CYCLE")}
    nc = {t: sum(1 for r in ordered if r["tier"] == t) for t in TIERS}
    pc = s["patch_cycle"]
    return {"unit": "patch = one vendor update on one asset (fixes all its emergency-level CVEs)",
            "patch_now": np_["PATCH NOW"], "ciso_decision": np_["CISO DECISION"], "next_cycle": np_["NEXT CYCLE"],
            "cves": {"patch_now": nc["PATCH NOW"], "ciso_decision": nc["CISO DECISION"], "next_cycle": nc["NEXT CYCLE"]},
            "watch": nc["WATCH"], "monitor": nc["MONITOR"],
            "emergency_level": nc["PATCH NOW"] + nc["CISO DECISION"] + nc["NEXT CYCLE"],
            "today_cost": costs(np_["PATCH NOW"], s),
            "cost_if_all_ciso_decisions_approved": costs(np_["PATCH NOW"] + np_["CISO DECISION"], s),
            "next_cycle_date": next((r["due_date"] for r in ordered if r["tier"] in ("NEXT CYCLE", "WATCH", "MONITOR")),
                                    None),
            "regular_cycle": {"week_of_month": pc["week_of_month"], "weekday": pc["weekday"],
                              "hours_per_month": pc.get("regular_hours_per_month")},
            "patches": pats, "budget": b}
