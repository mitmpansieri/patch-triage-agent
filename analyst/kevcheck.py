"""Wider CISA KEV re-check (Phase 3e, 2026-12-05; a design change after the September evaluation).

Every morning, every CVE matched to a declared asset in the saved briefs of the last RECHECK_DAYS days is looked up
again in CISA KEV, not only today's CVEs and the watch list. A CVE that CISA listed on or after the day it first
appeared in a brief is reported ("listed by CISA after it first appeared in the brief of <date>"); the console puts
it in Patch now under "exploited never waits". A CVE already listed before it first appeared was caught by that
morning's own KEV check, so it is not repeated here.

Plain Python, no AI. Leakage protection, as everywhere: only briefs saved for EARLIER mornings (brief date before
as_of's local date and the brief's own as_of before as_of) are read, and KEV entries count only if dateAdded is
strictly before as_of's local date (kev.entries_before). One catalog download a day is reused (kev.feed() caches it);
no new network access.
"""
from __future__ import annotations

import json
from datetime import date, timedelta
from pathlib import Path

import pandas as pd

from . import clock, config, kev

RECHECK_DAYS = 90


def load_briefs(state_dir: Path | None = None) -> dict:
    """{brief_id: brief} for every saved brief in <state>/briefs (the JSON the brief tool writes)."""
    bdir = Path(state_dir or config.state_dir()) / "briefs"
    out = {}
    for p in sorted(bdir.glob("[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9].json")):
        b = json.loads(p.read_text())
        if b.get("brief_id") and b.get("shortlist") is not None:
            out[b["brief_id"]] = b
    return out


def matched_history(briefs: dict, as_of: pd.Timestamp, tz: str, days: int = RECHECK_DAYS) -> dict:
    """{cve_id: {first_brief, asset_id, asset, owner_team}} for CVEs matched to a declared asset in briefs of the
    last `days` days before as_of's morning (earliest brief wins)."""
    today = clock.local_date(as_of, tz)
    oldest = today - timedelta(days=days)
    seen: dict = {}
    for bid in sorted(briefs):
        b = briefs[bid]
        d = date.fromisoformat(bid)
        if not (oldest <= d < today) or (b.get("as_of") and pd.Timestamp(b["as_of"]) >= as_of):
            continue
        for r in b.get("shortlist") or []:
            if r.get("asset_id") and r.get("cve_id") not in seen:
                seen[r["cve_id"]] = {"first_brief": bid, "asset_id": r["asset_id"], "asset": r.get("asset"),
                                     "owner_team": r.get("owner_team")}
    return seen


def recheck(briefs: dict, as_of: pd.Timestamp, tz: str, days: int = RECHECK_DAYS, exclude=()) -> list[dict]:
    """CVEs from the last `days` days of briefs that CISA listed on or after their first brief, as of as_of.
    exclude: CVE ids already reported by today's own check (today's shortlist, the watch list)."""
    hist = matched_history(briefs, as_of, tz, days)
    if not hist:
        return []
    rows, _ = kev.entries_before(as_of, tz)
    listed = {v.get("cveID", "").upper(): v for v in rows}
    skip = {c.upper() for c in exclude}
    today = clock.local_date(as_of, tz).isoformat()
    prev = max((bid for bid in briefs if bid < today and not (briefs[bid].get("as_of") and pd.Timestamp(briefs[bid]["as_of"]) >= as_of)), default=None)
    out = []
    for c, h in sorted(hist.items(), key=lambda kv: (kv[1]["first_brief"], kv[0])):
        v = listed.get(c.upper())
        if not v or c.upper() in skip or v.get("dateAdded", "") < h["first_brief"]:
            continue
        out.append({"cve_id": c, "asset_id": h["asset_id"], "asset": h["asset"], "owner_team": h["owner_team"],
                    "added": v.get("dateAdded"), "due": v.get("dueDate"), "first_brief": h["first_brief"],
                    "source": "earlier brief",
                    # visible this morning but not at the previous brief (a change to report, not a repeat)
                    "new_since_last_brief": prev is None or v.get("dateAdded", "") >= prev,
                    "note": f"listed by CISA after it first appeared in the brief of {h['first_brief']}"})
    return out
