"""The morning's bulk steps, shared by the MCP tools (window -> match -> score -> tiers -> safety net).

All results are cached per (window, as_of) inside the process; on-disk caches make a restart cheap.
"""
from __future__ import annotations

import json
from functools import lru_cache

import pandas as pd

from . import briefs, capacity, clock, config, kev, matching, nvd, profile as profile_mod, scoring


# ------------------------------------------------------------------ window
def window(prof, as_of: pd.Timestamp, since: str | None = None, until: str | None = None):
    notes = []
    if since or until:
        s = clock.parse_ts(since, prof.tz, prof.brief_time) if since else clock.previous_brief_time(as_of, prof.tz, prof.brief_time)
        u = clock.parse_ts(until, prof.tz, prof.brief_time) if until else as_of
        if u > as_of:
            notes.append(f"until {u.isoformat()} is after as_of; cut to {as_of.isoformat()}.")
            u = as_of
    else:
        s, u = clock.brief_window(as_of, prof.tz, prof.brief_time, briefs.last_brief_until(as_of))
    df, raw = nvd.fetch_window(s, u)
    return s, u, df, raw, notes


# ------------------------------------------------------------------ match decisions (Claude's calls on candidates)
def _decisions_path():
    return config.state_dir() / "match_decisions.json"


def decisions(as_of: pd.Timestamp) -> dict:
    p = _decisions_path()
    d = json.loads(p.read_text()) if p.exists() else {}
    return {c: v for c, v in d.items() if v["decided_at"] <= as_of.isoformat()}


def decide(cve_id: str, asset_id: str | None, reason: str, as_of: pd.Timestamp, prof) -> dict:
    if asset_id and not prof.asset(asset_id):
        raise ValueError(f"unknown asset_id {asset_id!r}")
    p = _decisions_path()
    d = json.loads(p.read_text()) if p.exists() else {}
    d[cve_id.upper()] = {"asset_id": asset_id, "reason": reason, "decided_at": as_of.isoformat()}
    p.write_text(json.dumps(d, indent=2))
    _match_cached.cache_clear()
    return d[cve_id.upper()]


# ------------------------------------------------------------------ matching
@lru_cache(maxsize=8)
def _match_cached(since_iso, until_iso, as_of_iso, prof_key, use_retrieval: bool):
    prof = profile_mod.load()
    df, _ = nvd.window(since_iso, until_iso)
    if df.empty:
        return pd.DataFrame(columns=["cve_id", "status"])
    m = matching.matcher_for(prof, use_retrieval)
    rows = []
    for r in df.itertuples():
        res = m.match_cve(r.affected_pairs, r.vendor, r.product, r.cna, r.description_day0)
        rows.append({"cve_id": r.cve_id, **res})
    out = pd.DataFrame(rows)
    dec = decisions(pd.Timestamp(as_of_iso))
    for c, v in dec.items():
        i = out.index[out["cve_id"] == c]
        if len(i):
            if v["asset_id"]:
                a = prof.asset(v["asset_id"])
                out.loc[i, ["status", "asset_id", "asset", "layer", "confidence", "evidence"]] = [
                    "matched", v["asset_id"], f"{a['vendor']} {a['product']}", "claude_confirmed", 1.0,
                    f"confirmed by Claude: {v['reason']}"]
            else:
                out.loc[i, ["status", "layer", "evidence"]] = ["none", "claude_rejected", f"rejected by Claude: {v['reason']}"]
    return out


def matches(prof, as_of, s, u, use_retrieval: bool = True) -> pd.DataFrame:
    key = (str(prof.folder), tuple(sorted(a["asset_id"] for a in prof.assets)), len(prof.aliases))
    return _match_cached(s.isoformat(), u.isoformat(), as_of.isoformat(), key, use_retrieval).copy()


# ------------------------------------------------------------------ scoring
_SCORES: dict = {}


def scored(df: pd.DataFrame, ids: list[str], as_of, prof, explain_top: int, tag: str) -> pd.DataFrame:
    key = (tag, as_of.isoformat(), tuple(sorted(ids)), explain_top)
    if key not in _SCORES:
        sub = df[df["cve_id"].isin(ids)]
        res, meta = scoring.score(sub, as_of, prof.tz, explain_top=explain_top)
        _SCORES[key] = (res, meta)
    return _SCORES[key]


def shortlist(prof, as_of, s, u, capacity_override=None, explain_top: int | None = None):
    _, _, df, _, _ = window(prof, as_of, s.isoformat(), u.isoformat())
    m = matches(prof, as_of, s, u)
    matched = m[m["status"] == "matched"]
    explain_top = prof.settings["investigate_top"] if explain_top is None else explain_top
    res, meta = scored(df, matched["cve_id"].tolist(), as_of, prof, explain_top, "shortlist")
    th = scoring.thresholds()
    b = capacity.budget(prof, as_of, capacity_override)
    rows = []
    if not res.empty:
        mm = matched.set_index("cve_id")
        for r in res.to_dict("records"):
            a = prof.asset(mm.at[r["cve_id"], "asset_id"])
            rows.append({**{k: r[k] for k in ("cve_id", "published", "vendor", "product", "cna", "cna_cvss", "score",
                                              "percentile", "probability_pct", "x_base_rate", "tier_global",
                                              "tier_global_label", "reasons", "notes", "cna_warning")},
                         "wording_day0": r["wording_day0"],
                         "unverified_text": scoring.text_reliance(r["percentile"], r["percentile_without_wording"], th),
                         "asset_id": a["asset_id"], "asset": f"{a['vendor']} {a['product']}", "exposure": a["exposure"],
                         "criticality": a["criticality"], "owner_team": a["owner_team"],
                         "also_matches": mm.at[r["cve_id"], "also_matches"] if "also_matches" in mm else [],
                         "match": {k: mm.at[r["cve_id"], k] for k in ("layer", "confidence", "evidence")}})
    ordered = capacity.order_and_tier(rows, prof, as_of, b["today_limit"], th)
    mark_kev_in_patches(ordered, as_of, prof.tz)
    return ordered, capacity.summary(ordered, prof, b), th, meta


def mark_kev_in_patches(ordered: list[dict], as_of, tz: str) -> int:
    """Correctness check added 2026-12-05 (after the September evaluation): look up EVERY CVE an emergency patch
    fixes (its own CVEs and the lower-tier ones it also fixes) in the KEV catalog as of as_of, without relying on
    Claude choosing to call kev_status. Found on 9 Sep: a KEV-listed CVE inside the 113-CVE Windows patch was
    never checked, so the brief did not say the patch fixes a CVE already in KEV. Sets row["in_kev"] (date added).
    Tiers and order are NOT changed: this only adds the fact to the brief."""
    n = 0
    for r in ordered:
        if r.get("patch_id") or r.get("also_fixed_by_patch"):
            k = kev.kev_status(r["cve_id"], as_of, tz)
            if k["in_kev"]:
                r["in_kev"] = k["date_added"]
                n += 1
    return n


def safety_net(prof, as_of, s, u):
    _, _, df, _, _ = window(prof, as_of, s.isoformat(), u.isoformat())
    m = matches(prof, as_of, s, u)
    others = m[m["status"] != "matched"]["cve_id"].tolist()
    res, _ = scored(df, others, as_of, prof, 0, "others")
    sn = prof.settings["safety_net"]
    if res.empty:
        return [], {"unmatched_scored": 0, **sn}
    top = res[res["percentile"] >= sn["min_percentile"]].head(int(sn["max_items"]))
    if not top.empty:   # reasons only for the few that made it
        expl, _ = scored(df, top["cve_id"].tolist(), as_of, prof, len(top), "safety_explain")
        top = expl
    th = scoring.thresholds()
    items = [{**{k: r[k] for k in ("cve_id", "vendor", "product", "cna", "cna_cvss", "score", "percentile",
                                   "probability_pct", "tier_global_label", "reasons", "cna_warning", "wording_day0")},
              "unverified_text": scoring.text_reliance(r["percentile"], r["percentile_without_wording"], th)}
             for r in top.to_dict("records")]
    above = int((res["percentile"] >= sn["min_percentile"]).sum())
    return items, {"unmatched_scored": len(res), "above_threshold": above, **sn}


def needs_review(prof, as_of, s, u) -> tuple[list[dict], list[dict]]:
    m = matches(prof, as_of, s, u)
    cols = ["cve_id", "asset_id", "asset", "layer", "confidence", "evidence"]
    cand = m[m["status"] == "candidate"][cols].to_dict("records")
    rev = m[m["status"] == "needs_review"][cols].to_dict("records")
    return cand, rev
