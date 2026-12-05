"""Impact vs fixed rules, from SAVED data only (no agent run). Definitions: eval/impact_baselines.json, registered
before this file was written (RESULTS.md section 10). Writes eval/impact_results.json with the definitions' sha256.

  .venv/bin/python eval/impact.py            # compute and save
  .venv/bin/python eval/impact.py --check    # recompute and compare with the saved file (no write)
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import statistics as st
import sys
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "eval"))
from metrics import TUNED, kev_labels, positive  # noqa: E402  (same labels as the evaluation)

DEFS = ROOT / "eval" / "impact_baselines.json"
OUT = ROOT / "eval" / "impact_results.json"
STATE = ROOT / "eval" / "runs" / "sept" / "seq1" / "state"
CAPACITY = 4
EMERGENCY = ("PATCH NOW", "CISO DECISION", "NEXT CYCLE")
APPROACHES = {"model": "Model plan", "agent": "AI-analyst-adjusted plan", "model_kev": "Model + KEV rule (Exploited first)",
              "rule_a": "Rule A: CNA CVSS ≥ 9.0", "rule_b": "Rule B: CNA CVSS ≥ 7.0"}


def load_briefs(state: Path = STATE) -> dict:
    out = {}
    for p in sorted((state / "briefs").glob("2026-09-*.json")):
        b = json.loads(p.read_text())
        out[b["brief_id"]] = b
    return out


def kev_today(b: dict, watch: dict | None) -> list[dict]:
    """CVEs on declared assets already in KEV at the brief's as_of (the console's KEV rule, same cut)."""
    from analyst import console
    return console.kev_on_assets(b, watch) or []


def _agent_emergency(r: dict) -> bool:
    rec = (r.get("investigation") or {}).get("recommended_tier")
    return rec in EMERGENCY if rec else bool(r.get("emergency_level"))


def candidates(approach: str, b: dict, kev_items: list[dict], covered: set) -> list[dict]:
    """Ordered emergency candidates for one morning: [{asset_id, cves}], one per asset."""
    rows = b["shortlist"]
    by_id = {r["cve_id"]: r for r in rows}
    in_order = lambda key: [c for c in b["ranking"].get(key, []) if c in by_id] + \
        [r["cve_id"] for r in sorted(rows, key=lambda r: r["order"]) if r["cve_id"] not in set(b["ranking"].get(key, []))]
    if approach == "kev_only":                      # descriptive (Phase 3b): the KEV check alone, no model, no CVSS
        order = []
    elif approach in ("model", "model_kev", "kev_first", "kev_first_recheck"):
        order = [c for c in in_order("model") if by_id[c].get("emergency_level")]
    elif approach == "agent":
        order = [c for c in in_order("agent") if _agent_emergency(by_id[c])]
    else:
        t = 9.0 if approach == "rule_a" else 7.0
        flagged = [r for r in rows if isinstance(r.get("cna_cvss"), (int, float)) and r["cna_cvss"] >= t]
        order = [r["cve_id"] for r in sorted(flagged, key=lambda r: (-r["cna_cvss"], r["order"]))]
    on_asset = {}
    for r in rows:
        on_asset.setdefault(r["asset_id"], []).append(r["cve_id"])
    items, seen = [], set()
    if approach in ("model_kev", "kev_only", "kev_first", "kev_first_recheck"):
        groups = {}
        for k in kev_items:
            if k["cve_id"] in covered:
                continue
            g = groups.setdefault(k["asset_id"], {"asset_id": k["asset_id"], "kev": [], "due": k.get("due") or "9999"})
            g["kev"].append(k["cve_id"])
            g["due"] = min(g["due"], k.get("due") or "9999")
        for g in sorted(groups.values(), key=lambda g: g["due"]):
            items.append({"asset_id": g["asset_id"], "cves": sorted(set(g["kev"]) | set(on_asset.get(g["asset_id"], []))), "kev": True})
            seen.add(g["asset_id"])
    for c in order:
        a = by_id[c]["asset_id"]
        if a not in seen:
            seen.add(a)
            items.append({"asset_id": a, "cves": on_asset[a], "kev": False})
    return items


def simulate(briefs: dict, watch: dict | None, kev: dict, approach: str, limit: bool, capacity: int = CAPACITY,
             kev_items: dict | None = None, recheck_items: dict | None = None) -> dict:
    """Run one approach over the month. limit=True: same workload (4 a month, the brief's daily rule).
    capacity / kev_items: only for the descriptive by-capacity table (detail()); the defaults are the pre-registered run."""
    used, covered_on, patches = 0, {}, []
    for m in sorted(briefs):
        b = briefs[m]
        if approach == "kev_first_recheck":
            kv = (recheck_items or {}).get(m, [])
        else:
            kv = (kev_items[m] if kev_items is not None else kev_today(b, watch)) if approach in ("model_kev", "kev_only", "kev_first") else []
        items = candidates(approach, b, kv, set(covered_on))
        if limit and approach in ("kev_first", "kev_first_recheck"):
            # Phase 3d design change: exploited items never wait and do not count against the Patch-now limit;
            # the limit (same daily rule) applies only to the predictive AI's picks
            days = b["capacity"]["budget"]["business_days_left"]
            n = math.ceil((capacity - used) / days) if days > 0 else capacity - used
            pred = [i for i in items if not i["kev"]][:max(0, n)]
            used += len(pred)
            items = [i for i in items if i["kev"]] + pred
        elif limit:
            days = b["capacity"]["budget"]["business_days_left"]
            n = math.ceil((capacity - used) / days) if days > 0 else capacity - used
            items = items[:max(0, n)]
            used += len(items)
        for it in items:
            patches.append({"morning": m, "asset_id": it["asset_id"], "kev": it["kev"], "cves": list(it["cves"])})
            for c in it["cves"]:
                covered_on.setdefault(c, m)
    return {"patches": patches, "covered_on": covered_on}


def positives(briefs: dict, kev: dict) -> list[dict]:
    out = []
    for m, b in sorted(briefs.items()):
        for r in b["shortlist"]:
            if positive(r["cve_id"], r.get("published") or m, kev):
                out.append({"cve_id": r["cve_id"], "morning": m, "asset": r.get("asset"), "kev_date": kev[r["cve_id"]],
                            "cna_cvss": r.get("cna_cvss"), "percentile": round(r["p1"]["percentile"], 2)})
    return out


def summarise(sim: dict, pos: list[dict], hours: float, rate: float, excl: bool) -> dict:
    ps = [p for p in pos if not (excl and p["morning"] in TUNED)]
    patches = [x for x in sim["patches"] if not (excl and x["morning"] in TUNED)]
    leads = []
    for p in ps:
        m = sim["covered_on"].get(p["cve_id"])
        if m:
            leads.append((date.fromisoformat(p["kev_date"]) - date.fromisoformat(m)).days)
    return {"positives": len(ps), "caught": len(leads), "recall": round(len(leads) / len(ps), 3) if ps else None,
            "patches": len(patches), "engineer_hours": len(patches) * hours, "usd": len(patches) * hours * rate,
            "flag_before_cisa": sum(1 for x in leads if x > 0), "flag_same_day": sum(1 for x in leads if x == 0),
            "flag_after_cisa": sum(1 for x in leads if x < 0), "median_days_before_cisa": st.median(leads) if leads else None}


def verdict(res: dict) -> list[str]:
    """Plain sentences, as the reporting rule requires (computed, never hand-written)."""
    out = []
    for scope, words in (("all", "all 22 mornings"), ("excl_tuned", "without the tuned mornings")):
        sm = res["same_workload"]["model"][scope]
        nm = res["natural_workload"]["model"][scope]
        for r in ("rule_a", "rule_b"):
            s, n = res["same_workload"][r][scope], res["natural_workload"][r][scope]
            name = APPROACHES[r].split(":")[0]
            if s["caught"] >= sm["caught"]:
                out.append(f"With the same capacity ({words}), {name} catches {s['caught']} of {s['positives']} later-KEV CVEs, "
                           f"the model plan {sm['caught']}: {name} {'matches' if s['caught'] == sm['caught'] else 'beats'} the model.")
            if n["caught"] >= nm["caught"] and n["patches"] <= nm["patches"]:
                out.append(f"Without a capacity limit ({words}), {name} catches {n['caught']} with {n['patches']} patches, "
                           f"the model plan {nm['caught']} with {nm['patches']}: {name} is as good or better for the same or less work.")
    return out


def compute(state: Path = STATE) -> dict:
    briefs = load_briefs(state)
    wl = state / "watchlist.json"
    watch = json.loads(wl.read_text()) if wl.exists() else None
    kev = kev_labels()
    s0 = next(iter(briefs.values()))["settings"]
    hours, rate = float(s0["hours_per_patch"]), float(s0["cost_per_hour_usd"])
    pos = positives(briefs, kev)
    res = {"definitions_sha256": hashlib.sha256(DEFS.read_bytes()).hexdigest(),
           "definitions_registered_at": json.loads(DEFS.read_text())["registered_at"],
           "mornings": sorted(briefs), "tuned_mornings": sorted(TUNED), "capacity_per_month": CAPACITY,
           "hours_per_patch": hours, "cost_per_hour_usd": rate, "approaches": APPROACHES,
           "same_workload": {}, "natural_workload": {}, "positives": pos}
    flags = {}
    for a in APPROACHES:
        for key, lim in (("same_workload", True), ("natural_workload", False)):
            sim = simulate(briefs, watch, kev, a, lim)
            res[key][a] = {"all": summarise(sim, pos, hours, rate, False), "excl_tuned": summarise(sim, pos, hours, rate, True)}
            for p in pos:
                flags.setdefault(p["cve_id"], {})[f"{a}_{'same' if lim else 'natural'}"] = sim["covered_on"].get(p["cve_id"])
    for p in pos:
        p["first_flag"] = flags[p["cve_id"]]
    res["verdict"] = verdict(res)
    # descriptive, not part of the pre-registered comparison: how often a Watch / Monitor CVE never reaches KEV
    # (what a demotion's "right" rate should be compared with)
    low = [(r["cve_id"], r.get("published") or m) for m, b in briefs.items() for r in b["shortlist"] if r["tier"] in ("WATCH", "MONITOR")]
    res["base_rate_watch_monitor_not_kev"] = {"cves": len(low), "not_kev_60d": sum(1 for c, pub in low if not positive(c, pub, kev)),
                                              "share": round(sum(1 for c, pub in low if not positive(c, pub, kev)) / len(low), 4) if low else None}
    return res


DETAIL = ROOT / "eval" / "impact_detail.json"
TABLE_APPROACHES = ("model", "model_kev", "kev_only", "rule_a", "rule_b")   # the per-CVE table (AI analyst = model in September)
DESCRIPTIVE = {"kev_only": "KEV check only (no predictive AI, no CVSS): patch only CVEs already in CISA KEV on our systems",
               "kev_first": "Exploited never waits (design change after the September evaluation): KEV matches on our systems always "
                            "patched now, outside the Patch-now limit; the limit applies only to the predictive AI's picks",
               "kev_first_recheck": "Exploited never waits, and the KEV check also re-checks every CVE matched to our systems earlier "
                                    "in the month (not only the watch list)"}
TABLE_DESCRIPTIVE = ("kev_first", "kev_first_recheck")


def recheck(briefs: dict, kev_items: dict) -> dict:
    """KEV items per morning when the KEV check re-checks EVERY CVE matched to a declared asset in this month's earlier
    briefs (plus today's items), cut at each brief's own as_of (same strict cut as kev_status: listed before the brief's
    local date). Descriptive (Phase 3d)."""
    from analyst import kev as kevmod
    import pandas as pd
    out, seen = {}, {}
    for m in sorted(briefs):
        b = briefs[m]
        rows, _ = kevmod.entries_before(pd.Timestamp(b["as_of"]), b["settings"].get("timezone", "America/New_York"))
        listed = {v.get("cveID", "").upper(): v for v in rows}
        items = list(kev_items[m])
        have = {k["cve_id"] for k in items}
        for c, r in seen.items():
            v = listed.get(c.upper())
            if v and c not in have:
                items.append({"cve_id": c, "asset_id": r["asset_id"], "asset": r.get("asset"), "added": v.get("dateAdded"),
                              "due": v.get("dueDate"), "owner_team": r.get("owner_team"), "source": "earlier brief"})
                have.add(c)
        out[m] = items
        for r in b["shortlist"]:
            seen.setdefault(r["cve_id"], r)
    return out


def layers(sim: dict, pos: list[dict], excl: bool = False) -> dict:
    """Split a run's patches into exploited (KEV) and predicted ones; predicted patches that fixed no CVE added to KEV
    within 60 days = the insurance cost."""
    ids = {p["cve_id"] for p in pos if not (excl and p["morning"] in TUNED)}
    ps = [x for x in sim["patches"] if not (excl and x["morning"] in TUNED)]
    pred = [x for x in ps if not x["kev"]]
    return {"exploited_patches": len(ps) - len(pred), "predicted_patches": len(pred),
            "predicted_without_later_kev": sum(1 for x in pred if not set(x["cves"]) & ids),
            "predicted_with_later_kev": sum(1 for x in pred if set(x["cves"]) & ids)}


def detail(state: Path = STATE, max_capacity: int = 30) -> dict:
    """DESCRIPTIVE, computed after the pre-registered results (Phase 3a, 2026-12-04) with the same simulation:
    (1) the per-CVE table of the later-KEV CVEs (product, system, owner, dates, first flag per approach, capped and
    uncapped); (2) the capped run for every monthly capacity 0..max_capacity, so the console can follow the CISO's
    capacity. The pre-registered comparison stays capacity 4 (impact_results.json)."""
    briefs = load_briefs(state)
    wl = state / "watchlist.json"
    watch = json.loads(wl.read_text()) if wl.exists() else None
    kev = kev_labels()
    kev_items = {m: kev_today(b, watch) for m, b in briefs.items()}
    rc = recheck(briefs, kev_items)
    pos = positives(briefs, kev)
    rows = []
    for p in pos:
        r = next(x for x in briefs[p["morning"]]["shortlist"] if x["cve_id"] == p["cve_id"])
        flags = {}
        for a in TABLE_APPROACHES + ("agent",) + TABLE_DESCRIPTIVE:
            for key, lim in (("capped", True), ("uncapped", False)):
                flags[f"{a}_{key}"] = simulate(briefs, watch, kev, a, lim, kev_items=kev_items, recheck_items=rc)["covered_on"].get(p["cve_id"])
        rows.append({"cve_id": p["cve_id"], "vendor": r.get("vendor"), "product": r.get("product"), "asset": r.get("asset"),
                     "asset_id": r.get("asset_id"), "owner_team": r.get("owner_team"), "published": (r.get("published") or p["morning"])[:10],
                     "first_brief": p["morning"], "cisa_listed": p["kev_date"], "cna_cvss": p["cna_cvss"], "percentile": p["percentile"],
                     "tuned_morning": p["morning"] in TUNED, "flagged": flags,
                     # what the brief did with it that morning (Phase 3c "see why"; saved data only)
                     "first_tier": r.get("tier"), "first_rank": r.get("order"), "investigated": bool(r.get("investigation")),
                     "on_watch_list": p["cve_id"] in ((watch or {}).get("entries") or {}),
                     "matched_that_morning": len(briefs[p["morning"]]["shortlist"]),
                     "investigated_that_morning": sum(1 for x in briefs[p["morning"]]["shortlist"] if x.get("investigation")),
                     "next_cycle_date": briefs[p["morning"]]["capacity"].get("next_cycle_date")})
    by_cap = {}
    for c in range(max_capacity + 1):
        by_cap[str(c)] = {}
        for a in list(APPROACHES) + list(DESCRIPTIVE):
            sim = simulate(briefs, watch, kev, a, True, capacity=c, kev_items=kev_items, recheck_items=rc)
            by_cap[str(c)][a] = {"patches": len(sim["patches"]), "predicted_patches": sum(1 for x in sim["patches"] if not x["kev"]),
                                 "caught": sorted(p["cve_id"] for p in pos if p["cve_id"] in sim["covered_on"]),
                                 "caught_excl_tuned": sorted(p["cve_id"] for p in pos if p["cve_id"] in sim["covered_on"] and p["morning"] not in TUNED)}
    hours, rate = (float(next(iter(briefs.values()))["settings"][k]) for k in ("hours_per_patch", "cost_per_hour_usd"))
    descriptive = {}
    for a, label in DESCRIPTIVE.items():               # added 2026-12-04 (Phase 3b), after the pre-registration
        descriptive[a] = {"label": label}
        for key, lim in (("same_workload", True), ("natural_workload", False)):
            sim = simulate(briefs, watch, kev, a, lim, kev_items=kev_items, recheck_items=rc)
            descriptive[a][key] = {"all": summarise(sim, pos, hours, rate, False) | layers(sim, pos),
                                   "excl_tuned": summarise(sim, pos, hours, rate, True) | layers(sim, pos, True)}
    # the pre-registered model run, split the same way (descriptive): the insurance cost of the predictive picks
    for a in ("model", "model_kev"):
        descriptive.setdefault("_layers", {})[a] = {k: layers(simulate(briefs, watch, kev, a, lim, kev_items=kev_items), pos)
                                                    for k, lim in (("same_workload", True), ("natural_workload", False))}
    return {"note": "Descriptive, computed after the pre-registered comparison with the same simulation; not part of it.",
            "definitions_sha256": hashlib.sha256(DEFS.read_bytes()).hexdigest(), "per_cve": rows, "by_capacity": by_cap,
            "max_capacity": max_capacity, "descriptive_approaches": descriptive}


def table_md(d: dict) -> str:
    """The per-CVE table as markdown (RESULTS.md section 10)."""
    names = {"model": "Predictive AI", "model_kev": "Predictive AI + KEV check", "kev_only": "KEV check only*", "rule_a": "Critical-only (CVSS ≥ 9.0)",
             "rule_b": "High-and-critical (CVSS ≥ 7.0)"}
    cell = lambda f: f[5:].replace("-", " ", 0) if f else "–"
    head = "| CVE | Product | Our system (owner) | Published | CISA listed | " + " | ".join(f"{names[a]}: capped / uncapped" for a in TABLE_APPROACHES) + " |"
    out = [head, "|" + "---|" * (5 + len(TABLE_APPROACHES))]
    for r in d["per_cve"]:
        out.append(f"| {r['cve_id']}{' (tuned)' if r['tuned_morning'] else ''} | {r['vendor']} {r['product']} | {r['asset']} ({r['owner_team']}) | "
                   f"{r['published']} | {r['cisa_listed']} | " + " | ".join(f"{cell(r['flagged'][a + '_capped'])} / {cell(r['flagged'][a + '_uncapped'])}" for a in TABLE_APPROACHES) + " |")
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--detail", action="store_true", help="write eval/impact_detail.json (descriptive) and print the per-CVE table")
    a = ap.parse_args()
    if a.detail:
        d = detail()
        DETAIL.write_text(json.dumps(d, indent=1, ensure_ascii=False))
        print(table_md(d))
        return
    res = compute()
    if a.check:
        saved = json.loads(OUT.read_text())
        saved.pop("computed_at", None)
        print("reproduced" if saved == json.loads(json.dumps(res)) else "DIFFERENT")
        return
    from datetime import datetime, timezone
    OUT.write_text(json.dumps({"computed_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), **res}, indent=1, ensure_ascii=False))
    for k in ("same_workload", "natural_workload"):
        print(k)
        for ap_, v in res[k].items():
            print(f"  {ap_:10s} all {v['all']}\n  {'':10s} excl {v['excl_tuned']}")
    print("\n".join(res["verdict"]))


if __name__ == "__main__":
    main()
