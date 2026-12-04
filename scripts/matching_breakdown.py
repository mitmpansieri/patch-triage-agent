"""Matching sanity check: how many CVEs matched each declared asset, and HOW (by product or only by vendor).

For every CVE in a window, every (vendor, product) pair the CNA listed is matched; the best pair is classified:
  product_exact    product equal after cleaning, or an alias-table row       (vendor + product)
  product_named    every word of the asset's product appears in the CVE's product, e.g.
                   "windows server 2022" for asset "windows server"            (vendor + product)
  product_partial  the CVE's product is only PART of the asset's name, e.g. "windows" for "windows server"
                   or shares some words only: the vendor carries the match     (vendor-only in effect)
  description      no vendor stated; the description names the asset          (needs_review, not counted)
Candidates (fuzzy 75-90, other-vendor product, CPE retrieval) are listed separately: they are not matches.

Usage: .venv/bin/python scripts/matching_breakdown.py [--out eval/matching_breakdown.json]
Offline: uses the cached NVD days only.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import pandas as pd  # noqa: E402

from analyst import clock, matching, nvd, profile as profile_mod  # noqa: E402

ORIGINAL_25 = {f"A{i:02d}" for i in range(1, 26)}
WINDOWS = {
    # label: (since, until, what it is)
    "2026-09-08 (Patch Tuesday, UTC day)": ("2026-09-08T00:00:00+00:00", "2026-09-08T23:59:59.999999+00:00",
                                            "all CVEs published on 8 Sep 2026 (UTC); they land in the 9 Sep brief"),
    "2026-09-15 brief": (None, None, "the 15 Sep 08:00 brief window (Mon 08:00 -> Tue 08:00 New York)"),
}


def classify(m: matching.Matcher, pairs, vendor, product, cna, desc):
    pairs = list(pairs) or [(vendor or "", product or "")]
    best, best_pair = None, None
    for v, p in pairs:
        r = m.match_pair(v or None, p or None, cna)
        k = (matching.RANK[r["status"]], r.get("confidence", 0))
        if best is None or k > (matching.RANK[best["status"]], best.get("confidence", 0)):
            best, best_pair = r, (v, p)
    if best["status"] == "none":
        res = m.match_cve(pairs, vendor, product, cna, desc)
        return res, None, "description" if res["status"] == "needs_review" else "none"
    if best["status"] != "matched":
        return best, best_pair, "candidate"
    a = m.profile.asset(best["asset_id"])
    cp, ap = matching.pkey(best_pair[1] or None), matching.pkey(a["product"])
    if best["layer"] == "alias" or cp == ap:
        kind = "product_exact"
    elif cp and set(ap.split()) <= set(cp.split()):
        kind = "product_named"
    else:
        kind = "product_partial"
    return best, best_pair, kind


def run(label, since, until, prof, m):
    if since is None:
        as_of = clock.parse_ts("2026-09-15", prof.tz, prof.brief_time)
        s, u = clock.brief_window(as_of, prof.tz, prof.brief_time, None)
        since, until = s.isoformat(), u.isoformat()
    df, _ = nvd.window(since, until)
    per_asset = defaultdict(Counter)
    examples = defaultdict(lambda: defaultdict(list))
    status = Counter()
    for r in df.itertuples():
        res, pair, kind = classify(m, r.affected_pairs, r.vendor, r.product, r.cna, r.description_day0)
        status[kind if kind in ("candidate", "description", "none") else "matched"] += 1
        if kind.startswith("product_"):
            per_asset[res["asset_id"]][kind] += 1
            ex = examples[res["asset_id"]][kind]
            if len(ex) < 3 and pair and f"{pair[0]} / {pair[1]}" not in ex:
                ex.append(f"{pair[0]} / {pair[1]}")
    rows = []
    for a in prof.assets:
        c = per_asset.get(a["asset_id"], Counter())
        rows.append({"asset_id": a["asset_id"], "asset": f"{a['vendor']} {a['product']}",
                     "original_25": a["asset_id"] in ORIGINAL_25, "total": sum(c.values()),
                     "product_exact": c["product_exact"], "product_named": c["product_named"],
                     "product_partial": c["product_partial"],
                     "examples": {k: v for k, v in examples[a["asset_id"]].items()}})
    tot = Counter()
    for x in rows:
        for k in ("product_exact", "product_named", "product_partial"):
            tot[k] += x[k]
    return {"label": label, "since": since, "until": until, "new_cves": len(df), "status": dict(status),
            "by_kind": dict(tot), "assets": rows,
            "original_25_matched": sum(x["total"] for x in rows if x["original_25"])}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "eval" / "matching_breakdown.json"))
    args = ap.parse_args()
    prof = profile_mod.load()
    m = matching.matcher_for(prof)
    out = [run(lbl, s, u, prof, m) for lbl, (s, u, _) in WINDOWS.items()]
    for o, (_, _, what) in zip(out, WINDOWS.values()):
        o["what"] = what
    Path(args.out).write_text(json.dumps(out, indent=2))
    for o in out:
        print(f"\n== {o['label']}: {o['new_cves']} CVEs; status {o['status']}; matched by kind {o['by_kind']}; "
              f"original 25 assets: {o['original_25_matched']}")
        print(f"{'asset':38s} {'total':>5s} {'exact':>5s} {'named':>5s} {'partial':>7s}  examples")
        for x in o["assets"]:
            if x["total"]:
                print(f"{x['asset_id']} {x['asset'][:34]:34s} {x['total']:5d} {x['product_exact']:5d} "
                      f"{x['product_named']:5d} {x['product_partial']:7d}  {json.dumps(x['examples'])[:150]}")
        zero = [x["asset_id"] for x in o["assets"] if not x["total"]]
        print("no matches:", ", ".join(zero))


if __name__ == "__main__":
    main()
