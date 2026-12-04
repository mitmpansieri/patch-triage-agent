"""Audit of the biggest asset matches (requested 2026-12-05): who assigned them, a random sample of 20 with the
matched text, and whether the day contains an NVD backlog (old CVE ids). Writes eval/matching_audit.md.

The sample is drawn with a fixed seed so the audit can be repeated. The verdict column is filled in by hand
after reading the snippets (see the markdown); this script only produces the evidence.
Usage: .venv/bin/python scripts/audit_matches.py
"""
from __future__ import annotations

import random
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

import pandas as pd  # noqa: E402

import matching_breakdown as mb  # noqa: E402
from analyst import clock, matching, nvd, profile as profile_mod  # noqa: E402

SEED = 20261205


def audit(m, since, until, asset_id, label):
    df, _ = nvd.window(since, until)
    hits = []
    for r in df.itertuples():
        res, pair, kind = mb.classify(m, r.affected_pairs, r.vendor, r.product, r.cna, r.description_day0)
        if kind.startswith("product_") and res["asset_id"] == asset_id:
            hits.append({"cve_id": r.cve_id, "cna": r.cna, "pair": f"{pair[0]} / {pair[1]}", "kind": kind,
                         "published": str(r.published), "n_pairs": len(r.affected_pairs),
                         "snippet": " ".join(str(r.description_day0).split())[:170]})
    rnd = random.Random(SEED)
    sample = rnd.sample(hits, min(20, len(hits)))
    L = [f"## {label}: {len(hits)} CVEs matched to {asset_id}", "",
         f"- Assigner (CNA): {dict(Counter(h['cna'] for h in hits))}",
         f"- CVE id year: {dict(Counter(h['cve_id'][4:8] for h in hits))}",
         f"- Published (UTC hour): {dict(Counter(pd.Timestamp(h['published']).strftime('%Y-%m-%d %H:00') for h in hits))}",
         f"- Whole window: {len(df)} CVEs; id years {dict(Counter(df['cve_id'].str[4:8]))}",
         f"- Affected (vendor, product) pairs per matched CVE: median {pd.Series([h['n_pairs'] for h in hits]).median():g}",
         "", f"Random sample of 20 (seed {SEED}):", "", "| CVE | matched pair | description (day 0, start) |",
         "|---|---|---|"]
    L += [f"| {h['cve_id']} | {h['pair']} | {h['snippet'].replace('|', '/')} |" for h in sample]
    return L


def main():
    prof = profile_mod.load()
    m = matching.matcher_for(prof)
    as_of = clock.parse_ts("2026-09-15", prof.tz, prof.brief_time)
    s15, u15 = clock.brief_window(as_of, prof.tz, prof.brief_time, None)
    L = ["# Matching audit (2026-12-05)", "",
         "Question: are the large Windows Server (8 Sep) and iOS/iPadOS (15 Sep) match counts real, or is another "
         "vendor's product 'running on' the asset being counted? Evidence below; verdicts at the end.", ""]
    L += audit(m, "2026-09-08T00:00:00+00:00", "2026-09-08T23:59:59.999999+00:00", "A04",
               "8 Sep 2026 (Patch Tuesday), Microsoft Windows Server") + [""]
    L += audit(m, s15.isoformat(), u15.isoformat(), "A26", "15 Sep 2026 brief window, Apple iOS and iPadOS") + [""]
    out = ROOT / "eval" / "matching_audit.md"
    out.write_text("\n".join(L) + "\n")
    print("\n".join(L))


if __name__ == "__main__":
    main()
