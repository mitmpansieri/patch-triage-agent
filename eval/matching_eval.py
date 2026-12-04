"""Asset-matching precision / recall on eval/gold_asset_pairs.csv (130 CNA vendor/product pairs from September 2026
days NOT used for tuning: 8, 9, 14, 15 Sep excluded). Labels were written by Claude from the names alone, BEFORE
running the matcher on these pairs (product level; a plugin / add-on / product "for RHEL" is not the asset);
a human spot-check is welcome. Strata: 100 random pairs (vendor-declared 50, product-word overlap 30, other 20)
+ 30 pairs where vendor AND a product word match a declared asset (to get enough positives).

Two gold sets:
  v1 eval/gold_asset_pairs.csv     130 pairs. TUNED: the add-on rule (2026-12-05) and its support-stream exception
                                   were written after seeing this set's errors. Before the rule: strict P 0.576, R 1.0.
  v2 eval/gold_asset_pairs_v2.csv  60 NEW pairs (scripts/sample_gold_v2.py), labelled by name BEFORE the matcher ran
                                   on them (sha256 of the labelled file recorded in the output). The honest number.

strict  = only status 'matched' counts as a match (what enters the shortlist without Claude)
lenient = 'candidate' also counts (Claude would be asked to decide)
  .venv/bin/python eval/matching_eval.py     -> eval/matching_eval.json
"""
from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from analyst import matching, profile as profile_mod  # noqa: E402


SETS = {"v1_tuned": "gold_asset_pairs.csv", "v2_holdout": "gold_asset_pairs_v2.csv"}
V2_SHA256_AT_LABELLING = "e206a59a7e8a7c4b0e8ded3319e0ab800899866be8452a83f49078da888764ee"


def score(m, rows):
    out, errors = {}, []
    for mode in ("strict", "lenient"):
        tp = fp = fn = tn = 0
        for r in rows:
            res = m.match_pair(r["vendor"] or None, r["product"] or None)
            ok = res["status"] == "matched" or (mode == "lenient" and res["status"] == "candidate")
            got = res.get("asset_id") if ok else "none"
            want = r["expected_asset"]
            if want != "none" and got == want:
                tp += 1
            elif want == "none" and got == "none":
                tn += 1
            else:
                if got != "none":
                    fp += 1
                if want != "none":
                    fn += 1
                if mode == "strict":
                    errors.append({"pair_id": r["pair_id"], "vendor": r["vendor"], "product": r["product"],
                                   "expected": want, "got": got, "status": res["status"],
                                   "evidence": res.get("evidence", "")[:160], "note": r["note"]})
        out[mode] = {"pairs": len(rows), "positives": sum(r["expected_asset"] != "none" for r in rows), "tp": tp, "fp": fp,
                     "fn": fn, "tn": tn, "precision": round(tp / (tp + fp), 3) if tp + fp else None,
                     "recall": round(tp / (tp + fn), 3) if tp + fn else None}
    out["strict_errors"] = errors
    return out


def main():
    import hashlib
    m = matching.matcher_for(profile_mod.load())
    res = {}
    for name, fn in SETS.items():
        path = ROOT / "eval" / fn
        if path.exists():
            res[name] = score(m, list(csv.DictReader(path.open())))
            res[name]["file"] = fn
            res[name]["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
    if "v2_holdout" in res:
        res["v2_holdout"]["labels_unchanged_since_labelling"] = res["v2_holdout"]["sha256"] == V2_SHA256_AT_LABELLING
    res["v1_before_addon_rule"] = {"strict": {"precision": 0.576, "recall": 1.0}, "note": "eval/matching_eval.json of 2026-12-04"}
    (ROOT / "eval" / "matching_eval.json").write_text(json.dumps(res, indent=2))
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
