"""Snapshot the predictive AI's held-out test results from Project 1 (READ-ONLY) into eval/p1_history.json, for the
console's "Proven on history" card and its "Predictive AI" tab (Phase 3b, 2026-12-04).

Reads only committed result files in p1_source/ (never writes there, never reads .env). Every figure keeps its source
file and that file's sha256, so tests can check the snapshot against Project 1 when p1_source/ is present.

  .venv/bin/python -I -B scripts/extract_p1_history.py              # CSV tables only (stdlib)
  <python with pyarrow> -I -B scripts/extract_p1_history.py         # also the exploited test CVEs (Past CVEs view)

pyarrow is NOT a project dependency: without it the past-CVE part of an existing snapshot is kept unchanged.
"""
from __future__ import annotations

import csv
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
P1 = ROOT / "p1_source"
OUT = ROOT / "eval" / "p1_history.json"
T = P1 / "outputs" / "tables"
FILES = {"recall": T / "06_recall.csv", "own": T / "06_own_capacity.csv", "same_recall": T / "07_same_recall.csv",
         "nyk": T / "06_not_yet_in_kev.csv", "by_year": T / "06_by_year.csv", "curve": T / "06_recall_vs_k.csv",
         "deploy": P1 / "outputs" / "models" / "deploy_models.json", "past": P1 / "data" / "past_cves_test_frozen.parquet"}
METHODS = {"gradient boosting (headline)": "model", "phrase, then CVSS (CNA)": "best_rule", "CVSS (CNA) ranking": "cvss_rank",
           "EPSS (first score, <=7 d after pub)": "epss"}


def rows(f: Path) -> list[dict]:
    with f.open(newline="", encoding="utf-8-sig") as fh:
        return list(csv.DictReader(fh))


def sha(f: Path) -> str:
    return hashlib.sha256(f.read_bytes()).hexdigest()


def main():
    old = json.loads(OUT.read_text()) if OUT.exists() else {}
    rec = {METHODS[r["method"]]: {"at_110": float(r["recall@110"]), "at_110_ci": r["recall@110 [95% CI]"].split(" ", 1)[1],
                                  "at_305": float(r["recall@305"])} for r in rows(FILES["recall"]) if r["method"] in METHODS}
    own = {r["rule"]: {"patches_per_month": float(r["patches/month"]), "rule_recall": float(r["rule recall %"]),
                       "model_recall_same_k": float(r["headline recall % at same K"])} for r in rows(FILES["own"])}
    same = next(r for r in rows(FILES["same_recall"]) if r["period"] == "all test" and r["rule"] == "CVSS>=9 (CNA)")
    nyk_row = next(r for r in rows(FILES["nyk"]) if r["EPSS variant defining the cut"] == "EPSS (first score, <=7 d after pub)")
    ci = lambda s: {"value": float(s.split(" ")[0]), "ci": s.split(" ", 1)[1]}
    by_year = [{"year": r["year"], "cves": int(r["CVEs"]), "positives": int(r["positives"]),
                "model": ci(r["gradient boosting (headline) @110"]), "best_rule": ci(r["phrase, then CVSS (CNA) @110"]),
                "epss": ci(r["EPSS (first score, <=7 d after pub) @110"])} for r in rows(FILES["by_year"])]
    curve = [{"k": int(float(r["K per month"])), **{v: round(100 * float(r[k]), 2) for k, v in METHODS.items()}} for r in rows(FILES["curve"])]
    deploy = json.loads(FILES["deploy"].read_text())
    out = {"note": "Snapshot of Project 1's committed held-out test results (read-only). Test: CVEs published 2025-01 to "
                   "2026-08-20 (102,561 CVEs, 294 exploited); exploited = added to CISA KEV within 90 days of NVD publication; "
                   "frozen model trained 2022-01 to 2024-12, scored on publication day. Rankings are over all CVEs worldwide.",
           "test_period": {"from": "2025-01-01", "to": "2026-08-20", "cves": 102561, "exploited": 294, "label_days": 90},
           "top_list": rec, "own_capacity": own,
           "same_recall": {"rule": "CVSS>=9 (CNA)", "rule_patches": float(same["rule patches / month"]), "rule_recall": float(same["rule recall %"]),
                           "model_patches": float(same["GB (frozen) patches / month to match"])},
           "not_yet_in_kev": {"kept": int(nyk_row["positives kept"]), "dropped": int(nyk_row["positives dropped (KEV on/before EPSS date)"]),
                              "model": ci(nyk_row["gradient boosting (headline) @110"]), "epss": ci(nyk_row["EPSS (first score, <=7 d after pub) @110"]),
                              "best_rule": ci(nyk_row["phrase, then CVSS (CNA) @110"])},
           "by_year": by_year, "curve": curve,
           "deploy_model": {"published_from": deploy["published_from"], "published_to": deploy["published_to"]},
           "sources": {k: {"file": str(f.relative_to(ROOT)), "sha256": sha(f)} for k, f in FILES.items() if f.exists() and k != "past"}}
    try:
        import pyarrow.parquet as pq
        vendors = {r["vendor"].strip().lower() for r in rows(ROOT / "company" / "assets.csv")}
        data = pq.read_table(FILES["past"]).to_pylist()
        keep = ("cve_id", "published", "vendor", "product", "cvss_cna_score", "rank_in_month", "cves_in_month", "patch_at_k110",
                "kev_date_added", "days_to_kev", "kev_ransomware")
        ex = [{k: r[k] for k in keep} | {"ours": (r["vendor"] or "").strip().lower() in vendors} for r in data if r["label"] == 1]
        ours_all = [r for r in data if (r["vendor"] or "").strip().lower() in vendors]
        out["past"] = {"exploited": sorted(ex, key=lambda r: r["published"], reverse=True),
                       "your_vendors": {"cves": len(ours_all), "exploited": sum(r["label"] for r in ours_all),
                                        "flagged_at_110_exploited": sum(1 for r in ours_all if r["label"] == 1 and r["patch_at_k110"]),
                                        "flagged_at_110_not_exploited": sum(1 for r in ours_all if r["label"] == 0 and r["patch_at_k110"]),
                                        "cvss9_exploited": sum(1 for r in ours_all if r["label"] == 1 and (r["cvss_cna_score"] or 0) >= 9),
                                        "cvss9_not_exploited": sum(1 for r in ours_all if r["label"] == 0 and (r["cvss_cna_score"] or 0) >= 9)},
                       "all": {"cves": len(data), "flagged_at_110": sum(1 for r in data if r["patch_at_k110"])}}
        out["sources"]["past"] = {"file": str(FILES["past"].relative_to(ROOT)), "sha256": sha(FILES["past"])}
    except ImportError:
        if "past" in old:
            out["past"], out["sources"]["past"] = old["past"], old["sources"]["past"]
        print("pyarrow not installed: kept the previous past-CVE snapshot" if "past" in old else "pyarrow not installed: no past-CVE snapshot")
    OUT.write_text(json.dumps(out, indent=1, ensure_ascii=False))
    print(OUT, OUT.stat().st_size, "bytes")


if __name__ == "__main__":
    main()
