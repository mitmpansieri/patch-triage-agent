"""Phase 3b (2026-12-04): the KEV-check-only approach (descriptive, after the pre-registration), the "Proven on
history" figures snapshotted read-only from Project 1, and the native Predictive AI tab. Saved data only."""
import csv
import hashlib
import json
from pathlib import Path

import pytest

from analyst import console

ROOT = Path(__file__).resolve().parents[1]
T = console.TEMPLATE.read_text()
DETAIL = json.loads((ROOT / "eval" / "impact_detail.json").read_text())
SAVED = json.loads((ROOT / "eval" / "impact_results.json").read_text())
H = json.loads((ROOT / "eval" / "p1_history.json").read_text())
P1 = ROOT / "p1_source"


def test_kev_only_is_descriptive_and_not_in_the_preregistered_results():
    assert "kev_only" not in SAVED["approaches"] and "kev_only" not in SAVED["same_workload"]
    ko = DETAIL["descriptive_approaches"]["kev_only"]
    assert "no predictive AI, no CVSS" in ko["label"]
    nat, cap = ko["natural_workload"]["all"], ko["same_workload"]["all"]
    assert (nat["caught"], nat["patches"], cap["caught"], cap["patches"]) == (6, 4, 6, 4)
    assert nat["flag_before_cisa"] == 0 and cap["flag_before_cisa"] == 0
    # it flags exactly the CVEs our plan (predictive AI + KEV check) flags uncapped, with fewer patches
    P = DETAIL["per_cve"]
    assert {r["cve_id"] for r in P if r["flagged"]["kev_only_uncapped"]} == {r["cve_id"] for r in P if r["flagged"]["model_kev_uncapped"]}
    assert nat["patches"] < SAVED["natural_workload"]["model_kev"]["all"]["patches"]
    assert len(DETAIL["by_capacity"]["4"]["kev_only"]["caught"]) == 6
    md = (ROOT / "RESULTS.md").read_text()
    assert "### KEV check only (Phase 3b" in md and "computed AFTER the pre-registration" in md and "KEV check only*" in md


def test_impact_says_it_plainly():
    assert "In September, every catch came after CISA listed the CVE, so this month cannot show the predictive AI\\'s early-warning value." in T
    assert "Likely exploited soon → patched before the list" in T and "Exploited now → patched fast" in T   # Phase 3d layers
    assert "descriptive, computed after pre-registration" in T and 'id="im-hist"' in T


def test_history_snapshot_cites_its_sources():
    assert H["test_period"] == {"from": "2025-01-01", "to": "2026-08-20", "cves": 102561, "exploited": 294, "label_days": 90}
    for k in ("recall", "own", "same_recall", "nyk", "by_year", "curve", "deploy", "past"):
        assert H["sources"][k]["file"].startswith("p1_source/") and len(H["sources"][k]["sha256"]) == 64
    md = (ROOT / "RESULTS.md").read_text()
    for f in ("06_recall.csv", "06_own_capacity.csv", "07_same_recall.csv", "06_not_yet_in_kev.csv", "06_by_year.csv"):
        assert "p1_source/outputs/tables/" + f in md
    assert "Project 1" not in json.dumps({k: v for k, v in H.items() if k not in ("note", "sources")})


@pytest.mark.skipif(not (P1 / "outputs" / "tables" / "06_recall.csv").exists(), reason="p1_source not present")
def test_history_numbers_match_project_1_files():
    for k, s in H["sources"].items():                      # the snapshot was taken from exactly these files
        assert hashlib.sha256((ROOT / s["file"]).read_bytes()).hexdigest() == s["sha256"], k
    rows = lambda f: list(csv.DictReader((P1 / "outputs" / "tables" / f).open(encoding="utf-8-sig")))
    rec = {r["method"]: r for r in rows("06_recall.csv")}
    assert H["top_list"]["model"]["at_110"] == float(rec["gradient boosting (headline)"]["recall@110"])
    assert H["top_list"]["best_rule"]["at_110"] == float(rec["phrase, then CVSS (CNA)"]["recall@110"])
    own = {r["rule"]: r for r in rows("06_own_capacity.csv")}
    assert H["own_capacity"]["CVSS>=7 (CNA)"]["model_recall_same_k"] == float(own["CVSS>=7 (CNA)"]["headline recall % at same K"])
    assert round(H["top_list"]["model"]["at_110"], 1) == 33.7 and H["not_yet_in_kev"]["epss"]["value"] == 14.6


def test_predictive_ai_tab_is_native_and_uses_your_capacity():
    assert "<iframe" not in T and "Full research app" in T
    for sub in ("This morning\\'s ranking", "One vulnerability", "Track record on your vendors", "Proven on history"):
        assert sub.replace("\\'", "'") in T
    assert "T[cut.tiers[r.cve_id]][1]" in T                                   # tiers from Your capacity, live
    assert "not Your capacity: your Patch-now limit covers your declared systems only" in T  # the one view that cannot use it says why
    assert "Expected new CVEs per month" not in T and "Watch list: extra CVEs" not in T   # research-app sidebar inputs dropped


def test_storage_fallback_is_validated():
    assert "storage unavailable (e.g. inside the Artifact) or a damaged value: silently the 08:00 settings" in T


def test_history_text_is_written_by_the_page_and_checkbox_keeps_its_size():
    from analyst import console
    t = console.TEMPLATE.read_text()
    assert "esc(H.note)" not in t and "H.note" not in t           # the snapshot's internal note names Project 1
    assert ".find input{" not in t and ".find input[type=search]{" in t   # the search width must not stretch checkboxes
