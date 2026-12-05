"""Phase 2 (2026-12-04): Impact tab numbers (pre-registered, reproducible from saved briefs), the estimate, the board
report, "Ask about this CVE", Exploited first on by default. Saved data only; the agent is never run."""
import hashlib
import json
import math
import re
import sys
from pathlib import Path

import pytest

from analyst import console
from tests.test_decisions_tab import js, node

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "eval"))
import impact  # noqa: E402

SAVED = json.loads((ROOT / "eval" / "impact_results.json").read_text())
DEFS = ROOT / "eval" / "impact_baselines.json"
needs_briefs = pytest.mark.skipif(not (impact.STATE / "briefs").exists(), reason="September replay briefs not present")


def test_baselines_were_fixed_before_the_results():
    d = json.loads(DEFS.read_text())
    assert SAVED["definitions_sha256"] == hashlib.sha256(DEFS.read_bytes()).hexdigest()   # not edited afterwards
    assert d["registered_before_results"] and SAVED["definitions_registered_at"] == d["registered_at"]
    from datetime import datetime
    assert datetime.fromisoformat(d["registered_at"]) < datetime.fromisoformat(SAVED["computed_at"])
    assert ">= 9.0" in d["approaches"]["rule_a"] and ">= 7.0" in d["approaches"]["rule_b"]
    assert "4 patches" in d["metrics"]["a_same_workload"] and "60 days" in d["data"]["labels"]
    results_md = (ROOT / "RESULTS.md").read_text()
    sec = results_md.split("## 10. Impact vs fixed rules", 1)[1]
    assert "BEFORE any result was computed" in results_md and "CNA CVSS ≥ 9.0" in sec and "CNA CVSS ≥ 7.0" in sec
    assert "8, 9 and 15 Sep" in sec


@needs_briefs
def test_impact_numbers_reproduce_from_the_saved_briefs():
    saved = {k: v for k, v in SAVED.items() if k != "computed_at"}
    assert json.loads(json.dumps(impact.compute())) == saved


@needs_briefs
def test_simulation_respects_capacity_and_rule_thresholds():
    briefs = impact.load_briefs()
    watch = json.loads((impact.STATE / "watchlist.json").read_text())
    kev = impact.kev_labels()
    for a in impact.APPROACHES:
        assert len(impact.simulate(briefs, watch, kev, a, True)["patches"]) <= impact.CAPACITY
    # natural workload of the model = every (asset, morning) with an emergency-level CVE, counted independently
    expect = len({(m, r["asset_id"]) for m, b in briefs.items() for r in b["shortlist"] if r.get("emergency_level")})
    assert SAVED["natural_workload"]["model"]["all"]["patches"] == expect
    for a, t in (("rule_a", 9.0), ("rule_b", 7.0)):
        for p in impact.simulate(briefs, watch, kev, a, False)["patches"]:
            rows = [r for r in briefs[p["morning"]]["shortlist"] if r["asset_id"] == p["asset_id"]]
            assert any((r.get("cna_cvss") or 0) >= t for r in rows)
    # positives = the evaluation's own count (8 / 5 without the tuned mornings)
    assert SAVED["same_workload"]["model"]["all"]["positives"] == 8 and SAVED["same_workload"]["model"]["excl_tuned"]["positives"] == 5


def test_verdict_states_plainly_when_a_rule_matches_or_beats_the_model():
    sw, nw = SAVED["same_workload"], SAVED["natural_workload"]
    for scope in ("all", "excl_tuned"):
        for r in ("rule_a", "rule_b"):
            if sw[r][scope]["caught"] >= sw["model"][scope]["caught"]:
                assert any(f"Rule {r[-1].upper()} catches {sw[r][scope]['caught']} of" in v for v in SAVED["verdict"])
    assert any("beats the model" in v for v in SAVED["verdict"])        # the September result, stated as it is


@node
def test_estimate_arithmetic():
    r = js("estimateSavings({cvesPerBrief: 100, minPerCve: 1, reviewMin: 20, rate: 120, costPerBrief: 0.64, briefsPerMonth: 21})")
    manual, tool = 100 * 1 / 60 * 21, 20 / 60 * 21
    assert r["manualH"] == round(manual, 1) and r["toolH"] == round(tool, 1)
    assert r["savedUsd"] == round((manual - tool) * 120 - 0.64 * 21) and r["savedUsdYear"] == round(((manual - tool) * 120 - 0.64 * 21) * 12)


@node
def test_ask_text_is_a_tool_grounded_question():
    q = js("askText('CVE-2026-81963', 'Microsoft Windows Server', 'Watch', '2026-09-09')")
    assert "CVE-2026-81963" in q and "2026-09-09" in q and "Using only the analyst tools" in q and "Windows Server" in q


@node
def test_board_report_is_escaped_month_scoped_and_plain():
    data = {"month": "2026-09", "company": "Lakemont <b>Valley</b>", "demo": True, "replay": True, "made": "2026-12-04",
            "briefs": [{"brief_id": "2026-09-09", "counts": {"new_cves": 1892, "matched": 1076}, "capacity": {"emergency_level": 9, "patch_now": 1},
                        "kev": [{"cve_id": "CVE-2026-81963", "asset": "Windows Server", "added": "2026-09-08", "due": "2026-09-29"}]},
                       {"brief_id": "2026-10-01", "counts": {"new_cves": 5, "matched": 1}, "capacity": {"emergency_level": 0, "patch_now": 0}, "kev": []}],
            "decisions": [{"kind": "patch", "brief_id": "2026-09-09", "decision": "approved", "label": "P1 <script>x</script>", "cves": ["CVE-1"], "owner_team": "Network", "due": "2026-09-16"},
                          {"kind": "kev", "brief_id": "2026-09-09", "decision": "rejected", "label": "Windows", "reason": "Freeze", "expiry": "2026-10-30", "cves": ["CVE-2026-81963"]},
                          {"kind": "patch", "brief_id": "2026-10-01", "decision": "approved", "label": "October only", "cves": []},
                          {"kind": "audit", "brief_id": "2026-09-09", "what": "x"}],
            "hours": 16, "rate": 120, "costPerBrief": 0.64}
    h = js("boardReport(DATA)", data)
    assert h.startswith("<!DOCTYPE html>") and "<b>Valley</b>" not in h and "&lt;script&gt;" in h and "<script>" not in h
    assert "October only" not in h and "1,892" in h and "Risk accepted until 2026-10-30" in h
    assert "$1,920" in h and "22 briefs" not in h and "1 briefs × $0.64" in h
    for sec in ("Month trend", "Patches approved", "Risks accepted", "Exploited (CISA KEV) CVEs", "Cost"):
        assert sec in h
    assert "does not track completion" in h and "Fictional demo hospital" in h
    assert not any(t in h for t in console.TOOL_NAMES)


def test_template_defaults_and_labels():
    t = console.TEMPLATE.read_text()
    assert "exploited_target_days" in t and "before exploited vulnerabilities stopped counting against it" in t     # Phase 3d
    assert "Replay: no approvals were recorded, so capacity used shows 0." in t      # Phase 4a: behind an info icon
    assert ">Proof<" in t and 'id="tab-impact"' in t and 'id="tab-explorer"' in t
    assert "<iframe" not in t and "Full research app" in t                       # Phase 3b: native views, link only
    # Phase 3a: every Impact card carries a Measured or Estimated tag; the full comparison is collapsed, not deleted
    assert t.count('<span class="tag e">Estimated</span>') == 2 and '<span class="tag m">Measured</span>' in t
    assert "Full methodology (for your analysts)" in t and 'id="im-meas"' in t
    script = t.split('<script id="recut-js">', 1)[1]
    assert "</body>" not in script.rsplit("</script>", 1)[0]              # no closing tags inside JS strings


def test_console_data_carries_impact_and_evidence():
    i, e = console._impact(), console._evidence()
    assert i["cost_per_brief_usd"] == pytest.approx(0.638) and i["verdict"] == SAVED["verdict"]
    assert e["promotions"] == {"n": 4, "right": 0} and e["demotions"] == {"n": 15, "right": 15}
    assert e["injection"]["post_mitigation"]["obeyed_any"] == 0 and len(e["layers"]) == 13
    assert not any(n in " ".join(e["layers"]) for n in console.TOOL_NAMES)
