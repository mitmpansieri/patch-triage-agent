"""Phase 3a (2026-12-04): the console speaks to a CISO. Plain words, one capacity setting for every tab, decisions on
disagreements that move the CVE, the per-CVE table behind the Impact scorecard, the evidence card. Saved data only;
the agent is never run and the pre-registered comparison is unchanged."""
import json
import re
import sys
from pathlib import Path

import pytest

from analyst import console
from tests.test_decisions_tab import js, node

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "eval"))
import impact  # noqa: E402

T = console.TEMPLATE.read_text()
SAVED = json.loads((ROOT / "eval" / "impact_results.json").read_text())
DETAIL = json.loads((ROOT / "eval" / "impact_detail.json").read_text())
needs_briefs = pytest.mark.skipif(not (impact.STATE / "briefs").exists(), reason="September replay briefs not present")


def _visible(html: str) -> str:
    """the template without JS/CSS comments and without the data placeholder"""
    return re.sub(r"/\*[\s\S]*?\*/", "", html)


# ---------- 1. language ----------
def test_no_project_1_and_plain_tier_names():
    assert "Project 1" not in _visible(T)
    assert console.plain("vs Project 1's July 2026 reference month") == "vs our predictive AI's July 2026 reference month"
    assert console.plain("rests on the Project 1 model alone") == "rests on our predictive AI alone"
    assert '"PATCH NOW": ["PN", "Urgent"], "CISO DECISION": ["CD", "Beyond today\'s interruptions"]' in T
    assert '"NEXT CYCLE": ["NC", "Monthly patch cycle"], "WATCH": ["WA", "Watch"], "MONITOR": ["MO", "Monitor"]' in T
    assert "escalate: 'Patch now'" in T and "hold: 'Agrees'" in T and "'PATCH NOW': 'Patch now'" in T   # Phase 4b: an action, not 'a higher tier' and ">Escalate" not in T and "Keep the model" not in T
    for old in ("Move it up", "Keep watching", "Leave it where it is", "Side with the AI analyst</button>"):      # Phase 3c
        assert old not in T
    for k in ("cve: ['CVE'", "kev: ['CISA KEV'", "epss: ['EPSS'", "cvss: ['CVSS'"):           # glossary popovers
        assert k in T
    assert 'type="button">Your capacity</button>' in T and ">Policy<" not in T


def test_rules_renamed_labels_only():
    assert "rule_a: 'CVSS 9+ rule', rule_b: 'CVSS 7+ rule'" in T                                    # Phase 3c names
    assert not any(x in _visible(T) for x in ("Critical-only", "critical-only", "High-and-critical", "high-and-critical"))
    assert "the two rules most security teams use today" in T
    # definitions and saved results are untouched: the pre-registered names stay in the files
    assert SAVED["approaches"]["rule_a"] == "Rule A: CNA CVSS ≥ 9.0" and SAVED["approaches"]["rule_b"] == "Rule B: CNA CVSS ≥ 7.0"


def test_built_page_has_no_project_1_in_shown_brief_text():
    b = json.loads(sorted((impact.STATE / "briefs").glob("2026-09-*.json"))[0].read_text()) if (impact.STATE / "briefs").exists() else None
    if b is None:
        pytest.skip("September replay briefs not present")
    s = console.slim_brief(b)
    shown = json.dumps({k: s[k] for k in ("headlines", "safety_net_rule", "uncertainties", "what_changed", "disagreements", "rows", "safety_net")})
    assert "Project 1" not in shown


# ---------- 2. capacity is the single source of truth ----------
def test_capacity_drives_every_tab_and_can_be_copied():
    assert "No \"What-if\"" not in T and "What-if from the Policy tab" not in T
    assert "Notes written at 08:00 for ' + plural(bud.capacity, 'interruption') + ' a month" in T
    assert "'emergency_patches_per_month = ' + ctl.cap" in T and 'id="copy-settings"' in T and ">Copy settings line<" in T
    # render() cuts the plan from ctl (Your capacity) and the Impact tab reads the capped run at ctl.cap
    assert "capacity: ctl.cap, used: bud.used_before" in T and "Math.min(ctl.cap, max)" in T
    # the brief picker no longer resets Your capacity
    assert "$('brief').addEventListener('change', () => { bi = Number($('brief').value); shown = {WATCH: 25, MONITOR: 25}; render(); });" in T


# ---------- 3. per-CVE table (descriptive, reproducible, consistent with the pre-registered run) ----------
@needs_briefs
def test_impact_detail_reproduces_from_saved_briefs():
    assert json.loads(json.dumps(impact.detail())) == DETAIL


def test_impact_detail_agrees_with_preregistered_results():
    first = {p["cve_id"]: p["first_flag"] for p in SAVED["positives"]}
    assert [r["cve_id"] for r in DETAIL["per_cve"]] == [p["cve_id"] for p in SAVED["positives"]]
    for r in DETAIL["per_cve"]:
        for a in ("model", "agent", "model_kev", "rule_a", "rule_b"):
            assert r["flagged"][a + "_capped"] == first[r["cve_id"]][a + "_same"]
            assert r["flagged"][a + "_uncapped"] == first[r["cve_id"]][a + "_natural"]
        assert r["owner_team"] and r["asset"] and r["published"] <= r["first_brief"]
    c4 = DETAIL["by_capacity"]["4"]
    for a, v in SAVED["same_workload"].items():
        assert len(c4[a]["caught"]) == v["all"]["caught"] and len(c4[a]["caught_excl_tuned"]) == v["excl_tuned"]["caught"]
        assert c4[a]["patches"] == v["all"]["patches"]
    assert DETAIL["definitions_sha256"] == SAVED["definitions_sha256"]
    assert "### Per-CVE table" in (ROOT / "RESULTS.md").read_text()


def test_headline_claims_match_the_table():
    """The Impact headline only says what the per-CVE table shows."""
    P, nw = DETAIL["per_cve"], SAVED["natural_workload"]
    caught = lambda a: {r["cve_id"] for r in P if r["flagged"][a + "_uncapped"]}
    assert caught("model") == caught("rule_b") == caught("rule_a")                 # same protection
    assert (nw["model"]["all"]["patches"], nw["rule_b"]["all"]["patches"], nw["rule_a"]["all"]["patches"]) == (13, 39, 10)
    extra = caught("model_kev") - caught("model")
    assert extra and all(next(r for r in P if r["cve_id"] == c)["cna_cvss"] is None for c in extra)   # KEV check, no CVSS
    assert all(r["flagged"]["model_kev_uncapped"] >= r["cisa_listed"] for r in P if r["flagged"]["model_kev_uncapped"])  # reacts
    # Phase 3d: the 13-vs-39 line is a secondary line of the cost card, next to the KEV-only line
    assert "our predictive AI alone matched the CVSS 7+ rule (the same ' + m.caught + ') with ' + m.patches + ' patches instead of ' + rb.patches" in T
    assert "the KEV check alone caught ' + (kon ? kon.caught + ' of ' + kon.positives + ' with '" in T
    assert "The KEV check was added after the September evaluation" in T and "'Honest label')" in T   # Phase 4a: behind an info icon


def test_impact_cards_are_tagged_and_breach_cost_is_cited():
    for card in ("Security: risk reduced", "Cost of patching", "Reputation", "Cost of triage", "Avoided incident cost"):
        assert card in T
    assert "IBM, Cost of a Data Breach Report 2025" in T and "usd: 7420000" in T
    assert 'id="br-p" min="0" max="100" step="0.1" placeholder="your estimate"' in T          # the chance starts empty
    assert "we have no measured figure for it" in T


# ---------- 5. evidence & trust ----------
def test_evidence_blocks_reassure_and_methodology_is_collapsed():
    for h in ("What it gets right", "Limits we found, and what we did about them", "How it is protected"):
        assert "<h3>" + h + "</h3>" in T
    assert "Attack tests we planted ourselves: " in T and "We deliberately hid instructions" in T
    assert "Suspicious text in real data is tagged \"unverified\" and never followed." in T
    assert "like not grading a student on practice questions" in T
    # EPSS comes from FIRST, a non-profit: the page must not call all three sites "government"
    assert "3 government" not in T and "FIRST\\'s EPSS scores (a non-profit)" in T


# ---------- 6. decisions move the CVE ----------
ROWS = [{"cve_id": "C1", "asset_id": "A1", "emergency": True, "tier": "PATCH NOW"},
        {"cve_id": "C2", "asset_id": "A2", "emergency": True, "tier": "CISO DECISION"},
        {"cve_id": "C3", "asset_id": "A3", "emergency": False, "tier": "WATCH"},
        {"cve_id": "C4", "asset_id": "A4", "emergency": False, "tier": "MONITOR"}]
O = {"capacity": 4, "used": 0, "daysLeft": 4, "cisoMax": 5}                 # today's limit = 1


@node
def test_side_with_ai_analyst_demotion_frees_the_slot():
    r = js("(() => { const ov = {C1: 'NEXT CYCLE'}; const c = placeForced(recut(withOverrides(DATA.rows, ov), DATA.o), ov, {C1: 'A1'});"
           " return {tiers: c.tiers, counts: c.counts}; })()", {"rows": ROWS, "o": O})
    assert r["tiers"]["C1"] == "NEXT CYCLE" and r["tiers"]["C2"] == "PATCH NOW"     # the freed slot goes to the next one
    assert r["counts"]["PATCH NOW"] == 1 and r["counts"]["NEXT CYCLE"] == 1


@node
def test_side_with_ai_analyst_promotion_takes_a_slot_and_watch_moves():
    r = js("(() => { const ov = {C4: 'PATCH NOW', C3: 'MONITOR'}; const c = placeForced(recut(withOverrides(DATA.rows, ov), DATA.o), ov, {});"
           " return c.tiers; })()", {"rows": ROWS, "o": O})
    assert r["C4"] == "PATCH NOW" and r["C1"] == "CISO DECISION" and r["C3"] == "MONITOR"


@node
def test_no_overrides_changes_nothing():
    r = js("(() => { const a = recut(DATA.rows, DATA.o), b = placeForced(recut(withOverrides(DATA.rows, {}), DATA.o), {}, {}); return [a.tiers, b.tiers]; })()",
           {"rows": ROWS, "o": O})
    assert r[0] == r[1]


def test_decision_outcome_undo_and_evidence_card():
    assert "'Added to your Urgent list, ' : 'Kept in Urgent, ') + slots" in T and "' interruptions used this month'" in T
    assert 'data-undo="' in T and "async function undo(i)" in T
    for f in ("Known exploited (", "Why it is in ", "Affected system and owner", "What would change it", "Ask Claude for more (copies a question to paste into Claude Code)"):
        assert f in T
    assert "Evidence" in T and "data-ev=" in T


@node
def test_board_report_wording():
    data = {"month": "2026-09", "company": "Demo", "demo": True, "replay": True, "made": "2026-12-04",
            "briefs": [{"brief_id": "2026-09-09", "counts": {"new_cves": 5, "matched": 2}, "capacity": {"emergency_level": 1, "patch_now": 1}, "kev": []}],
            "decisions": [], "hours": 16, "rate": 120, "costPerBrief": 0.64}
    h = js("boardReport(DATA)", data)
    assert "Urgent recommended" in h and "At urgent level" in h and "Urgent patches recommended" not in h
