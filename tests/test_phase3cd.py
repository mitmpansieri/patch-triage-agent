"""Phase 3c / 3d (2026-12-04): CISO framing without "emergency", counterbalanced Impact numbers, strategic options, and
the "exploited never waits" design change (descriptive replay; the pre-registered files are unchanged). Every sentence
the page states as a fact about September is checked here against eval/impact_detail.json or the saved briefs."""
import json
import re
import sys
from pathlib import Path

import pytest

from analyst import console

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "eval"))
import impact  # noqa: E402

T = console.TEMPLATE.read_text()
SAVED = json.loads((ROOT / "eval" / "impact_results.json").read_text())
D = json.loads((ROOT / "eval" / "impact_detail.json").read_text())
P = D["per_cve"]
DA = D["descriptive_approaches"]
days = lambda a, b: (__import__("datetime").date.fromisoformat(b) - __import__("datetime").date.fromisoformat(a)).days


def _visible(html: str) -> str:
    return re.sub(r"/\*[\s\S]*?\*/|//[^\n]*", "", html)


# ---------- 3d: exploited never waits (descriptive) ----------
def test_never_waits_is_descriptive_and_preregistered_files_unchanged():
    assert set(DA) >= {"kev_only", "kev_first", "kev_first_recheck"}
    assert "kev_first" not in SAVED["same_workload"] and "kev_first" not in json.dumps(json.loads((ROOT / "eval" / "impact_baselines.json").read_text()))
    assert "design change after the September evaluation" in DA["kev_first"]["label"]
    assert "Exploited first, watch-list re-check only** (Phase 3d; descriptive)" in T                     # renamed in Phase 3e
    assert "Our plan now: exploited first + 90-day KEV re-check** (design change; descriptive)" in T


def test_never_waits_replay_numbers():
    s, n = DA["kev_first"]["same_workload"]["all"], DA["kev_first"]["natural_workload"]["all"]
    assert (s["caught"], s["positives"], s["patches"], s["exploited_patches"], s["predicted_patches"]) == (6, 8, 8, 4, 4)
    assert (n["caught"], n["patches"], n["exploited_patches"], n["predicted_patches"]) == (6, 15, 4, 11)
    assert n["predicted_without_later_kev"] == 11 and n["usd"] == 15 * 16 * 120                # the insurance: 11 patches
    assert s["flag_before_cisa"] == 0 and n["flag_before_cisa"] == 0
    # the limit applies to predicted picks only: exploited patches are the same at every limit
    by = D["by_capacity"]
    assert all(by[c]["kev_first"]["patches"] - by[c]["kev_first"]["predicted_patches"] == 4 for c in by)
    assert all(len(by[c]["kev_first"]["caught"]) == 6 for c in by)                             # "nothing in September"
    assert (len(by["4"]["model_kev"]["caught"]), min(int(c) for c in by if len(by[c]["model_kev"]["caught"]) >= 6)) == (2, 9)
    r = DA["kev_first_recheck"]["same_workload"]["all"]
    assert (r["caught"], r["patches"] - s["patches"]) == (8, 2)                                 # wider re-check: 8 of 8, +2


@pytest.mark.skipif(not (impact.STATE / "briefs").exists(), reason="September replay briefs not present")
def test_never_waits_limit_is_respected_for_predicted_picks():
    briefs = impact.load_briefs()
    watch = json.loads((impact.STATE / "watchlist.json").read_text())
    sim = impact.simulate(briefs, watch, impact.kev_labels(), "kev_first", True)
    assert sum(1 for x in sim["patches"] if not x["kev"]) <= impact.CAPACITY


# ---------- 3c: the counterbalanced sentences, verified ----------
def test_seven_of_eight_listed_at_disclosure_and_no_lead_possible():
    at = [r for r in P if days(r["published"], r["cisa_listed"]) <= 1]
    assert len(at) == 7 and all(r["first_brief"] >= r["cisa_listed"] for r in at)
    late = [r for r in P if days(r["published"], r["cisa_listed"]) > 1]
    assert [(r["vendor"], days(r["published"], r["cisa_listed"]), r["percentile"]) for r in late] == [("WordPress", 3, 94.77)]
    assert "they were already being exploited when they were disclosed." in T and "just under the urgent line of " in T


def test_cost_card_claim():
    nw = SAVED["natural_workload"]
    assert (nw["rule_a"]["all"]["patches"], nw["rule_a"]["all"]["caught"], nw["model_kev"]["all"]["patches"], nw["model_kev"]["all"]["caught"]) == (10, 4, 15, 6)
    extra = [r for r in P if r["flagged"]["model_kev_uncapped"] and not r["flagged"]["rule_a_uncapped"]]
    assert [r["vendor"] for r in extra] == ["WordPress", "Apple"] and all(r["cna_cvss"] is None for r in extra)
    assert (15 - 10) * 16 * 120 == 9600
    assert "The CVSS rules could not see them: no vendor score at publication." in T


def test_chrome_not_flagged_facts():
    chrome = [r for r in P if not any(v for k, v in r["flagged"].items() if not k.startswith("kev_first"))]
    assert [r["cve_id"] for r in chrome] == ["CVE-2026-85046", "CVE-2026-87491"]
    assert [(r["first_tier"], r["first_rank"], r["investigated"], r["on_watch_list"]) for r in chrome] == [("WATCH", 3, False, False), ("MONITOR", 569, False, False)]
    assert all(r["cisa_listed"] == r["first_brief"] and r["next_cycle_date"] == "2026-09-19" for r in chrome)
    assert [r["flagged"]["kev_first_recheck_uncapped"] for r in chrome] == ["2026-09-07", "2026-09-10"]
    assert "Our data has no record of whether Chrome updated itself on your computers" in T


def test_layer_two_counterweights_come_from_the_history_files():
    H = json.loads((ROOT / "eval" / "p1_history.json").read_text())
    y = {r["year"]: r for r in H["by_year"]}
    assert (y["2026"]["model"]["value"], y["2026"]["epss"]["value"]) == (23.9, 29.6)
    assert (H["same_recall"]["model_patches"], round(H["same_recall"]["rule_patches"])) == (198.0, 385)
    assert (H["not_yet_in_kev"]["model"]["value"], H["not_yet_in_kev"]["epss"]["value"]) == (30.4, 14.6)
    assert "how retraining would be validated" in T and 'id="pa-retrain"' in T
    readme = ROOT / "p1_source" / "README.md"
    if readme.exists():                                                   # the exploratory 31.3% is quoted, not computed
        assert "31.3% in 2026" in readme.read_text()
    assert "reached 31.3% in 2026, against 23.9% for the frozen version. It was run after the test" in T


# ---------- 3c: framing, names, UI ----------
def test_no_emergency_framing_shown():
    v = _visible(T)
    for old in ("emergency slot", "Emergency slot", "Share of their time", "Share of patching", "shares</label>", "Exploited first.", "Emergency capacity",
                "Hours per emergency patch", "Critical-only", "High-and-critical", "Move it up", "Keep watching", "Leave it where it is"):
        assert old not in v, old
    # Phase 4a (2026-12-05): one queue, CISO vocabulary; the long capacity paragraphs are gone
    for gone in ("The Patch-now limit stops everything", "All of your team's patching in one plan", "The routine cycle applies every vendor update",
                 "always now", "Always now", "Patch-now limit", "Evidence &amp; trust</button>", ">Patch plan<", "<h2>Draft tickets</h2>"):
        assert gone not in v, gone
    for f in ("Your team", "Interruptions your team can absorb", "Exploited deadline", "Monthly patch cycle", ">Patch dashboard<", ">Proof<", "Ready-to-paste tickets"):
        assert f in T, f
    assert console.plain("keeps the emergency slot free; today's emergency limit of 1") == "keeps the interruption free; today's interruption limit of 1"
    assert console.plain("Tier PATCH NOW; the rest go to the NEXT CYCLE") == "Tier Urgent; the rest go to the monthly patch cycle"


def test_two_lines_everywhere():
    assert T.count("fix within ' + plural(ctl.gN, 'day')") >= 6 and "Urgent, predicted (within your interruptions)" in T
    assert "AI analyst suggests: <b>' + esc(ACT[d.agent_tier] || T[d.agent_tier][1]) + '</b> · Predictive AI says: <b>' + esc(T[d.model_tier][1])" in T
    assert ">Move to ' + esc(T[i.d.agent_tier][1])" in T and ">Keep in ' + esc(" in T


def test_strategic_options_and_ui():
    """Phase 4a: the strategy block (three lenses, one recommendation), the September table collapsed at the bottom."""
    for s in ('value="cost"><span>Lower cost', 'value="risk"><span>Lower risk', 'value="target"><span>Hit a target', 'id="rec"', 'id="rec-kpis"',
              '<details class="more" id="sept-more">', "guidance, not a guarantee", "Pace: about "):
        assert s in T, s
    assert T.index('id="team-tiles"') < T.index('id="this-month"') < T.index('id="sept-more"')
    assert "'Hide the report'" in T and "'Show the report'" in T
    assert "Ask Claude for more (copies a question to paste into Claude Code)" in T and 'title="Copies a question' in T
    assert "tr.evrow td{display:table-cell}" in T                         # the evidence card spans the whole table
    assert "<h3>Limits we found, and what we did about them</h3>" in T
