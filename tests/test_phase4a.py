"""Phase 4a (2026-12-05): CISO-grade Capacity tab. strategyModel() (pure, in the page's recut-js block) gives ONE
recommendation per lens from the September 2026 replay (eval/impact_detail.json, kev_first_recheck) and quotes the
predictive AI's worldwide history curve (eval/p1_history.json) only as a worldwide, relative figure. Real saved data,
the agent was not run."""
import json
from pathlib import Path

import pytest

from analyst import console
from tests.test_decisions_tab import js, node

ROOT = Path(__file__).resolve().parents[1]
DET = json.loads((ROOT / "eval" / "impact_detail.json").read_text())
HIST = json.loads((ROOT / "eval" / "p1_history.json").read_text())
T = console.TEMPLATE.read_text()


def _input(**kw):
    rows = [{"patches": r["patches"], "predicted": r["predicted_patches"], "caught": len(r["caught"]), "caughtX": len(r["caught_excl_tuned"])}
            for r in (DET["by_capacity"][str(c)]["kev_first_recheck"] for c in range(DET["max_capacity"] + 1))]
    seen, fixes = set(), []
    for r in DET["per_cve"]:
        d = r["flagged"]["kev_first_recheck_capped"]
        if d and (r["asset_id"], d) not in seen:
            seen.add((r["asset_id"], d)); fixes.append({"asset_id": r["asset_id"], "date": d})
    o = {"rows": rows, "n8": len(DET["per_cve"]), "n8X": sum(not r["tuned_morning"] for r in DET["per_cve"]), "fixes": fixes,
         "curve": HIST["curve"], "cvesPerMonth": 5237.75, "cap": 4, "hrs": 16, "rate": 120, "teamH": 280, "plannedH": 210, "days": 7, "pct": 50, "lens": "cost",
         "floor": 2}
    o.update(kw)
    return o


@node
def test_cost_lens_same_protection_for_less():
    """Phase 4a fix: never below "Minimum interruptions to keep early warning on" (default 2, a policy choice)."""
    s = js("strategyModel(DATA)", _input(lens="cost"))
    assert s["rec"]["kind"] == "lower" and s["rec"]["to"] == 2                     # 8 of 8 (5 of 5 untuned) at 2 as at 4
    assert s["rec"]["saveUsd"] == (10 - 8) * 16 * 120 == 3840                      # 10 vs 8 interruptions in September
    assert s["rec"]["row"]["caught"] == s["cur"]["caught"] == 8 and s["rec"]["row"]["caughtX"] == s["cur"]["caughtX"] == 5
    s0 = js("strategyModel(DATA).rec", _input(lens="cost", floor=0))              # floor off: down to 0, 10 vs 6
    assert s0["to"] == 0 and s0["saveUsd"] == 7680
    assert js("strategyModel(DATA).rec", _input(lens="cost", cap=2)) | {"row": None} == {"kind": "keep", "to": 2, "why": "floor", "row": None}
    low = js("strategyModel(DATA).rec", _input(lens="cost", cap=1))               # below the floor: raise to it
    assert low["kind"] == "raise" and low["to"] == 2 and low["extraUsd"] == 1920
    assert "Lower interruptions to ' + r.to + ': same protection in September, save ' + usd(r.saveUsd) + ' a month' + (r.to > 0 ? ', early warning stays on.'" in T
    assert 'Minimum interruptions to keep early warning on' in T and "<legend>Policy choice</legend>" in T
    assert "High-risk patches done before the patch cycle" in T and "Urgent predictions fixed early" not in T and "urgent prediction" not in T


@node
def test_risk_lens_raises_to_where_more_buys_nothing():
    s = js("strategyModel(DATA)", _input(lens="risk"))
    assert s["rec"]["kind"] == "raise" and s["rec"]["to"] == 8 and s["rec"]["morePredicted"] == 4 and s["rec"]["extraUsd"] == 7680
    s8 = js("strategyModel(DATA)", _input(lens="risk", cap=8))                      # 9..18 add nothing; 19 adds one
    assert s8["rec"]["to"] == 19 and s8["rec"]["morePredicted"] == 1
    assert js("strategyModel(DATA).rec.kind", _input(lens="risk", cap=30)) == "keep"
    d = s["world"]["doubling"]                                                      # worldwide, relative: 110 -> 220 a month
    assert round(d["from"], 2) == 33.65 and round(d["points"], 1) == 8.6


@node
def test_target_lens_hours_and_worldwide_list():
    s = js("strategyModel(DATA)", _input(lens="target"))
    assert s["exploited"] == 6 and s["exploitedH"] == 96 and s["peak"] == 3          # busiest 7 days: 3 exploited fixes
    assert "catchMet" not in s["rec"] and s["rec"]["needH"] == 160          # Phase 4e: the worldwide catch is information only and s["rec"]["freeH"] == 70 and s["rec"]["shortH"] == 90
    assert s["world"]["k"] == 325 and abs(s["world"]["share"] - 325 / 5237.75) < 1e-9
    ok = js("strategyModel(DATA).rec", _input(lens="target", teamH=560))
    assert ok["shortH"] == 0 and ok["kind"] == "keep"
    assert js("strategyModel(DATA).world.k", _input(lens="target", pct=80)) is None  # beyond the measured curve (73.1%)
    rows = _input()["rows"]
    for r in rows:
        r["caught"] = 3                                                            # invented: the catch no longer drives the lens
    assert js("strategyModel(DATA).rec.kind", _input(lens="target", rows=rows)) == "keep"


@node
def test_history_helpers():
    assert js("[histK(DATA, 50), histK(DATA, 12), histK(DATA, 99), Math.round(histAt(DATA, 110) * 100)]", HIST["curve"]) == [325, 10, None, 3365]
    assert js("[peakFixes([{date:'2026-09-01'},{date:'2026-09-07'},{date:'2026-09-08'}], 7), peakFixes([], 7)]") == [2, 0]


def test_history_is_never_turned_into_company_interruptions():
    assert "Not converted to your company:" in T and "never as a number of interruptions" in T
    s = T[T.index("function strategyModel"):T.index("function strategyModel") + 4000]
    assert "world" in s and "o.curve" in s and "rec = {kind: 'raise', to: c" in s     # recommendations come from o.rows only


def test_capacity_tab_layout():
    assert 'name="lens" value="cost"' in T and 'id="o-pct"' in T and 'id="o-days"' in T
    for tile in ("<div class=\"k\">Team</div>", "<div class=\"k\"><span>Monthly patch cycle</span>", "Interruptions your team can absorb</span>", "<div class=\"k\">Exploited deadline</div>"):
        assert tile in T
    assert "main{padding:18px max(3vw,16px) 40px;max-width:1600px}" in T and "[hidden]{display:none!important}" in T
