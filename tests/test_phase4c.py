"""Phase 4c (2026-12-05): the 4b fix (Today's "Needs your decision" = the Decisions badge), the Impact dashboard
(impactModel on the real September replay), the EPSS crossover (from the predictive AI's own held-out curve), the
One-vulnerability picker over saved briefs, and the one-screen Proof page. Pure page functions run in node exactly as
shipped; the browser test runs the real page in headless Chrome. Real saved data, the agent was not run."""
import csv
import json
from pathlib import Path

import pytest

from analyst import console
from tests.test_browser import CHROME, STATE, _page
from tests.test_decisions_tab import js, node

ROOT = Path(__file__).resolve().parents[1]
T = console.TEMPLATE.read_text()
DET = json.loads((ROOT / "eval" / "impact_detail.json").read_text())
RES = json.loads((ROOT / "eval" / "impact_results.json").read_text())
HIST = json.loads((ROOT / "eval" / "p1_history.json").read_text())


def _impact_input(cap=4, hrs=16, rate=120):
    da, nw, row = DET["descriptive_approaches"], RES["natural_workload"], DET["by_capacity"][str(cap)]
    n = lambda w: {"patches": w["patches"], "caught": w["caught"], "positives": w["positives"]}
    r = lambda a: {"patches": row[a]["patches"], "caught": len(row[a]["caught"])}
    return {"perCve": DET["per_cve"], "hrs": hrs, "rate": rate,
            "nat": {"ours": n(da["kev_first_recheck"]["natural_workload"]["all"]), "cvss9": n(nw["rule_a"]["all"]),
                    "cvss7": n(nw["rule_b"]["all"]), "kevOnly": n(da["kev_only"]["natural_workload"]["all"])},
            "cap": {"c": cap, "rows": {"ours": r("kev_first_recheck"), "cvss9": r("rule_a"), "cvss7": r("rule_b"), "kevOnly": r("kev_only")}},
            "nyk": {"model": HIST["not_yet_in_kev"]["model"]["value"], "epss": HIST["not_yet_in_kev"]["epss"]["value"]}}


def test_needs_your_decision_tile_is_the_badge_count():
    assert "['Needs your decision', nDec," in T and "['Needs your decision', cdLeft," not in T
    assert "$('dec-cnt').textContent = nDec;" in T                                    # the same variable as the badge
    assert "const nDec = ITEMS.filter(i => !i.decision).length;" in T                 # every pending item, disagreements included
    assert '"CISO DECISION": ["CD", "Beyond today\'s interruptions"]' in T and '<h2 id="cd-h">Beyond today\'s interruptions</h2>' in T
    assert T.count("Needs your decision") == 1                                         # the name is used once: the tile
    assert '(r"\\bCISO DECISION\\b", "beyond today\'s interruptions")' in (ROOT / "analyst" / "console.py").read_text()


@node
def test_impact_kpis_on_the_september_replay():
    m = js("impactModel(DATA)", _impact_input())
    assert m["n8"] == 8 and m["caught"] == 8
    assert sorted(m["lags"]) == [1, 1, 1, 1, 1, 1, 3, 3] and m["lagMedian"] == 1 and m["beforeCisa"] == 0
    assert m["avoided"] == 39 - 17 == 22 and m["avoidedUsd"] == 22 * 16 * 120 == 42240
    assert "avoidedCap" not in m                                                      # 4c fix: capped plan vs uncapped rule removed
    assert m["vs7"] == {"ours": 8, "rule": 4} and m["headline"] == "fewer"
    assert round(m["ratio"], 2) == round(30.4 / 14.6, 2)
    assert js("impactModel(DATA).avoidedUsd", _impact_input(hrs=8, rate=100)) == 22 * 800    # dollars follow Your capacity
    assert js("[median([3,1,2]), median([4,1,3,2]), median([])]") == [2, 2.5, None]


@node
def test_crossover_with_epss_from_the_held_out_curve():
    x = js("crossover(DATA, 'model', 'epss')", HIST["curve"])
    assert x["from"] == 50 and x["to"] == 60 and round(x["k"], 1) == 57.9
    assert js("crossover([{k:1,a:1,b:2},{k:2,a:3,b:2},{k:3,a:1,b:2}], 'a', 'b')") is None    # must stay ahead to the end


def test_at_your_limit_is_like_for_like():
    """4c fix: at a limit of 4 our plan used 10 patches (6 exploited + 4 predicted); each rule is the replay with a limit
    of 10. The uncapped headline (17 vs 39) is unchanged."""
    by = DET["by_capacity"]
    ours = by["4"]["kev_first_recheck"]
    assert ours["patches"] == 10 and ours["predicted_patches"] == 4 and len(ours["caught"]) == 8
    m = {a: (by["10"][a]["patches"], len(by["10"][a]["caught"]), len(by["10"][a]["caught_excl_tuned"])) for a in ("rule_a", "rule_b", "kev_only")}
    assert m == {"rule_a": (8, 4, 2), "rule_b": (10, 2, 0), "kev_only": (4, 6, 4)}
    assert all(p <= 10 for p, _, _ in m.values())                                     # nobody gets more than our plan used
    k0 = by["0"]["kev_first_recheck"]                                                   # final fix: the KEV row = KEV check + re-check
    assert (k0["patches"], k0["predicted_patches"], len(k0["caught"]), len(k0["caught_excl_tuned"])) == (6, 0, 8, 5)
    assert "kevOnly: rowOf(by['0'], 'kev_first_recheck')" in T and "['kevOnly', 'KEV check + re-check (no predictions)']]" in T
    assert "kevOnly: by['0'] && by['0'].kev_first_recheck ?" in T and "kevOnly: n(DA.kev_only" not in T      # No limit view too
    assert "'KEV only'" not in T
    assert "The predictions\\' value is early warning before CISA lists a vulnerability; see Early warning, on history." in T
    assert "Before the re-check (the evaluated September designs): the KEV check alone caught" in T   # the old KEV-only figure stays in More details
    for gone in ("avoidedCap", "M.avoidedCap", "' fewer, ' + usd("):
        assert gone not in T, gone
    assert "matched = ours ? ours.patches : null, mr = matched == null ? null : by[String(Math.min(matched, maxC))]" in T
    assert "Same budget for all: our plan used " in T and "each other approach could use up to " in T
    m4 = js("impactModel(DATA)", _impact_input())
    assert (m4["avoided"], m4["vs7"]) == (22, {"ours": 8, "rule": 4})


def test_epss_lookahead_is_cited_not_guessed():
    assert "exploitation already under way" not in T
    assert "the first one available on or after publication, up to 7 days later, a lookahead that favours EPSS" in T and "docs/decision_log.md" in T
    log = ROOT / "p1_source" / "docs" / "decision_log.md"
    if log.exists():                                                                    # read only
        t = log.read_text()
        assert "EPSS = first available score ON OR AFTER the NVD publication date, searching up to 7 days later" in t
        assert "LOOKAHEAD FAVOURS EPSS" in t


def test_crossover_matches_the_project_1_file():
    f = ROOT / HIST["sources"]["curve"]["file"]
    if not f.exists():
        pytest.skip("p1_source not present")
    rows = {int(r["K per month"]): r for r in csv.DictReader(f.open(encoding="utf-8-sig"))}     # read only
    for k in (50, 60):
        m, e = float(rows[k]["gradient boosting (headline)"]), float(rows[k]["EPSS (first score, <=7 d after pub)"])
        assert (m < e) == (k == 50)
    assert all(float(r["gradient boosting (headline)"]) > float(r["EPSS (first score, <=7 d after pub)"]) for k, r in rows.items() if k >= 60)


@node
def test_one_vulnerability_scopes_and_typed_id():
    def b(i, rows): return {"brief_id": i, "rows": [{"cve_id": c, "percentile": p, "tier": "WATCH"} for c, p in rows]}
    briefs = [b("2026-09-28", [("CVE-A", 90), ("CVE-B", 50)]), b("2026-09-29", [("CVE-B", 70)]), b("2026-09-30", [("CVE-C", 60)]),
              b("2026-09-25", [("CVE-D", 99)]), b("2026-10-01", [("CVE-E", 99)])]
    ids = lambda s: [(x["r"]["cve_id"], x["brief_id"]) for x in js(f"paScopeRows(DATA, '2026-09-30', '{s}')", briefs)]
    assert ids("day") == [("CVE-C", "2026-09-30")]
    assert ids("week") == [("CVE-A", "2026-09-28"), ("CVE-B", "2026-09-29"), ("CVE-C", "2026-09-30")]   # Mon 28 Sep on; latest wins
    assert ids("month") == [("CVE-D", "2026-09-25"), ("CVE-A", "2026-09-28"), ("CVE-B", "2026-09-29"), ("CVE-C", "2026-09-30")]  # never after the shown brief
    assert js("paFind(DATA, '2026-09-30', ' cve-b ').brief_id", briefs) == "2026-09-29"
    assert js("paFind(DATA, '2026-09-30', 'CVE-E')", briefs) is None


def test_layout_dashboard_not_report():
    imp = T[T.index('<div role="tabpanel" id="panel-impact"'):T.index('<!-- ============================== PREDICTIVE AI')]
    main = imp[:imp.index('<details class="more" id="im-more">')]
    assert 'class="tag' not in main and "<ul" not in main and 'id="im-kpis"' in main and 'id="im-bars"' in main and 'id="im-time"' in main
    assert 'id="im-dl"' in main and "Download the full Impact report" in main
    more = imp[imp.index('id="im-more"'):]
    for k in ('id="im-caveats"', 'id="im-head"', 'id="im-meas"', 'id="br-cost"'):
        assert k in more
    for c in ("Design change after September:", "Two labels:", "No early warning in September:", "Insurance cost:", "2026 drift:"):
        assert c in T
    pa = T[T.index("function paHistBody"):T.index("function renderPA")]
    assert 'tag m">Measured' not in pa and "of the vulnerabilities later exploited, in its top 110 a month" in pa   # Phase 4e: plain names for every %
    assert "At the very top of the list, both catch the obvious, already-active ones" in pa and "straight-line interpolation" in pa
    assert 'name="pa-scope" value="week"' in T and 'id="pa-id"' in T and "is not in recent briefs" in T and "Ask Claude (copies a question)" in T
    proof = T[T.index('id="panel-evaluation"'):T.index("</main>")]
    assert 'id="pf-kpis"' in proof and 'id="pf-checks"' in proof and proof.index('id="pf-more"') < proof.index('id="ev-track"') < proof.index('id="ev-fail"')
    for s in ("Never sends email", "Never runs commands", "3 data sources only"):
        assert s in T
    assert "</body>" not in T.split('<script id="recut-js">', 1)[1].rsplit("</script>", 1)[0]


def test_evidence_carries_a_test_count(tmp_path, monkeypatch):
    t = console._test_summary()
    assert t["collected"] > 0 and isinstance(t["static"], bool)
    monkeypatch.setattr(console, "ROOT", tmp_path)                                       # fresh clone: no state/ (gitignored)
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_x.py").write_text("def test_a():\n    pass\ndef test_b():\n    pass\n")
    assert console._test_summary() == {"collected": 2, "static": True}
    assert console._test_summary(239) == {"collected": 239, "static": False, "unrun": True}      # Pages build: pytest's count, no claim
    (tmp_path / "state").mkdir()
    (tmp_path / "state" / "test_summary.json").write_text(json.dumps({"collected": 239, "passed": 239, "failed": 0, "finished_at": "x"}))
    assert console._test_summary(239)["passed"] == 239                                   # the last full run covered this suite
    assert console._test_summary(240) == {"collected": 240, "static": False, "unrun": True}      # stale summary: not claimed
    conf = (ROOT / "tests" / "conftest.py").read_text()
    assert "cfg.option.collectonly" in conf and "maxfail" in conf
    assert "collected_tests()" in (ROOT / "scripts" / "build_console.py").read_text()


@pytest.mark.skipif(not CHROME or not (STATE / "briefs").exists(), reason="needs Chrome and the September replay")
def test_today_tile_badge_impact_and_lookup_in_the_page(tmp_path):
    probe = ("showTab('today');await w();const tile=[...document.querySelectorAll('#figs a')].find(a=>a.textContent.includes('Needs your decision'));"
             "L.push(tile.querySelector('b').textContent+'|'+q('#dec-cnt').textContent+'|'+tile.getAttribute('href'));"
             "showTab('impact');await w(300);L.push(txt('#im-k1 .v')+'|'+txt('#im-k2 .v')+'|'+txt('#im-k3 .v'));L.push(document.querySelectorAll('#im-time g').length);"
             "L.push(txt('#im-bars'));q('input[name=im-scope][value=cap]').click();await w();L.push(txt('#im-bars'));"
             "showTab('explorer');q('#pa-t-card').click();await w();q('#pa-id').value='CVE-1999-0001';q('#pa-id').dispatchEvent(new Event('input'));await w();"
             "L.push(!!q('#pa-one button[data-ask]')&&txt('#pa-one').includes('is not in recent briefs'));"
             "showTab('proof');await w();L.push(document.querySelectorAll('#pf-kpis .tile').length+'|'+document.querySelectorAll('#pf-checks li').length);")
    log = _page(tmp_path, "", probe)
    assert not [x for x in log if str(x).startswith(("PAGE ERROR", "ERR"))], log
    tile, kpis, rows, bars0, bars, notfound, proof = log
    n, badge, href = tile.split("|")
    assert n == badge and href == "#decisions"
    assert kpis.startswith("8of 8|1day|$") and rows == 8 and notfound is True and proof == "4|5"
    # Phase 4e: one dot chart (x = patches, y = caught of 8), each dot labelled with both numbers
    for s in ("Our plan10 patches · 8 caught", "CVSS 9+ rule8 patches · 4 caught", "CVSS 7+ rule10 patches · 2 caught", "KEV check + re-check (no predictions)6 patches · 8 caught", "Top left is best"):
        assert s in bars, s
    for s in ("Our plan17 patches · 8 caught", "CVSS 9+ rule10 patches · 4 caught", "CVSS 7+ rule39 patches · 4 caught", "KEV check + re-check (no predictions)6 patches · 8 caught"):
        assert s in bars0, s
    assert "early warning" in bars0 and "early warning" in bars                      # Phase 4d: the line under the chart in both views
    assert "KEV only" not in bars0 and "KEV only" not in bars
    assert "The predictions' value is early warning before CISA lists a vulnerability; see Early warning, on history." in bars
    assert "Same budget for all: our plan used 10 patches at your 4 a month (6 exploited + 4 predicted)" in bars
