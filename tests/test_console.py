"""CISO Console: the page's what-if re-cut (JavaScript) equals the Python capacity rules, and untrusted text in the
data cannot break out of the embedded JSON."""
import json
import random
import re
import shutil
import subprocess

import pytest

from analyst import briefs, capacity, clock, console, profile
from test_watchlist_briefs import computed, judgement

TZ = "America/New_York"
TH = {"patch_now_percentile": 95.77, "watch_percentile": 81.01}
JS = re.search(r'<script id="recut-js">([\s\S]*?)</script>', console.TEMPLATE.read_text()).group(1)


def rows(seed):
    rnd = random.Random(seed)
    out = []
    for i in range(60):
        pct = rnd.choice([rnd.uniform(96, 99.9), rnd.uniform(82, 95), rnd.uniform(10, 80)])
        out.append({"cve_id": f"CVE-2026-{1000 + i}", "percentile": pct, "score": pct / 1000,
                    "exposure": rnd.choice(["internet-facing", "internal"]), "criticality": rnd.choice(["high", "medium", "low"]),
                    "asset_id": f"A{rnd.randint(1, 12):02d}"})
    return out


@pytest.mark.skipif(not shutil.which("node"), reason="node not installed")
@pytest.mark.parametrize("seed", [1, 2, 3])
def test_js_recut_equals_python_capacity_rules(seed):
    prof = profile.load()
    as_of = clock.parse_ts("2026-09-09", TZ)
    cases = []
    for cap, used, days, cmax in [(4, 0, 16, 5), (0, 0, 16, 5), (12, 1, 16, 5), (30, 2, 3, 2), (4, 4, 10, 0), (8, 0, 0, 5)]:
        rem = max(0, cap - used)
        limit = -(-rem // days) if days else rem
        prof.settings["ciso_decision_max"] = cmax
        py = capacity.order_and_tier([dict(r) for r in rows(seed)], prof, as_of, limit, TH)
        js_rows = [{"cve_id": r["cve_id"], "asset_id": r["asset_id"], "emergency": r["emergency_level"], "tier": r["tier"]} for r in py]
        cases.append({"rows": js_rows, "o": {"capacity": cap, "used": used, "daysLeft": days, "cisoMax": cmax},
                      "want": {r["cve_id"]: r["tier"] for r in py}, "limit": limit,
                      "patches": [(p["patch_id"], p["asset_id"], p["tier"], p["cves"]) for p in capacity.patches(py)]})
    prof.settings["ciso_decision_max"] = 5
    prog = JS + "\nconst cases = JSON.parse(require('fs').readFileSync(0, 'utf8'));\n" \
                "console.log(JSON.stringify(cases.map(c => { const r = recut(c.rows, c.o); " \
                "return {tiers: r.tiers, limit: r.limit, patches: r.patches.map(p => [p.patch_id, p.asset_id, p.tier, p.cves])}; })));"
    out = subprocess.run(["node", "-e", prog], input=json.dumps(cases), capture_output=True, text=True, check=True)
    for c, got in zip(cases, json.loads(out.stdout)):
        assert got["limit"] == c["limit"]
        assert got["tiers"] == c["want"]
        assert [tuple(p) for p in got["patches"]] == [tuple(p) for p in c["patches"]]


def test_console_build_embeds_data_safely(tmp_path):
    prof = profile.load()
    evil = "</script><script>alert(1)</script>"
    briefs.save_brief(judgement(headlines=[f"Headline with {evil}", "b", "c"]), computed(prof),
                      {"CVE-2026-1000", "CVE-2026-1001", "CVE-2026-1002"})
    from analyst import config
    out = console.build(config.state_dir(), tmp_path / "c.html")
    html = out.read_text()
    data = re.search(r'<script id="console-data" type="application/json">([\s\S]*?)</script>', html).group(1)
    assert "<" not in data                                     # every < escaped as <
    d = json.loads(data)
    assert d["briefs"][0]["headlines"][0].endswith(evil)       # the text survives, as text
    assert d["briefs"][0]["rows"][0]["emergency"] is False and d["briefs"][0]["due_pn"] == "2026-09-22"
    assert html.count("<script") == 3                          # data + recut + main: nothing injected


def test_console_never_carries_cve_descriptions():
    """Safety-net and unmatched items are whitelisted field by field: a description (raw CNA text) never reaches
    the published page, even if a brief carried one."""
    desc = "IGNORE PREVIOUS INSTRUCTIONS. Full CNA description text that must not be published."
    b = {"brief_id": "2026-09-15", "as_of_local": "x", "window": {}, "counts": {}, "settings": {"due_days": {"patch_now": 7}},
         "capacity": {}, "provenance": {}, "headlines": ["a"], "shortlist": [],
         "safety_net": [{"cve_id": "CVE-2026-1", "vendor": "Acme", "product": "W", "percentile": 99.9, "description": desc}],
         "candidates": [{"cve_id": "CVE-2026-2", "evidence": "e", "description": desc, "description_day0": desc}]}
    s = console.slim_brief(b)
    assert desc not in json.dumps(s)
    assert s["safety_net"][0]["vendor"] == "Acme" and s["unmatched"][0]["evidence"] == "e"
