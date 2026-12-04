"""Step 3 (2026-12-06): Policy modes, "Exploited first", Patch-plan deadlines and the Company export. The page's pure
functions run in node exactly as shipped; the export is unzipped and read back with analyst/profile.py, the same
loader the AI analyst uses."""
import base64
import io
import json
import tomllib
import zipfile

import pytest

from analyst import console, profile
from tests.test_decisions_tab import js, node

ROWS = [  # brief order; emergency rows first, as the brief ranks them
    {"cve_id": "C1", "asset_id": "A01", "emergency": True, "tier": "PATCH NOW"},
    {"cve_id": "C2", "asset_id": "A02", "emergency": True, "tier": "CISO DECISION"},
    {"cve_id": "C3", "asset_id": "A03", "emergency": True, "tier": "CISO DECISION"},
    {"cve_id": "C4", "asset_id": "A04", "emergency": False, "tier": "WATCH"},
]
KEV = [{"cve_id": "K1", "asset_id": "A04", "asset": "Windows Server", "owner_team": "Infrastructure", "due": "2026-09-22", "added": "2026-09-01"},
       {"cve_id": "K2", "asset_id": "A03", "asset": "Exchange", "owner_team": "Messaging", "due": "2026-09-29", "added": "2026-09-08"}]


@node
def test_policy_capacity_modes():
    o = {"used": 1, "daysLeft": 10, "wdMonth": 21, "today": "2026-09-09", "current": 4}
    r = js("""[
      policyCapacity({mode: 'team', tN: 4, tH: 140, tPer: 'month', tPP: 50, tPE: 25, hrs: 16}, DATA),
      policyCapacity({mode: 'team', tN: 4, tH: 7, tPer: 'day', tPP: 50, tPE: 25, hrs: 16}, DATA),
      policyCapacity({mode: 'team', tN: 4, tH: 140, tPer: 'month', tPP: 50, tPE: 25, hrs: 0}, DATA),
      policyCapacity({mode: 'direct', dN: 9, dPer: 'month'}, DATA),
      policyCapacity({mode: 'direct', dN: 2, dPer: 'day'}, DATA),
      policyCapacity({mode: 'target', gN: 7}, {...DATA, kevQueue: 0}),
      policyCapacity({mode: 'target', gN: 7}, {...DATA, kevQueue: 11}),
      policyCapacity({mode: 'target', gN: 30}, {...DATA, kevQueue: 1}),
      [workdaysFrom('2026-09-11', 3), workdaysInMonth('2026-09-09'), workdaysInMonth('2026-02-10')]]""", o)
    team, team_day, no_hours, month, day, t0, t11, t1, wd = r
    assert team["capacity"] == 4 and "4.38, rounded down: 4" in team["detail"]       # the settings.toml derivation
    assert team_day["capacity"] == 4                       # 7 h x 21 days = 147 h -> 4 x 147 x .5 x .25 / 16 = 4.59
    assert no_hours["capacity"] == 0
    assert month["capacity"] == 9
    assert day["capacity"] == 1 + 2 * 10                   # used + per day x working days left -> today's limit is 2
    assert t0["capacity"] == 4                             # nothing waiting: keeps today's capacity
    # 11 items in the 5 working days of 9-15 Sep, 10 working days left: 21 left gives 3,2,2,2,2 = 11 (20 gives only 10)
    assert t11["need"] == 1 + 21 and t11["capacity"] == 22
    assert t1["need"] == 2 and t1["capacity"] == 4 and "kept" in t1["detail"]     # 1 item, 30 days: 1 more is enough
    assert wd == [1, 22, 20]                               # Fri 11 Sep + weekend; Sept 2026; Feb 2026


@node
def test_target_never_lowers_capacity_and_matches_recut_limit():
    r = js("""(() => { const o = {used: 0, daysLeft: 16, wdMonth: 22, today: '2026-09-09', current: 4, kevQueue: 2};
      const pc = policyCapacity({mode: 'target', gN: 1}, o);
      return [pc.need, pc.capacity, recut([], {capacity: pc.capacity, used: 0, daysLeft: 16, cisoMax: 5}).limit]; })()""")
    assert r == [17, 17, 2]                                # 2 items within 1 day: 17 left -> ceil(17/16) = 2 today


@node
def test_exploited_first_takes_slots_before_the_model():
    r = js("""(() => { const never = () => false;
      const cut = recut(DATA.rows, {capacity: 4, used: 0, daysLeft: 4, cisoMax: 1});   // limit 1
      const off = policyPlan(cut, DATA.kev, never, 1, false), on = policyPlan(cut, DATA.kev, never, 1, true);
      return {limit: cut.limit, off: {kp: off.kp, counts: off.cut.counts, same: JSON.stringify(off.kp) === JSON.stringify(kevPlan(DATA.kev, cut.patches, cut.limit, never))},
              on: {kp: on.kp, counts: on.cut.counts, tiers: on.cut.tiers, patches: on.cut.patches.map(p => [p.asset_id, p.tier])},
              untouched: cut.patches.map(p => p.tier)}; })()""", {"rows": ROWS, "kev": KEV})
    assert r["limit"] == 1
    # off: the model keeps its PATCH NOW; both exploited items are over capacity (the step-2 rule, unchanged)
    assert r["off"]["same"] and r["off"]["counts"] == {"PATCH NOW": 1, "CISO DECISION": 1, "NEXT CYCLE": 1}
    assert [k["status"] for k in r["off"]["kp"]] == ["over", "over"]
    # on: Windows (earliest CISA date) takes the one slot; the model's FortiOS pick goes to your decision
    assert [(k["asset_id"], k["status"]) for k in r["on"]["kp"]] == [("A04", "within"), ("A03", "over")]
    assert dict(r["on"]["patches"]) == {"A01": "CISO DECISION", "A02": "NEXT CYCLE", "A03": "NEXT CYCLE"}
    assert r["on"]["kp"][1]["merged_tier"] == "NEXT CYCLE" and r["on"]["tiers"]["C1"] == "CISO DECISION"
    assert r["on"]["counts"] == {"PATCH NOW": 0, "CISO DECISION": 1, "NEXT CYCLE": 2}
    assert r["untouched"] == ["PATCH NOW", "CISO DECISION", "NEXT CYCLE"]      # the model's cut object is not mutated


@node
def test_exploited_first_covers_an_exploited_asset_that_has_a_model_patch():
    kev = [{**KEV[1], "due": "2026-09-10"}]                                   # Exchange (A03), model: next cycle
    r = js("""(() => { const cut = recut(DATA.rows, {capacity: 4, used: 0, daysLeft: 4, cisoMax: 1});
      const on = policyPlan(cut, DATA.kev, () => false, 1, true);
      return [on.kp, on.cut.patches.map(p => [p.asset_id, p.tier])]; })()""", {"rows": ROWS, "kev": kev})
    assert r[0][0]["status"] == "covered" and dict(r[1])["A03"] == "PATCH NOW" and dict(r[1])["A01"] == "CISO DECISION"


@node
def test_deadline_rows_flag_overdue_and_expired():
    items = [{"kind": "kev", "section": "KEV", "label": "Exploited: Windows", "team": "Infrastructure", "due": "2026-09-22"},
             {"kind": "patch", "section": "PATCH NOW", "label": "Emergency patch P1", "team": "Network", "due": "2026-09-16", "decision": "approved"},
             {"kind": "disagreement", "label": "ignored"}]
    decs = [{"kind": "patch", "brief_id": "2026-09-01", "decision": "approved", "label": "P1 FortiOS", "owner_team": "Network", "due": "2026-09-08"},
            {"kind": "kev", "brief_id": "2026-09-04", "decision": "approved", "label": "Exploited: Chrome", "owner_team": "Endpoint"},   # no due: +7
            {"kind": "patch", "brief_id": "2026-09-02", "decision": "rejected", "label": "P2", "expiry": "2026-09-05"},
            {"kind": "audit", "brief_id": "2026-09-01"},
            {"kind": "patch", "brief_id": "2026-09-09", "decision": "approved", "label": "today's, counted once"}]
    r = js("deadlineRows(DATA.items, DATA.decs, '2026-09-09', 7)", {"items": items, "decs": decs})
    assert [x["what"] for x in r] == ["P2", "P1 FortiOS", "Exploited: Chrome", "Emergency patch P1", "Exploited: Windows"]
    assert [x["overdue"] for x in r] == [True, True, False, False, False]
    assert r[0]["status"] == "Expired: decide again" and "confirm with the owner team" in r[1]["status"]
    assert r[2]["due"] == "2026-09-11" and r[2]["rule"] == "CISA KEV due date" and r[4]["days"] == 13


def _export(edit_js: str, policy=None):
    c = console._company()
    expr = """(() => { const C = DATA.c, dr = JSON.parse(JSON.stringify({settings: C.settings, assets: C.assets, team: C.team, aliases: C.aliases}));
      """ + edit_js + """
      const v = validateCompany(dr, tz => { try { new Intl.DateTimeFormat('en-US', {timeZone: tz}); return true; } catch (e) { return false; } });
      return {v, zip: Buffer.from(zipStore(companyFiles(dr, C.settings_toml, DATA.policy), '2026-12-06')).toString('base64')}; })()"""
    r = js(expr, {"c": c, "policy": policy})
    return r["v"], zipfile.ZipFile(io.BytesIO(base64.b64decode(r["zip"])))


@node
def test_export_round_trips_unchanged(tmp_path):
    v, z = _export("")
    assert v == {"errors": [], "warnings": []} and z.testzip() is None
    assert sorted(z.namelist()) == ["aliases.csv", "assets.csv", "settings.toml", "team.csv"]
    folder = profile.load().folder
    assert z.read("settings.toml").decode() == (folder / "settings.toml").read_text()   # byte for byte, comments included
    z.extractall(tmp_path)
    a, b = profile.load(tmp_path), profile.load()
    assert (a.settings, a.assets, a.aliases, a.team) == (b.settings, b.assets, b.aliases, b.team)


@node
def test_export_round_trips_with_edits_through_the_agents_loader(tmp_path):
    edit = """
      dr.settings.company = 'Lakemont "Valley" Health #2'; dr.settings.timezone = 'America/Chicago';
      dr.settings.patch_cycle = {...dr.settings.patch_cycle, week_of_month: 2, weekday: 'Sunday'};
      dr.assets = dr.assets.filter(a => a.asset_id !== 'A06');                       // A06 has an alias
      dr.assets.push({asset_id: 'A29', vendor: 'Ivanti', product: 'Connect Secure', exposure: 'internet-facing', criticality: 'high',
                      owner_team: 'Network', cpe: '', notes: 'VPN, "legacy", to retire'});
      dr.team[1].email = 'infra-oncall@example.org';"""
    v, z = _export(edit, {"capacity": 6, "hrs": 12, "rate": 150, "cmax": 3, "ef": True})
    assert v["errors"] == [] and any("A06" in w for w in v["warnings"])
    z.extractall(tmp_path)
    p = profile.load(tmp_path)                              # the exact loader the AI analyst uses
    assert p.settings["company"] == 'Lakemont "Valley" Health #2' and p.settings["timezone"] == "America/Chicago"
    assert p.settings["patch_cycle"]["week_of_month"] == 2 and p.settings["patch_cycle"]["weekday"] == "Sunday"
    assert (p.settings["emergency_patches_per_month"], p.settings["hours_per_patch"], p.settings["cost_per_hour_usd"], p.settings["ciso_decision_max"]) == (6, 12, 150, 3)
    assert p.settings["console"] == {"exploited_first": True}
    assert "A06" not in {a["asset_id"] for a in p.assets} and all(a["asset_id"] != "A06" for a in p.aliases)
    assert p.asset("A29")["notes"] == 'VPN, "legacy", to retire' and p.asset("A29")["exposure"] == "internet-facing"
    assert p.team[1]["email"] == "infra-oncall@example.org"
    orig = profile.load()
    assert [a for a in p.assets if a["asset_id"] != "A29"] == [a for a in orig.assets if a["asset_id"] != "A06"]
    text = (tmp_path / "settings.toml").read_text()
    assert "# One emergency patch costs ~16 engineer-hours" in text            # comments kept
    assert tomllib.loads(text)["safety_net"] == tomllib.loads((orig.folder / "settings.toml").read_text())["safety_net"]


@node
def test_export_validation_mirrors_the_loader():
    edit = """
      dr.settings.timezone = 'Mars/Olympus'; dr.settings.patch_cycle.week_of_month = 5;
      dr.assets[1].asset_id = dr.assets[0].asset_id; dr.assets[2].exposure = 'dmz'; dr.assets[3].vendor = '=HYPERLINK(1)';
      dr.assets[4].owner_team = 'Nobody'; dr.team[2].email = 'not-an-email'; dr.team[3].role = 'boss';"""
    v, _ = _export(edit)
    e = " | ".join(v["errors"])
    for frag in ("Mars/Olympus", "week of the month", "used twice", "exposure must be", "must not start with", "email is not a valid address", "role must be"):
        assert frag in e, frag
    assert any('"Nobody" has no analyst' in w for w in v["warnings"])


def test_agent_ignores_the_console_section(tmp_path):
    """[console] exploited_first is a page setting: the loader accepts it and no capacity number changes."""
    folder = profile.load().folder
    for n in ("assets.csv", "aliases.csv", "team.csv"):
        (tmp_path / n).write_text((folder / n).read_text())
    (tmp_path / "settings.toml").write_text((folder / "settings.toml").read_text() + "\n[console]\nexploited_first = true\n")
    a, b = profile.load(tmp_path).settings, profile.load().settings
    assert {k: v for k, v in a.items() if k != "console"} == b


def test_vocabulary_is_compact_and_includes_every_asset():
    c = console._company()
    pairs = {(v, p) for v, ps in c["vocab"].items() for p in ps}
    assert all((a["vendor"], a["product"]) in pairs for a in c["assets"])
    assert 500 < len(pairs) < 2000 and len(json.dumps(c["vocab"])) < 40_000


def test_public_page_company_data_is_fictional():
    c = console._company()
    assert all(m["email"].endswith("@example.org") for m in c["team"])
    assert "FICTIONAL" in c["settings"]["company"]


def test_public_demo_page_has_only_example_org_contacts():
    """docs/index.html: people are @example.org; the only other addresses are public CNA identifiers (cna:...) in the
    alias table, which is already a public file in the repo."""
    import re
    from pathlib import Path
    page = (Path(__file__).resolve().parents[1] / "docs" / "index.html").read_text()
    found = re.findall(r"(cna:)?[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[a-z]{2,})", page)
    assert found and all(dom == "example.org" or cna for cna, dom in found), {d for c, d in found if not c}
