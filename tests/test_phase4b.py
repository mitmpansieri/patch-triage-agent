"""Phase 4b (2026-12-05): Today's plain lines, status row and ranking; Decisions (cards, one email per team, all checked
CVEs); the Patch dashboard's work-in-progress board; Company line. Pure page functions run in node exactly as shipped."""
import json
import re
from pathlib import Path

import pandas as pd

from analyst import console, decisions
from tests.test_decisions_tab import TEAM, js, node

ROOT = Path(__file__).resolve().parents[1]
T = console.TEMPLATE.read_text()


@node
def test_action_lines_are_plain_with_numbers_in_details():
    a = {"kind": "urgent", "asset": "Veeam Backup", "vendor": "Veeam", "team": "Infrastructure", "due": "2026-12-11",
         "cves": [{"cve_id": "CVE-1", "cvss": 9.8}, {"cve_id": "CVE-2", "cvss": 9.1}, {"cve_id": "CVE-3", "cvss": 9.0}],
         "vendorKev": {"kev_entries": 12, "ransomware_known": 3}}
    assert js("actionLine(DATA, '2026-12-04')", a) == ("Patch Veeam Backup by 11 Dec: Infrastructure team. Fixes 3 critical flaws; "
                                                       "attackers have used Veeam flaws in ransomware.")
    k = {"kind": "kev", "asset": "Citrix NetScaler ADC", "vendor": "Citrix", "team": "Network", "due": "2026-09-30", "kevCount": 2,
         "cves": [{"cve_id": "CVE-9", "cvss": 9.5}], "vendorKev": {"kev_entries": 20, "ransomware_known": 0}}
    assert js("actionLine(DATA, '2026-09-28')", k) == "Patch Citrix NetScaler ADC by 30 Sep: Network team. Attackers are already exploiting these flaws (CISA KEV)."
    d = {"kind": "decision", "asset": "Exchange", "team": "Messaging", "cves": [{"cve_id": "CVE-5", "cvss": 7.5}]}
    line = js("actionLine(DATA, '2026-09-28')", d)
    assert line == "Decide on Exchange: Messaging team. Urgent level, beyond today's interruptions. Fixes a high-severity flaw."
    for s in (a, k, d):                                                     # no IDs, percentiles or CVSS in the line itself
        assert not re.search(r"CVE-|percentile|CVSS", js("actionLine(DATA, '2026-09-28')", s))


@node
def test_one_email_per_team_each_sees_only_its_items():
    items = [{"key": "k1", "kind": "patch", "label": "Urgent P1: Citrix (A02)", "team": "Network", "decision": "approved", "cves": ["CVE-A"]},
             {"key": "k2", "kind": "patch", "label": "Urgent P2: RHEL (A28)", "team": "Infrastructure", "decision": "rejected", "reason": "freeze", "expiry": "2026-10-10", "cves": ["CVE-B"]},
             {"key": "k3", "kind": "patch", "label": "Urgent P3: Chrome (A14)", "team": "Endpoint", "cves": ["CVE-C"]}]       # pending: no email
    es = js("teamEmails({items: DATA.items, team: DATA.team, by: 'Morgan Reyes (CISO)', brief_id: '2026-09-28', company: 'Lakemont'})", {"items": items, "team": TEAM})
    assert [e["team"] for e in es] == ["Infrastructure", "Network"]
    net = es[1]
    assert net["to"] == ["network@example.org"] and net["cc"] == ["ciso@example.org"] and net["decided"] == 1
    assert "Citrix" in net["body"] and "RHEL" not in net["body"] and "Chrome" not in net["body"]
    assert net["subject"] == "Patch decisions for Network - Lakemont - brief 2026-09-28 (1 decided)"
    assert "RHEL" in es[0]["body"] and "Citrix" not in es[0]["body"]


@node
def test_work_in_progress_cards():
    decs = [{"key": "2026-09-09__patch__A01", "kind": "patch", "decision": "approved", "label": "Urgent P1: FortiOS (A01)", "owner_team": "Network",
             "due": "2026-09-16", "cves": ["CVE-X"], "brief_id": "2026-09-09"},
            {"key": "2026-09-09__kev__A04", "kind": "kev", "section": "KEV", "decision": "approved", "label": "Exploited, patch by 2026-09-22: Windows (A04)",
             "cves": ["CVE-K"], "brief_id": "2026-09-09"},
            {"key": "2026-09-10__patch__A05", "kind": "patch", "decision": "approved", "label": "Urgent P1: Exchange (A05)", "cves": ["CVE-Y"], "brief_id": "2026-09-10"},
            {"key": "2026-09-09__patch__A06", "kind": "patch", "decision": "rejected", "cves": ["CVE-Z"], "brief_id": "2026-09-09"},          # not a card
            {"key": "a", "kind": "audit", "brief_id": "2026-09-09"}]
    flow = {"2026-09-09__patch__A01": {"col": "prog"}, "2026-09-10__patch__A05": {"col": "nonsense"}}
    cs = js("wipCards(DATA.decs, DATA.flow, new Set(['CVE-X']), '2026-09-12')", {"decs": decs, "flow": flow})
    by = {c["key"]: c for c in cs}
    assert set(by) == {"2026-09-09__patch__A01", "2026-09-09__kev__A04", "2026-09-10__patch__A05"}
    assert by["2026-09-09__patch__A01"]["urgent"] and by["2026-09-09__patch__A01"]["why"] == "recheck" and by["2026-09-09__patch__A01"]["col"] == "prog"
    assert by["2026-09-09__kev__A04"]["why"] == "exploited" and by["2026-09-09__kev__A04"]["col"] == "send"
    assert not by["2026-09-10__patch__A05"]["urgent"] and by["2026-09-10__patch__A05"]["col"] == "send"      # unknown column: To send
    assert len(js("wipCards(DATA.decs, {}, new Set(), '2026-09-09')", {"decs": decs})) == 2                   # nothing after the shown brief
    assert js("WIP_COLS.map(c => c[1])") == ["To send", "Sent to team", "In progress", "Done", "Blocked"]


def test_record_decisions_skips_card_moves(monkeypatch, tmp_path):
    monkeypatch.setattr(decisions, "_path", lambda: tmp_path / "decisions.json")
    r = decisions.record([{"key": "flow__2026-09-09__patch__A01", "kind": "workflow", "item": "2026-09-09__patch__A01", "col": "done"}], None, pd.Timestamp("2026-09-12"))
    assert r["errors"] == [] and r["recorded"] == [] and r["audit_entries_seen"] == 0


def test_vendor_history_comes_from_the_catalog_before_the_brief():
    html = (ROOT / "docs" / "index.html").read_text()
    D = json.loads(re.search(r'<script id="console-data" type="application/json">(.*?)</script>', html, re.S).group(1))
    b = next(x for x in D["briefs"] if x["brief_id"] == "2026-09-28")
    vk = b["vendor_kev"]
    assert "A02" in vk and vk["A02"]["vendor"] and vk["A02"]["ransomware_known"] >= 1     # Citrix NetScaler (exploited that morning)
    assert "_vendor_kev" in (ROOT / "analyst" / "console.py").read_text() and "kev_mod.vendor_history(" in (ROOT / "analyst" / "console.py").read_text()


def test_layout_and_wording():
    for s in ("['Exploited', nExpCves,", "['Urgent today', todayUse,", "['Needs your decision', nDec,", "['Monthly patch cycle next',", "['Watching', waN,",
              "<h2>This morning's ranking</h2>", "$('t-rank').innerHTML = paTable(paRows().slice(0, 10), 'rank');", "<h2>What to do today <span id=\"acts-i\"></span></h2>",
              '<h2 class="big">Triage board</h2>', '<section id="wip-sec"><h2>Work in progress</h2>', "The page cannot see real patch status",
              "Every decision is recorded with time and reason.", "Paste into Jira or ServiceNow", "Your asset list is what the AI analyst watches: keep it current.",
              '<h3>Track record behind each recommendation</h3>', '<span class="badge">In depth</span>', "the lead vulnerability of every Urgent and beyond-today patch"):
        assert s in T, s
    for gone in ('id="tr-kev"', 'id="tr-pn"', 'id="tr-dis"', 'id="br-print"', "cannot print", "Draft tickets", "Suggests a higher tier"):
        assert gone not in T, gone
    # the in-depth tooltip says what the skill says (step 5), not a guess
    skill = (ROOT / ".claude" / "skills" / "morning-brief" / "SKILL.md").read_text()
    assert "Investigate the top ~15 CVEs: the lead CVEs of every PATCH NOW and CISO DECISION patch" in skill and "about 15 a morning" in T
