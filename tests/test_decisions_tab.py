"""Decisions tab (2026-12-06): the KEV rule, the compiled email (only decided items), mailto / .eml generation, the
tickets CSV, and the server side of the new decision kinds (risk acceptance, audit entries). The page's pure
functions are run in node, exactly as shipped in console/template.html."""
import csv
import email
import email.policy
import io
import json
import re
import shutil
import subprocess
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

import pandas as pd
import pytest

from analyst import console, decisions, profile

ROOT = Path(__file__).resolve().parents[1]
SEPT = ROOT / "eval" / "runs" / "sept" / "seq1" / "state"
JS = re.search(r'<script id="recut-js">([\s\S]*?)</script>', console.TEMPLATE.read_text()).group(1)
node = pytest.mark.skipif(not shutil.which("node"), reason="node not installed")
TEAM = [{"name": "Morgan Reyes", "team": "Security", "email": "ciso@example.org", "role": "ciso"},
        {"name": "Priya N", "team": "Infrastructure", "email": "infrastructure@example.org", "role": "analyst"},
        {"name": "Tomas O", "team": "Network", "email": "network@example.org", "role": "analyst"},
        {"name": "Jordan L", "team": "Endpoint", "email": "endpoint@example.org", "role": "analyst"}]


def js(expr: str, data=None):
    prog = JS + "\nconst DATA = JSON.parse(require('fs').readFileSync(0, 'utf8'));\nconsole.log(JSON.stringify((() => " + expr + ")()));"
    out = subprocess.run(["node", "-e", prog], input=json.dumps(data), capture_output=True, text=True)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


ITEMS = [
    {"key": "2026-09-09__patch__A01", "kind": "patch", "label": "Emergency patch P1: FortiOS (A01)", "team": "Network",
     "decision": "approved", "due": "2026-09-16", "ticket_id": "T-2026-09-09-01", "cves": ["CVE-2026-84393"]},
    {"key": "2026-09-09__patch__A04", "kind": "patch", "label": "Exploited, patch by 2026-09-22: Windows Server (A04), patch P2",
     "team": "Infrastructure", "decision": "rejected", "reason": "Change freeze for the EHR upgrade", "expiry": "2026-09-20",
     "due": "2026-09-22", "cves": ["CVE-2026-81963", "CVE-2026-85880"]},
    {"key": "2026-09-09__patch__A05", "kind": "patch", "label": "Extra emergency patch P3: Exchange (A05)", "team": "Messaging",
     "due": "2026-09-16", "cves": ["CVE-2026-69355"]},                                                    # undecided
    {"key": "2026-09-09__disagreement__CVE-2026-1", "kind": "disagreement", "label": "CVE-2026-1 on Firefox", "team": "Endpoint",
     "decision": "agent", "detail": "Monitor instead of Watch"},
]


def compiled(items=ITEMS):
    return js("compileEmail({items: DATA.items, team: DATA.team, by: 'Morgan Reyes (CISO)', brief_id: '2026-09-09', company: 'Lakemont Valley Health'})",
              {"items": items, "team": TEAM})


@node
def test_email_contains_only_decided_items_grouped_by_team():
    e = compiled()
    assert e["decided"] == 3 and e["pending"] == ["Extra emergency patch P3: Exchange (A05)"]
    assert "Exchange" not in e["body"] and "CVE-2026-69355" not in e["body"]                 # pending: not in the email
    assert e["to"] == ["endpoint@example.org", "infrastructure@example.org", "network@example.org"]
    assert e["cc"] == ["ciso@example.org"] and e["missing"] == []
    body = e["body"]
    assert body.index("== Endpoint") < body.index("== Infrastructure") < body.index("== Network")
    assert "APPROVED: Emergency patch P1" in body and "Due: 2026-09-16 · Ticket: T-2026-09-09-01" in body
    assert "RISK ACCEPTED" in body and "Reason: Change freeze for the EHR upgrade" in body and "Accepted until: 2026-09-20" in body
    assert "SIDED WITH THE AI ANALYST: CVE-2026-1 on Firefox" in body and "CVE-2026-81963, CVE-2026-85880" in body
    assert "CVE-2026-81963" not in e["compact"]                                                # compact = no CVE lists


@node
def test_email_with_nothing_decided_and_team_without_contact():
    e = compiled([dict(ITEMS[2])])
    assert e["decided"] == 0 and e["to"] == [] and "== " not in e["body"]
    e = compiled([{**ITEMS[2], "decision": "approved"}])
    assert e["missing"] == ["Messaging"] and "(no contact on file)" in e["body"]


@node
def test_mailto_round_trips_and_falls_back_when_too_long():
    e = compiled()
    m = js("mailtoHref(DATA)", e)
    assert m["mode"] == "full" and len(m["href"]) <= 1800
    u = urlsplit(m["href"])
    assert u.scheme == "mailto" and unquote(u.path).split(",") == e["to"]
    q = parse_qs(u.query)
    assert q["cc"] == ["ciso@example.org"] and q["subject"] == [e["subject"]] and q["body"] == [e["body"]]
    big = [{**ITEMS[1], "cves": [f"CVE-2026-{10000 + i}" for i in range(300)]}]
    eb = compiled(big)
    m = js("mailtoHref(DATA)", eb)
    assert m["mode"] in ("compact", "note") and len(m["href"]) <= 1800
    assert parse_qs(urlsplit(m["href"]).query)["body"][0] in (eb["compact"], "The decision list is too long for a mail link. "
                                                              "Paste it from the CISO Console (Copy email text) or attach the .eml file.")


@node
def test_eml_is_a_valid_unsent_message():
    e = compiled()
    e["subject"] = "Patch decisions - Lakemont Vällëy - brief 2026-09-09"                     # non-ASCII header
    raw = js("emlText(DATA, new Date('2026-09-09T13:00:00Z'))", e)
    assert "\r\n\r\n" in raw and "\n" not in raw.replace("\r\n", "")                         # CRLF only
    msg = email.message_from_string(raw, policy=email.policy.default)
    assert msg["To"] == ", ".join(e["to"]) and msg["Cc"] == "ciso@example.org" and msg["X-Unsent"] == "1"
    assert str(msg["Subject"]) == e["subject"]
    assert msg.get_content().replace("\r\n", "\n").rstrip("\n") == e["body"]


@node
def test_tickets_csv_parses_and_blocks_formulas():
    rows = [{"Number": "T-2026-09-09-01", "Short description": "Patch, with comma", "Description": 'He said "now"\nline 2',
             "Priority": "1 - Critical", "Assignment group": "Network", "Due date": "2026-09-16", "CVE IDs": "CVE-2026-1 CVE-2026-2",
             "State": "Approved"},
            {"Number": "NEW-1", "Short description": "=HYPERLINK(\"http://evil\")", "State": "Pending CISO decision"}]
    out = js("ticketsCsv(DATA)", rows)
    parsed = list(csv.DictReader(io.StringIO(out, newline="")))
    cols = js("TICKET_COLUMNS")
    assert list(parsed[0].keys()) == cols and len(parsed) == 2
    assert parsed[0]["Short description"] == "Patch, with comma" and parsed[0]["Description"] == 'He said "now"\nline 2'
    assert parsed[1]["Short description"].startswith("'=")                                    # not a live formula


@node
def test_kev_plan_covered_within_over_and_already_decided():
    kev = [{"cve_id": "CVE-A", "asset_id": "A01", "asset": "FortiOS", "owner_team": "Network", "added": "2026-09-01", "due": "2026-09-20"},
           {"cve_id": "CVE-B", "asset_id": "A04", "asset": "Windows", "owner_team": "Infrastructure", "added": "2026-09-08", "due": "2026-09-22"},
           {"cve_id": "CVE-C", "asset_id": "A04", "asset": "Windows", "owner_team": "Infrastructure", "added": "2026-09-08", "due": "2026-09-21"},
           {"cve_id": "CVE-D", "asset_id": "A09", "asset": "Citrix", "owner_team": "Network", "added": "2026-09-05", "due": "2026-09-12"},
           {"cve_id": "CVE-E", "asset_id": "A12", "asset": "Chrome", "owner_team": "Endpoint", "added": "2026-09-05", "due": "2026-09-30"}]
    patches = [{"patch_id": "P1", "asset_id": "A01", "tier": "PATCH NOW"}, {"patch_id": "P2", "asset_id": "A04", "tier": "CISO DECISION"}]
    got = js("kevPlan(DATA.kev, DATA.patches, 2, c => c === 'CVE-E')", {"kev": kev, "patches": patches})
    by = {g["asset_id"]: g for g in got}
    assert set(by) == {"A01", "A04", "A09"}                                     # CVE-E decided in an earlier brief
    assert by["A01"]["status"] == "covered" and by["A01"]["patch_id"] == "P1"   # already in today's emergency plan
    assert by["A09"]["status"] == "within"                                      # earliest CISA due date takes the free slot
    assert by["A04"]["status"] == "over" and by["A04"]["patch_id"] == "P2" and by["A04"]["merged_tier"] == "CISO DECISION"
    assert by["A04"]["due"] == "2026-09-21" and by["A04"]["cves"] == ["CVE-B", "CVE-C"]


@node
@pytest.mark.skipif(not (SEPT / "briefs" / "2026-09-09.json").exists() or not (ROOT / "data" / "cache" / "kev").exists(),
                    reason="September replay state or KEV cache missing")
def test_kev_rule_on_9_sep_puts_windows_in_decisions_over_capacity():
    """The 9 Sep failure: the Windows patch held KEV-listed CVEs but was not flagged. With the KEV rule it is an
    'Exploited, patch by 2026-09-22' item, over capacity (the day's one emergency patch went to FortiOS)."""
    b = console.slim_brief(json.loads((SEPT / "briefs" / "2026-09-09.json").read_text()), json.loads((SEPT / "watchlist.json").read_text()))
    bud = b["capacity"]["budget"]
    got = js("(() => { const c = recut(DATA.rows, DATA.o); return kevPlan(DATA.kev, c.patches, c.limit, () => false); })()",
             {"rows": [{"cve_id": r["cve_id"], "asset_id": r["asset_id"], "emergency": r["emergency"], "tier": r["tier"]} for r in b["rows"]],
              "o": {"capacity": bud["capacity"], "used": bud["used_before"], "daysLeft": bud["business_days_left"], "cisoMax": 5},
              "kev": b["kev_on_assets"]})
    assert len(got) == 1
    w = got[0]
    assert w["asset_id"] == "A04" and w["status"] == "over" and w["due"] == "2026-09-22"
    assert sorted(w["cves"]) == ["CVE-2026-81963", "CVE-2026-85880"] and w["merged_tier"] == "CISO DECISION"


# ------------------------------------------------------------------ server side: recording the new decisions
def test_record_kev_and_risk_acceptance_and_skip_audit(monkeypatch, tmp_path):
    monkeypatch.setenv("ANALYST_STATE_DIR", str(tmp_path))
    prof = profile.load()
    as_of = pd.Timestamp("2026-09-10T12:00:00Z")
    ok = {"key": "2026-09-09__kev__A04", "kind": "kev", "decision": "approved", "decided_at": "2026-09-09T13:00:00Z",
          "asset_id": "A04", "cves": ["CVE-2026-81963"], "decided_by": "Morgan Reyes (CISO)<script>"}
    no_reason = {"key": "2026-09-09__patch__A05", "kind": "patch", "decision": "rejected", "decided_at": "2026-09-09T13:00:00Z",
                 "asset_id": "A05", "cves": []}
    bad_expiry = {**no_reason, "reason": "freeze", "expiry": "2026-09-09"}
    good = {**no_reason, "reason": "EHR change freeze", "expiry": "2026-10-09"}
    audit = {"key": "2026-09-09__audit__1", "kind": "audit", "at": "2026-09-09T13:00:00Z", "what": "x"}
    r = decisions.record([ok, no_reason, bad_expiry, audit], prof, as_of)
    assert r["recorded"] == ["2026-09-09__kev__A04"] and len(r["errors"]) == 2 and r["audit_entries_seen"] == 1
    assert "<" not in decisions.load()["2026-09-09__kev__A04"]["decided_by"]
    r = decisions.record([good], prof, as_of)
    rec = decisions.load()["2026-09-09__patch__A05"]
    assert r["recorded"] == ["2026-09-09__patch__A05"] and rec["reason"] == "EHR change freeze" and rec["expiry"] == "2026-10-09"


def test_team_file_is_fictional_valid_and_covers_every_owner_team():
    prof = profile.load()
    assert prof.team and all(m["email"].endswith("@example.org") for m in prof.team)
    assert {a["owner_team"] for a in prof.assets} <= {m["team"] for m in prof.team if m["role"] == "analyst"}
    assert [m["role"] for m in prof.team].count("ciso") == 1
    assert profile.team_errors([{"name": "x", "team": "y", "email": "not-an-email", "role": "boss"}]) == [
        "team.csv line 2: email is not a valid address", "team.csv line 2: role must be one of ('ciso', 'analyst')"]


def test_company_profile_tool_returns_owner_names_without_new_tools():
    from mcp_server import server
    out = server.company_profile()
    assert out["owner_contacts"]["Network"] and out["ciso"]
    assert "@" not in json.dumps(out["owner_contacts"])                                     # names only, no addresses


@node
def test_one_state_per_item_and_change_decision_transitions():
    """Fix 2026-12-06: Approve then Reject used to show "Approved" with the risk-acceptance form open."""
    r = js("""(() => {
      const U = {decision: null, changing: false, rejecting: false}, out = {};
      out.undecided = itemUi(U);
      const ap = transition(U, {type: 'set', value: 'approved'}); out.approved = ap; out.approvedUi = itemUi(ap);
      out.rejectAfterApprove = transition(ap, {type: 'reject'});           // the bug: must do nothing
      out.setAfterApprove = transition(ap, {type: 'set', value: 'rejected'});
      out.confirmAfterApprove = transition(ap, {type: 'confirm'});
      const ch = transition(ap, {type: 'change'}); out.changingUi = itemUi(ch);
      const rj = transition(ch, {type: 'reject'}); out.formUi = itemUi(rj);
      out.approveWhileForm = transition(rj, {type: 'set', value: 'approved'});
      out.confirmed = transition(rj, {type: 'confirm'}); out.confirmedUi = itemUi(out.confirmed);
      out.cancelChange = transition(ch, {type: 'cancel'});
      const f0 = transition(U, {type: 'reject'}); out.formFromUndecided = itemUi(f0);
      out.cancelForm = transition(f0, {type: 'cancel'});
      out.rejectedViaSet = transition(U, {type: 'set', value: 'rejected'});   // only through the form
      out.side = transition(U, {type: 'set', value: 'agent'});
      out.sideAgain = transition(out.side, {type: 'set', value: 'model'});
      return out; })()""")
    assert r["undecided"] == {"status": None, "decide": True, "form": False, "change": False, "cancel": False}
    assert r["approved"]["decision"] == "approved"
    assert r["approvedUi"] == {"status": "approved", "decide": False, "form": False, "change": True, "cancel": False}
    for k in ("rejectAfterApprove", "setAfterApprove", "confirmAfterApprove"):
        assert r[k] == r["approved"], k                                         # nothing happens
    assert r["changingUi"] == {"status": "approved", "decide": True, "form": False, "change": False, "cancel": True}
    assert r["formUi"]["form"] and not r["formUi"]["decide"] and not r["formUi"]["change"]
    assert r["approveWhileForm"]["rejecting"] is True                           # form open: approve does nothing
    assert r["confirmed"] == {"decision": "rejected", "changing": False, "rejecting": False}
    assert r["confirmedUi"]["change"] and not r["confirmedUi"]["form"] and not r["confirmedUi"]["decide"]
    assert r["cancelChange"] == {"decision": "approved", "changing": False, "rejecting": False}
    assert r["formFromUndecided"]["form"] and r["cancelForm"]["decision"] is None and not r["cancelForm"]["rejecting"]
    assert r["rejectedViaSet"]["decision"] is None
    assert r["side"]["decision"] == "agent" and r["sideAgain"]["decision"] == "agent"


def test_template_guards_every_decision_click_and_logs_changes():
    t = console.TEMPLATE.read_text()
    assert "transition(s0, a)" in t and "data-change=" in t
    assert "Changed decision (was: " in t                                          # audit log entry
    assert "let rejecting" not in t                                                # the old free-floating form flag


def test_email_paths_per_environment_and_declared_downloads():
    t = console.TEMPLATE.read_text()
    # Phase 4b: one email per owner team, each with Copy; no mail link inside the Artifact; download only where allowed
    assert "(IN_ARTIFACT ? '' : '<a class=\"btn\" href=\"' + esc(mailtoHref(e).href)" in t
    assert 'data-mail="\' + k + \'">Copy email</button>' in t and "((!IN_ARTIFACT || dl) ? '<button type=\"button\" data-eml=" in t
    assert "claude.use('downloads')" in t and "dl.save(" in t and "'.txt'" in t
    skill = (ROOT / "publish_run" / ".claude" / "skills" / "publish-console" / "SKILL.md").read_text()
    assert 'user: {}, downloads: true}' in skill
