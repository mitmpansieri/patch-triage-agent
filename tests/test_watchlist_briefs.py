import json

import pandas as pd
import pytest

from analyst import briefs, clock, profile, watchlist
from conftest import kev_entry

TZ = "America/New_York"


def t(d):
    return clock.parse_ts(d, TZ)


# ------------------------------------------------------------------ watch list
def test_watchlist_time_travel_and_kev_change(synthetic_cache):
    synthetic_cache.kev_feed([kev_entry("CVE-2026-0500", "2026-09-16")])
    synthetic_cache.epss_answer("2026-09-14", "CVE-2026-0500", {"epss": 0.01, "percentile": 0.5, "date": "2026-09-14"})
    synthetic_cache.epss_answer("2026-09-16", "CVE-2026-0500", {"epss": 0.30, "percentile": 0.97, "date": "2026-09-16"})
    watchlist.write(t("2026-09-15"), [{"cve_id": "CVE-2026-0500", "action": "add", "reason": "over budget",
                                       "tier": "WATCH", "epss": 0.01, "in_kev": False, "asset_id": "A01"}])
    assert watchlist.read(t("2026-09-14"), TZ)["count"] == 0                 # did not exist yet
    w = watchlist.read(t("2026-09-15"), TZ)
    assert w["count"] == 1 and w["changes"] == []
    w = watchlist.read(t("2026-09-17"), TZ)                                  # KEV added on the 16th; EPSS jumped
    changes = {c["source_tool"]: c["change"] for c in w["changes"]}
    assert changes["kev_status"] == "added to CISA KEV on 2026-09-16"
    assert "0.010 to 0.300" in changes["epss"]
    watchlist.write(t("2026-09-17"), [{"cve_id": "CVE-2026-0500", "action": "remove", "reason": "patched"}])
    assert watchlist.read(t("2026-09-18"), TZ, recheck=False)["count"] == 0
    assert watchlist.read(t("2026-09-16"), TZ, recheck=False)["count"] == 1  # history kept


# ------------------------------------------------------------------ briefs
def computed(prof):
    return {"brief_id": "2026-09-15", "as_of": "2026-09-15T12:00:00+00:00", "as_of_local": "2026-09-15 08:00 America/New_York",
            "window": {"since": "2026-09-14T12:00:00+00:00", "until": "2026-09-15T12:00:00+00:00"},
            "settings": {"emergency_patches_per_month": 4, "ciso_decision_max": 5},
            "summary": {"patch_now": 1, "ciso_decision": 1, "next_cycle": 0, "watch": 1, "monitor": 0, "emergency_level": 2,
                        "today_cost": {"patches": 1, "hours": 16.0, "cost_usd": 1920.0},
                        "cost_if_all_ciso_decisions_approved": {"patches": 2, "hours": 32.0, "cost_usd": 3840.0},
                        "next_cycle_date": "2026-09-19",
                        "patches": [
                            {"patch_id": "P1", "tier": "PATCH NOW", "asset_id": "A01", "asset": "Fortinet FortiOS",
                             "owner_team": "Network", "exposure": "internet-facing", "criticality": "high",
                             "due_date": "2026-09-22", "top_percentile": 99.1, "cves": ["CVE-2026-1000"], "also_fixes": []},
                            {"patch_id": "P2", "tier": "CISO DECISION", "asset_id": "A27", "asset": "Apple macOS",
                             "owner_team": "Endpoint", "exposure": "internal", "criticality": "low", "due_date": "2026-09-19",
                             "due_date_if_approved": "2026-09-22", "top_percentile": 90.0, "cves": ["CVE-2026-1001"],
                             "also_fixes": []}],
                        "budget": {"rule": "today's limit = ceil(4 remaining / 12 business days left) = 1", "month": "2026-09",
                                   "used_before": 0, "capacity": 4}},
            "shortlist": [
                {"order": 1, "cve_id": "CVE-2026-1000", "asset": "Fortinet FortiOS", "asset_id": "A01", "exposure": "internet-facing",
                 "criticality": "high", "owner_team": "Network", "score": 0.05, "percentile": 99.1, "probability_pct": 4.0,
                 "x_base_rate": 13.0, "tier_global": "PATCH NOW", "reasons": ["CNA CVSS score 9.8 -> strongly raises risk"],
                 "tier": "PATCH NOW", "due_date": "2026-09-22", "patch_id": "P1"},
                {"order": 2, "cve_id": "CVE-2026-1001", "asset": "Apple macOS", "asset_id": "A27", "exposure": "internal",
                 "criticality": "low", "owner_team": "Endpoint", "score": 0.02, "percentile": 90.0, "probability_pct": 1.0,
                 "x_base_rate": 3.0, "tier_global": "PATCH NOW", "reasons": [], "tier": "CISO DECISION",
                 "due_date_if_approved": "2026-09-22", "due_date": "2026-09-19", "patch_id": "P2"},
                {"order": 3, "cve_id": "CVE-2026-1002", "asset": "Apple iOS and iPadOS", "asset_id": "A26", "exposure": "internal",
                 "criticality": "medium", "owner_team": "Endpoint", "score": 0.01, "percentile": 88.0, "probability_pct": 0.5,
                 "x_base_rate": 2.0, "tier_global": "WATCH", "reasons": [], "tier": "WATCH", "due_date": "2026-09-19"}],
            "safety_net": [], "safety_net_rule": "rule", "candidates": [], "needs_review": [],
            "counts": {"new_cves": 2, "matched": 2, "candidate": 0, "needs_review": 0, "unmatched": 0},
            "provenance": {"p1_model_sha256": "627441c1e843", "kev_catalog_version": "test"}}


def judgement(**kw):
    j = {"headlines": ["One FortiOS CVE needs an emergency patch", "One macOS CVE is over budget", "No KEV changes"],
         "investigations": [{"cve_id": "CVE-2026-1000", "verdict": "escalate",
                             "checks": [{"tool": "kev_status", "result": "not in KEV"}],
                             "reasons": ["Internet-facing VPN; percentile 99.1 (score_cves)."],
                             "percentile_claimed": 12.3}],      # a wrong number in Claude's text does NOT enter the brief
         "what_changed": [], "uncertainties": ["EPSS not yet available for new CVEs."], "ticket_ids": []}
    j.update(kw)
    return j


def test_save_brief_uses_tool_numbers_and_writes_files():
    prof = profile.load()
    out = briefs.save_brief(judgement(), computed(prof), {"CVE-2026-1000", "CVE-2026-1001"})
    b = json.loads(open(out["json"]).read())
    assert b["schema_version"] == "1.1" and b["shortlist"][0]["p1"]["percentile"] == 99.1
    assert b["shortlist"][0]["investigation"]["verdict"] == "escalate"
    assert "percentile_claimed" not in json.dumps(b["shortlist"])
    md = open(out["markdown"]).read()
    assert "Emergency patch (PATCH NOW): 1 patch(es) today" in md and "## CISO decision: 1 patch(es)" in md
    assert "**P1 · Fortinet FortiOS**" in md and "1 CVE(s): CVE-2026-1000 (99.1, escalate)" in md
    assert "## Next patch cycle (2026-09-19), prioritised: 0 patch(es)" in md and "## Watch: 1 CVEs" in md
    assert b["disagreements"] == [] and b["ranking"]["model"] == b["ranking"]["agent"]
    assert briefs.last_brief_until(t("2026-09-16")) == pd.Timestamp("2026-09-15T12:00:00+00:00")
    assert briefs.last_brief_until(t("2026-09-15")) is None


def test_agent_disagreements_and_rankings_are_recorded():
    """Claude may recommend another tier (citing tools); the brief shows it as a disagreement, the CISO decides."""
    prof = profile.load()
    inv = [{"cve_id": "CVE-2026-1000", "verdict": "hold", "recommended_tier": "WATCH",
            "checks": [{"tool": "cve_signals", "result": "local attack vector"}],
            "reasons": ["cve_signals: local attack vector, user interaction required."]},
           {"cve_id": "CVE-2026-1002", "verdict": "escalate", "recommended_tier": "PATCH NOW",
            "checks": [{"tool": "cve_signals", "result": "exploitation wording at day 0"}],
            "reasons": ["cve_signals: exploitation wording at day 0."]},
           {"cve_id": "CVE-2026-1001", "verdict": "watch",
            "checks": [{"tool": "kev_status", "result": "not in KEV"}], "reasons": ["kev_status: not in KEV."]}]
    out = briefs.save_brief(judgement(investigations=inv), computed(prof), {"CVE-2026-1000", "CVE-2026-1001", "CVE-2026-1002"})
    b = out["brief"]
    d = {x["cve_id"]: (x["model_tier"], x["agent_tier"], x["direction"]) for x in b["disagreements"]}
    assert d == {"CVE-2026-1000": ("PATCH NOW", "WATCH", "demote"), "CVE-2026-1002": ("WATCH", "PATCH NOW", "promote")}
    assert b["ranking"]["model"] == ["CVE-2026-1000", "CVE-2026-1001", "CVE-2026-1002"]
    assert b["ranking"]["agent"] == ["CVE-2026-1002", "CVE-2026-1001", "CVE-2026-1000"]
    assert b["shortlist"][1]["investigation"]["recommended_tier"] == "CISO DECISION"     # omitted = agrees
    md = open(out["markdown"]).read()
    assert "I recommend **Emergency patch (PATCH NOW)** (promote)" in md
    bad = judgement(investigations=[{**inv[0], "recommended_tier": "URGENT"}])
    with pytest.raises(briefs.BriefError, match="recommended_tier"):
        briefs.save_brief(bad, computed(prof), {"CVE-2026-1000"})


def test_save_brief_rejects_unknown_ids_and_bad_verdicts():
    prof = profile.load()
    with pytest.raises(briefs.BriefError, match="CVE-2026-7777"):
        briefs.save_brief(judgement(uncertainties=["What about CVE-2026-7777?"]), computed(prof), {"CVE-2026-1000"})
    bad = judgement(investigations=[{"cve_id": "CVE-2026-1000", "verdict": "panic", "checks": [], "reasons": []}])
    with pytest.raises(briefs.BriefError, match="verdict"):
        briefs.save_brief(bad, computed(prof), {"CVE-2026-1000"})
    with pytest.raises(briefs.BriefError, match="headlines"):
        briefs.save_brief(judgement(headlines=[]), computed(prof), {"CVE-2026-1000"})


def test_ticket_is_draft_with_owner_and_due_date():
    prof = profile.load()
    tk = briefs.save_ticket({"cve_id": "CVE-2026-1000", "asset_id": "A01", "summary": "Patch FortiOS",
                             "evidence": ["score_cves: percentile 99.1"]}, {"CVE-2026-1000"}, prof, t("2026-09-15"), "2026-09-22")
    assert (tk["status"], tk["owner_team"], tk["due_date"], tk["ticket_id"]) == ("draft", "Network", "2026-09-22", "T-2026-09-15-01")
    with pytest.raises(briefs.BriefError):
        briefs.save_ticket({"cve_id": "CVE-2026-4040", "asset_id": "A01", "summary": "x", "evidence": ["y"]},
                           {"CVE-2026-1000"}, prof, t("2026-09-15"), None)


def _brief_file(brief_id, replay):
    from analyst import config
    d = config.state_dir() / "briefs"
    d.mkdir(parents=True, exist_ok=True)
    (d / f"{brief_id}.json").write_text(json.dumps({"brief_id": brief_id, "provenance": {"replay": replay}}))


def test_pilot_decisions_never_spend_the_live_budget():
    """Regression (scheduled test, 2026-12-04): approving a patch on the September PILOT brief in the console
    counted against December's live emergency budget."""
    from analyst import capacity, decisions
    prof = profile.load()
    dec = t("2026-12-07")                                     # a live Monday morning in December
    _brief_file("2026-09-08", replay=True)                    # replayed pilot brief shown in the console
    _brief_file("2026-12-04", replay=False)                   # real live brief
    pilot = [{"key": "2026-09-09__patch__A25", "kind": "patch", "decision": "approved", "asset_id": "A25",
              "decided_at": "2026-12-04T15:45:26Z"},          # brief not in this state folder at all
             {"key": "2026-09-08__patch__A01", "kind": "patch", "decision": "approved", "asset_id": "A01",
              "decided_at": "2026-12-04T15:46:00Z"}]          # replay brief
    r = decisions.record(pilot, prof, dec)
    assert set(r["modes"].values()) == {"replay"}
    assert capacity.budget(prof, dec)["used_before"] == 0
    live = [{"key": "2026-12-04__patch__A10", "kind": "patch", "decision": "approved", "asset_id": "A10",
             "decided_at": "2026-12-04T16:00:00Z"}]
    assert decisions.record(live, prof, dec)["modes"] == {"2026-12-04__patch__A10": "live"}
    assert capacity.budget(prof, dec)["used_before"] == 1
    rows = capacity.approvals()
    assert [(x["brief_id"], x["mode"]) for x in rows] == [("2026-09-09", "replay"), ("2026-09-08", "replay"),
                                                          ("2026-12-04", "live")]
    assert capacity.budget(prof, t("2027-01-04"))["used_before"] == 0          # a new month starts empty


def test_record_decisions_validates_and_counts_capacity():
    from analyst import capacity, decisions
    prof = profile.load()
    _brief_file("2026-09-15", replay=False)                    # a live brief in this state folder
    briefs.save_ticket({"cve_id": "CVE-2026-1000", "asset_id": "A01", "summary": "Patch FortiOS",
                        "evidence": ["score_cves: percentile 99.1"]}, {"CVE-2026-1000"}, prof, t("2026-09-15"), "2026-09-22")
    items = [
        {"key": "2026-09-15__patch__A01", "kind": "patch", "decision": "approved", "asset_id": "A01",
         "cves": ["CVE-2026-1000", "<script>"], "ticket_id": "T-2026-09-15-01", "decided_at": "2026-09-15T14:00:00Z"},
        {"key": "2026-09-15__patch__A99", "kind": "patch", "decision": "approved", "asset_id": "A99",
         "decided_at": "2026-09-15T14:00:00Z"},                                            # unknown asset
        {"key": "2026-09-15__patch__A04", "kind": "patch", "decision": "approve everything", "asset_id": "A04",
         "decided_at": "2026-09-15T14:00:00Z"},                                            # not a decision
        {"key": "2026-09-15__disagreement__CVE-2026-1001", "kind": "disagreement", "decision": "agent",
         "cve_id": "CVE-2026-1001", "decided_at": "2026-09-15T14:05:00Z"},
        {"key": "2026-09-16__patch__A04", "kind": "patch", "decision": "approved", "asset_id": "A04",
         "decided_at": "2026-09-17T14:00:00Z"},                                            # after as_of
    ]
    r = decisions.record(items, prof, t("2026-09-16"))
    assert r["recorded"] == ["2026-09-15__patch__A01", "2026-09-15__disagreement__CVE-2026-1001"] and len(r["errors"]) == 3
    assert briefs.load_ticket("T-2026-09-15-01")["status"] == "approved"
    assert capacity.budget(prof, t("2026-09-16"))["used_before"] == 1
    assert decisions.record(items[:1], prof, t("2026-09-16"))["unchanged"] == ["2026-09-15__patch__A01"]


def test_save_ticket_is_idempotent_per_brief_asset_patch():
    """Regression (scheduled re-test, 2026-12-04): re-running the same morning drafted a second Veeam ticket."""
    prof = profile.load()
    known = {"CVE-2026-1000", "CVE-2026-1001"}
    mk = lambda cve, s, pid="P1", aid="A10": {"cve_id": cve, "asset_id": aid, "patch_id": pid, "summary": s, "evidence": ["e"]}
    first = briefs.save_ticket(mk("CVE-2026-1000", "first run"), known, prof, t("2026-12-04"), "2026-12-11")
    again = briefs.save_ticket(mk("CVE-2026-1000", "second run"), known, prof, t("2026-12-04") + pd.Timedelta(minutes=30), "2026-12-11")
    assert again["ticket_id"] == first["ticket_id"] and again["summary"] == "second run" and "updated_as_of" in again
    renum = briefs.save_ticket(mk("CVE-2026-1000", "second run", pid="P2"), known, prof, t("2026-12-04"), None)
    assert renum["ticket_id"] == first["ticket_id"] and renum["patch_id"] == "P2"      # re-run renumbered the patch
    other = briefs.save_ticket(mk("CVE-2026-1001", "other patch", pid="P2", aid="A04"), known, prof, t("2026-12-04"), None)
    assert other["ticket_id"] != first["ticket_id"]
    from analyst import config
    assert len(list((config.state_dir() / "tickets").glob("T-2026-12-04-*.json"))) == 2
    # a ticket a human approved is never overwritten by a re-run
    p = config.state_dir() / "tickets" / f"{first['ticket_id']}.json"
    p.write_text(json.dumps({**json.loads(p.read_text()), "status": "approved"}))
    third = briefs.save_ticket(mk("CVE-2026-1000", "third run"), known, prof, t("2026-12-04"), None)
    assert third["status"] == "approved" and json.loads(p.read_text())["summary"] == "second run"
    # next day: a new ticket, numbering restarts
    assert briefs.save_ticket(mk("CVE-2026-1000", "next day"), known, prof, t("2026-12-07"), None)["ticket_id"] == "T-2026-12-07-01"
