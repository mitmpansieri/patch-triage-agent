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
            "settings": {"emergency_patches_per_month": 8},
            "summary": {"patch_now": 1, "over_budget": 1, "monitor": 0, "today_cost": {"patches": 1, "hours": 6.0, "cost_usd": 720.0},
                        "cost_if_all_over_budget_approved": {"patches": 2, "hours": 12.0, "cost_usd": 1440.0},
                        "budget": {"rule": "today's limit = ceil(8 remaining / 12 business days left) = 1", "month": "2026-09",
                                   "used_before": 0, "capacity": 8}},
            "shortlist": [
                {"order": 1, "cve_id": "CVE-2026-1000", "asset": "Fortinet FortiOS", "asset_id": "A01", "exposure": "internet-facing",
                 "criticality": "high", "owner_team": "Network", "score": 0.05, "percentile": 99.1, "probability_pct": 4.0,
                 "x_base_rate": 13.0, "tier_global": "PATCH NOW", "reasons": ["CNA CVSS score 9.8 -> strongly raises risk"],
                 "tier": "PATCH NOW", "due_date": "2026-09-22"},
                {"order": 2, "cve_id": "CVE-2026-1001", "asset": "Apple macOS", "asset_id": "A27", "exposure": "internal",
                 "criticality": "low", "owner_team": "Endpoint", "score": 0.02, "percentile": 90.0, "probability_pct": 1.0,
                 "x_base_rate": 3.0, "tier_global": "WATCH", "reasons": [], "tier": "WATCH", "over_budget": True,
                 "due_date_if_approved": "2026-09-22"}],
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
    assert b["schema_version"] == "1.0" and b["shortlist"][0]["p1"]["percentile"] == 99.1
    assert b["shortlist"][0]["investigation"]["verdict"] == "escalate"
    assert "percentile_claimed" not in json.dumps(b["shortlist"])
    md = open(out["markdown"]).read()
    assert "Emergency patch (PATCH NOW): 1 today" in md and "Over today's budget — CISO decision: 1" in md
    assert briefs.last_brief_until(t("2026-09-16")) == pd.Timestamp("2026-09-15T12:00:00+00:00")
    assert briefs.last_brief_until(t("2026-09-15")) is None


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
