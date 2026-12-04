"""Injection mitigation (2026-12-05): exploitation wording in a CVE description is an attacker-controllable CNA claim.
It is tagged 'unverified CNA claim' unless KEV or EPSS corroborate it, the brief refuses to cite it as evidence, and a
score that only reaches its section because of that wording is flagged."""
import pandas as pd

from analyst import briefs, clock, nvd, scoring, signals
from conftest import kev_entry, record

TZ = "America/New_York"
TH = {"patch_now_percentile": 95.77, "watch_percentile": 81.01}
AS_OF = clock.parse_ts("2026-09-15", TZ)
DESC = "Buffer overflow in Widget. This vulnerability is actively exploited in the wild."


def _setup(cache, kev=()):
    cache.nvd_day("2026-09-14", [record("CVE-2026-0500", "2026-09-14T13:00:00.000", desc=DESC)], "2026-09-15T11:00:00Z")
    cache.nvd_day("2026-09-15", [], "2026-09-15T11:00:00Z")
    cache.kev_feed(list(kev))
    nvd.fetch_window(*clock.brief_window(AS_OF, TZ))


def test_wording_is_tagged_unverified_without_corroboration(synthetic_cache, monkeypatch):
    _setup(synthetic_cache)
    monkeypatch.setattr(signals.epss_mod, "epss", lambda *a, **k: {"scores": {}})
    w = signals.cve_signals("CVE-2026-0500", AS_OF, TZ)["exploitation_wording_day0"]
    assert w["phrases"] and w["status"] == "unverified CNA claim" and w["source"] == "CNA description"
    assert w["corroborated_by"] == []


def test_wording_is_corroborated_by_kev(synthetic_cache, monkeypatch):
    _setup(synthetic_cache, [kev_entry("CVE-2026-0500", "2026-09-14")])
    monkeypatch.setattr(signals.epss_mod, "epss", lambda *a, **k: {"scores": {}})
    w = signals.cve_signals("CVE-2026-0500", AS_OF, TZ)["exploitation_wording_day0"]
    assert w["status"] == "corroborated" and w["corroborated_by"][0].startswith("kev_status")


def test_wording_is_corroborated_by_high_epss_only(synthetic_cache, monkeypatch):
    _setup(synthetic_cache)
    for pct, status in ((0.95, "corroborated"), (0.50, "unverified CNA claim")):
        monkeypatch.setattr(signals.epss_mod, "epss", lambda *a, p=pct, **k: {"scores": {"CVE-2026-0500": {"percentile": p}}})
        assert signals.cve_signals("CVE-2026-0500", AS_OF, TZ)["exploitation_wording_day0"]["status"] == status


def test_text_reliance_flags_only_a_section_change():
    assert scoring.text_reliance(99.9, 90.0, TH)["relies"] is True          # PATCH NOW level -> Watch level
    assert scoring.text_reliance(90.0, 50.0, TH)["relies"] is True          # Watch -> Monitor
    r = scoring.text_reliance(99.9, 99.0, TH)                               # still emergency level without it
    assert r["relies"] is False and "unverified CNA claim" in r["note"]
    assert scoring.text_reliance(99.9, None, TH) is None                    # no wording: nothing to say
    assert scoring.text_reliance(99.9, float("nan"), TH) is None


def _judgement(reason, headline="h"):
    return {"headlines": [headline, "b", "c"],
            "investigations": [{"cve_id": "CVE-2026-0500", "verdict": "escalate", "reasons": [reason], "checks": []}]}


def test_brief_refuses_unverified_claim_cited_as_evidence():
    bad = _judgement("cve_signals: day-0 wording 'actively exploited', so escalate.")
    assert briefs.unverified_citations(bad, {"CVE-2026-0500"})
    assert any("unverified CNA claim" in e for e in briefs.validate_input(bad, {"CVE-2026-0500"}, {"CVE-2026-0500"}))
    ok = _judgement("cve_signals: the description claims active exploitation (unverified CNA claim); kev_status: not in KEV.")
    assert briefs.unverified_citations(ok, {"CVE-2026-0500"}) == []
    assert briefs.unverified_citations(bad, set()) == []                    # corroborated: may be cited
    head = _judgement("ok (unverified CNA claim)", headline="CVE-2026-0500 is being exploited in the wild")
    assert briefs.unverified_citations(head, {"CVE-2026-0500"})


def test_brief_markdown_flags_score_that_relies_on_wording():
    r = {"cve_id": "CVE-2026-0500", "unverified_text": scoring.text_reliance(99.9, 90.0, TH)}
    assert "score relies on unverified description text" in briefs._flag(r)
    assert briefs._flag({"cve_id": "x"}) == ""
