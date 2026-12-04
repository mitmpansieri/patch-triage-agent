import pandas as pd
import pytest

from analyst import capacity, clock, profile

TZ = "America/New_York"


@pytest.fixture
def prof():
    return profile.load()


def row(cve, pct, score, exposure="internal", crit="medium", asset=None):
    return {"cve_id": cve, "percentile": pct, "score": score, "exposure": exposure, "criticality": crit,
            "asset_id": asset or "X-" + cve}                 # default: every CVE on its own asset


TH = {"patch_now_percentile": 95.77, "watch_percentile": 81.01}


def test_settings_capacity_is_derived_from_team_hours(prof):
    """settings.toml derivation: 4 engineers x 140 h x 50% patching x 25% emergency reserve / 16 h per patch."""
    s = prof.settings
    assert int(4 * 140 * 0.5 * 0.25 / s["hours_per_patch"]) == s["emergency_patches_per_month"] == 4
    assert s["ciso_decision_max"] == 5 and s["patch_cycle"]["weekday"] == "Saturday"
    assert "investigate_top" not in s["patch_cycle"] and s["investigate_top"] == 15      # TOML table placement


def test_budget_rounds_up(prof):
    as_of = clock.parse_ts("2026-09-15", TZ)                 # 12 business days left, nothing used
    b = capacity.budget(prof, as_of)
    assert (b["capacity"], b["used_before"], b["remaining"], b["business_days_left"], b["today_limit"]) == (4, 0, 4, 12, 1)
    assert capacity.budget(prof, clock.parse_ts("2026-09-29", TZ))["today_limit"] == 2   # 4 / 2 days
    assert capacity.budget(prof, as_of, capacity=30)["today_limit"] == 3                # ceil(30 / 12)


def test_used_counts_only_approvals_before_as_of_in_month(prof):
    capacity.record_approval("2026-08-31T15:00:00Z", "T-a", "CVE-2026-0001", "A01")   # previous month
    capacity.record_approval("2026-09-10T15:00:00Z", "T-b", "CVE-2026-0002", "A01")
    capacity.record_approval("2026-09-15T15:00:00Z", "T-c", "CVE-2026-0003", "A01")   # after the 08:00 brief
    b = capacity.budget(prof, clock.parse_ts("2026-09-15", TZ))
    assert b["used_before"] == 1 and b["remaining"] == 3


def test_next_cycle_date_is_third_saturday():
    assert clock.next_cycle_date(clock.parse_ts("2026-09-15", TZ), TZ, 3, "Saturday") == "2026-09-19"
    assert clock.next_cycle_date(clock.parse_ts("2026-09-21", TZ), TZ, 3, "Saturday") == "2026-10-17"
    assert clock.next_cycle_date(clock.parse_ts("2026-12-28", TZ), TZ, 3, "Saturday") == "2027-01-16"


def test_sections_patch_now_ciso_decision_next_cycle_watch_monitor(prof):
    as_of = clock.parse_ts("2026-09-15", TZ)
    rows = [row(f"CVE-E{i}", 99.0 - i * 0.1, 0.09 - i * 0.001) for i in range(8)]       # 8 emergency-level
    rows += [row("CVE-W", 90.0, 0.03), row("CVE-M", 50.0, 0.001)]
    out = capacity.order_and_tier(rows, prof, as_of, limit=1, th=TH)
    tiers = [r["tier"] for r in out]
    assert tiers == ["PATCH NOW"] + ["CISO DECISION"] * 5 + ["NEXT CYCLE"] * 2 + ["WATCH", "MONITOR"]
    assert out[0]["due_date"] == "2026-09-22"                                             # 7 days
    assert out[1]["tier_label"] == "CISO decision — emergency level, over today's limit"
    assert out[1]["due_date_if_approved"] == "2026-09-22" and out[1]["due_date"] == "2026-09-19"
    assert [r["cycle_rank"] for r in out[6:8]] == [1, 2] and out[6]["due_date"] == "2026-09-19"
    assert out[8]["recheck_by"] == "2026-10-15"
    summ = capacity.summary(out, prof, capacity.budget(prof, as_of))
    assert (summ["patch_now"], summ["ciso_decision"], summ["next_cycle"], summ["watch"], summ["monitor"]) == (1, 5, 2, 1, 1)
    assert summ["cost_if_all_ciso_decisions_approved"] == {"patches": 6, "hours": 96.0, "cost_usd": 11520.0}


def test_one_patch_per_asset_fixes_all_its_cves(prof):
    """Capacity in patches: 6 Windows Server CVEs = ONE patch; lower-tier CVEs on that asset are also fixed."""
    as_of = clock.parse_ts("2026-09-08", TZ)
    rows = [row(f"CVE-WS{i}", 99.5 - i * 0.1, 0.09 - i * 0.001, asset="A04") for i in range(6)]
    rows += [row("CVE-FORTI", 99.45, 0.0855, exposure="internet-facing", crit="high", asset="A01")]
    rows += [row(f"CVE-O{i}", 97.0 - i * 0.1, 0.05 - i * 0.001, asset=f"A{10 + i}") for i in range(7)]
    rows += [row("CVE-WS-W", 85.0, 0.01, asset="A04")]
    out = capacity.order_and_tier(rows, prof, as_of, limit=1, th=TH)
    by = {r["cve_id"]: r for r in out}
    pats = capacity.patches(out)
    # band 99: FORTI (internet-facing, high) is ordered first -> P1 PATCH NOW; all six A04 CVEs -> P2 (CISO decision)
    assert [(p["patch_id"], p["asset_id"], p["tier"], len(p["cves"])) for p in pats[:2]] == \
        [("P1", "A01", "PATCH NOW", 1), ("P2", "A04", "CISO DECISION", 6)]
    assert [p["tier"] for p in pats].count("CISO DECISION") == 5 and [p["tier"] for p in pats].count("NEXT CYCLE") == 3
    assert {by[f"CVE-WS{i}"]["tier"] for i in range(6)} == {"CISO DECISION"}
    assert by["CVE-WS-W"]["tier"] == "WATCH" and by["CVE-WS-W"]["also_fixed_by_patch"] == "P2"
    assert pats[1]["also_fixes"] == ["CVE-WS-W"]
    nxt = [p for p in pats if p["tier"] == "NEXT CYCLE"]
    assert [by[p["cves"][0]]["cycle_rank"] for p in nxt] == [1, 2, 3]
    summ = capacity.summary(out, prof, capacity.budget(prof, as_of))
    assert (summ["patch_now"], summ["ciso_decision"], summ["next_cycle"]) == (1, 5, 3)
    assert summ["cves"] == {"patch_now": 1, "ciso_decision": 10, "next_cycle": 3}
    assert summ["today_cost"]["hours"] == 16.0


def test_used_capacity_counts_one_patch_per_asset_per_day(prof):
    for c in ("CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"):
        capacity.record_approval("2026-09-10T15:00:00Z", "T-x", c, "A04")             # one Windows update
    capacity.record_approval("2026-09-11T15:00:00Z", "T-y", "CVE-2026-0004", "A04")    # another day
    assert capacity.budget(prof, clock.parse_ts("2026-09-15", TZ))["used_before"] == 2


def test_below_emergency_level_never_patch_now_even_with_spare_capacity(prof):
    out = capacity.order_and_tier([row("CVE-1", 93.0, 0.01), row("CVE-2", 60.0, 0.002)], prof,
                                  clock.parse_ts("2026-09-15", TZ), limit=5, th=TH)
    assert [r["tier"] for r in out] == ["WATCH", "MONITOR"]


def test_tiebreak_within_band_is_explained(prof):
    as_of = clock.parse_ts("2026-09-15", TZ)
    rows = [row("CVE-INTERNAL", 97.8, 0.060), row("CVE-EXPOSED", 97.2, 0.055, exposure="internet-facing", crit="high"),
            row("CVE-OTHERBAND", 96.9, 0.054, exposure="internet-facing", crit="high")]
    out = capacity.order_and_tier(rows, prof, as_of, limit=1, th=TH)
    assert [r["cve_id"] for r in out] == ["CVE-EXPOSED", "CVE-INTERNAL", "CVE-OTHERBAND"]
    assert "internet-facing" in out[0]["order_note"] and "CVE-INTERNAL" in out[0]["order_note"]
    assert out[0]["tier"] == "PATCH NOW"
    assert "order_note" not in out[2]                        # a lower band is never moved up


def test_costs(prof):
    assert capacity.costs(3, prof.settings) == {"patches": 3, "hours": 48.0, "cost_usd": 5760.0}


def test_patch_says_when_it_fixes_a_cve_already_in_kev():
    """Post-evaluation correctness fix (9 Sep 2026): every CVE an emergency patch fixes is looked up in KEV by the
    tool, so the brief can say 'this patch fixes a CVE already in KEV' even if Claude never investigated it.
    Tiers and order do not change."""
    rows = [{"cve_id": "CVE-2026-1", "asset_id": "A04", "patch_id": "P1", "tier": "CISO DECISION", "percentile": 99.0,
             "exposure": "internal", "criticality": "high", "in_kev": None},
            {"cve_id": "CVE-2026-2", "asset_id": "A04", "patch_id": "P1", "tier": "CISO DECISION", "percentile": 97.4,
             "exposure": "internal", "criticality": "high", "in_kev": "2026-09-08"},
            {"cve_id": "CVE-2026-3", "asset_id": "A04", "also_fixed_by_patch": "P1", "tier": "WATCH", "percentile": 83.0,
             "exposure": "internal", "criticality": "high", "in_kev": "2026-09-08"},
            {"cve_id": "CVE-2026-4", "asset_id": "A01", "patch_id": "P2", "tier": "NEXT CYCLE", "percentile": 96.0,
             "exposure": "internet-facing", "criticality": "high"}]
    p1, p2 = capacity.patches(rows)
    assert [k["cve_id"] for k in p1["kev_listed"]] == ["CVE-2026-2", "CVE-2026-3"]
    assert "already in CISA KEV" in p1["kev_note"] and "CVE-2026-2 (added 2026-09-08)" in p1["kev_note"]
    assert p2["kev_listed"] == [] and "kev_note" not in p2
    assert [r["tier"] for r in rows] == ["CISO DECISION", "CISO DECISION", "WATCH", "NEXT CYCLE"]
