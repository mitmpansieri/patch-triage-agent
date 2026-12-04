import pandas as pd
import pytest

from analyst import capacity, clock, profile

TZ = "America/New_York"


@pytest.fixture
def prof():
    return profile.load()


def row(cve, pct, score, exposure="internal", crit="medium"):
    return {"cve_id": cve, "percentile": pct, "score": score, "exposure": exposure, "criticality": crit}


def test_budget_rounds_up(prof):
    as_of = clock.parse_ts("2026-09-15", TZ)                 # 12 business days left, nothing used
    b = capacity.budget(prof, as_of)
    assert (b["capacity"], b["used_before"], b["remaining"], b["business_days_left"], b["today_limit"]) == (8, 0, 8, 12, 1)
    assert capacity.budget(prof, clock.parse_ts("2026-09-29", TZ))["today_limit"] == 4   # 8 / 2 days
    assert capacity.budget(prof, as_of, capacity=30)["today_limit"] == 3                # ceil(30 / 12)


def test_used_counts_only_approvals_before_as_of_in_month(prof):
    capacity.record_approval("2026-08-31T15:00:00Z", "T-a", "CVE-2026-0001", "A01")   # previous month
    capacity.record_approval("2026-09-10T15:00:00Z", "T-b", "CVE-2026-0002", "A01")
    capacity.record_approval("2026-09-15T15:00:00Z", "T-c", "CVE-2026-0003", "A01")   # after the 08:00 brief
    b = capacity.budget(prof, clock.parse_ts("2026-09-15", TZ))
    assert b["used_before"] == 1 and b["remaining"] == 7


def test_tiers_limit_over_budget_and_monitor(prof):
    as_of = clock.parse_ts("2026-09-15", TZ)
    rows = [row("CVE-1", 99.0, 0.09), row("CVE-2", 97.0, 0.05), row("CVE-3", 90.0, 0.03), row("CVE-4", 50.0, 0.001)]
    out = capacity.order_and_tier(rows, prof, as_of, limit=1, watch_pct=81.01)
    tiers = {r["cve_id"]: (r["tier"], r.get("over_budget", False)) for r in out}
    assert tiers == {"CVE-1": ("PATCH NOW", False), "CVE-2": ("WATCH", True), "CVE-3": ("WATCH", True),
                     "CVE-4": ("MONITOR", False)}
    first = out[0]
    assert first["due_date"] == "2026-09-22"                 # 7 days
    assert out[1]["tier_label"] == "Watch — Over today's budget — CISO decision"
    assert out[1]["due_date_if_approved"] == "2026-09-22" and out[1]["recheck_by"] == "2026-10-15"


def test_below_watch_level_never_patch_now_even_with_spare_capacity(prof):
    out = capacity.order_and_tier([row("CVE-1", 60.0, 0.002)], prof, clock.parse_ts("2026-09-15", TZ), limit=5,
                                  watch_pct=81.01)
    assert out[0]["tier"] == "MONITOR"


def test_tiebreak_within_band_is_explained(prof):
    as_of = clock.parse_ts("2026-09-15", TZ)
    rows = [row("CVE-INTERNAL", 97.8, 0.060), row("CVE-EXPOSED", 97.2, 0.055, exposure="internet-facing", crit="high"),
            row("CVE-OTHERBAND", 96.9, 0.054, exposure="internet-facing", crit="high")]
    out = capacity.order_and_tier(rows, prof, as_of, limit=1, watch_pct=81.01)
    assert [r["cve_id"] for r in out] == ["CVE-EXPOSED", "CVE-INTERNAL", "CVE-OTHERBAND"]
    assert "internet-facing" in out[0]["order_note"] and "CVE-INTERNAL" in out[0]["order_note"]
    assert out[0]["tier"] == "PATCH NOW"
    assert "order_note" not in out[2]                        # a lower band is never moved up


def test_costs(prof):
    assert capacity.costs(3, prof.settings) == {"patches": 3, "hours": 18.0, "cost_usd": 2160.0}
