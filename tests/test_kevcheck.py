"""Phase 3e (2026-12-05): the 90-day CISA KEV re-check (design change after the September evaluation). Every morning,
every CVE matched to a declared asset in the last 90 days of saved briefs is looked up again in KEV. Synthetic briefs and
a synthetic KEV catalog only: offline, no network."""
import json

import pandas as pd
import pytest

from pathlib import Path

from analyst import briefs, kev, kevcheck

ROOT = Path(__file__).resolve().parents[1]

TZ = "America/New_York"
at = lambda d: pd.Timestamp(f"{d} 08:00", tz=TZ)


def _brief(bid, *cves, asset="A01"):
    return {"brief_id": bid, "as_of": at(bid).isoformat(),
            "shortlist": [{"cve_id": c, "asset_id": asset, "asset": "Google Chrome", "owner_team": "Endpoint"} for c in cves]
            + [{"cve_id": "CVE-2026-00000", "asset_id": None}]}                   # unmatched rows are never re-checked


@pytest.fixture
def catalog(monkeypatch):
    rows = []
    monkeypatch.setattr(kev, "feed", lambda: ({"vulnerabilities": rows}, {"catalogVersion": "test"}))
    return lambda cve, added, due="2026-12-31": rows.append({"cveID": cve, "dateAdded": added, "dueDate": due})


def test_listed_the_day_after_its_brief_is_caught_the_next_morning(catalog):
    """In the brief of Thu 3 Sep, not yet in KEV; CISA lists it on Fri 4 Sep; the Monday 7 Sep re-check flags it."""
    h = {"2026-09-03": _brief("2026-09-03", "CVE-2026-11111"), "2026-09-04": _brief("2026-09-04")}
    catalog("CVE-2026-11111", "2026-09-04", "2026-09-25")
    assert kevcheck.recheck(h, at("2026-09-04"), TZ) == []                      # listed today: not visible yet (no leakage)
    [x] = kevcheck.recheck(h, at("2026-09-07"), TZ)
    assert (x["cve_id"], x["first_brief"], x["added"], x["due"], x["asset_id"], x["owner_team"]) == (
        "CVE-2026-11111", "2026-09-03", "2026-09-04", "2026-09-25", "A01", "Endpoint")
    assert x["note"] == "listed by CISA after it first appeared in the brief of 2026-09-03"
    assert x["new_since_last_brief"] is True                                    # a change to report this morning
    h["2026-09-07"] = _brief("2026-09-07")
    [y] = kevcheck.recheck(h, at("2026-09-08"), TZ)                             # still open the next day, not new any more
    assert y["cve_id"] == "CVE-2026-11111" and y["new_since_last_brief"] is False


def test_older_than_90_days_is_not_rechecked(catalog):
    h = {"2026-06-01": _brief("2026-06-01", "CVE-2026-22222"), "2026-06-10": _brief("2026-06-10", "CVE-2026-33333")}
    catalog("CVE-2026-22222", "2026-08-31")
    catalog("CVE-2026-33333", "2026-08-31")
    got = [x["cve_id"] for x in kevcheck.recheck(h, at("2026-09-04"), TZ)]       # 90 days before 4 Sep = 6 Jun
    assert got == ["CVE-2026-33333"]
    assert kevcheck.RECHECK_DAYS == 90


def test_already_listed_before_its_brief_and_excluded_are_not_repeated(catalog):
    h = {"2026-09-03": _brief("2026-09-03", "CVE-2026-44444", "CVE-2026-55555")}
    catalog("CVE-2026-44444", "2026-09-01")                                     # that morning's own KEV check caught it
    catalog("CVE-2026-55555", "2026-09-03")
    assert [x["cve_id"] for x in kevcheck.recheck(h, at("2026-09-04"), TZ)] == ["CVE-2026-55555"]
    assert kevcheck.recheck(h, at("2026-09-04"), TZ, exclude={"cve-2026-55555"}) == []   # already on today's list


def test_no_leakage_from_later_or_same_day_briefs(catalog):
    h = {"2026-09-03": _brief("2026-09-03"), "2026-09-08": _brief("2026-09-08", "CVE-2026-66666"),
         "2026-09-04": _brief("2026-09-04", "CVE-2026-77777")}
    catalog("CVE-2026-66666", "2026-09-01")
    catalog("CVE-2026-77777", "2026-09-04")
    assert kevcheck.recheck(h, at("2026-09-04"), TZ) == []                      # today's and later briefs are not read
    assert kevcheck.matched_history(h, at("2026-09-04"), TZ) == {}


def test_load_briefs_and_markdown(tmp_path, catalog):
    d = tmp_path / "briefs"
    d.mkdir()
    (d / "2026-09-03.json").write_text(json.dumps(_brief("2026-09-03", "CVE-2026-11111")))
    (d / "notes.json").write_text("{}")
    assert list(kevcheck.load_briefs(tmp_path)) == ["2026-09-03"]
    catalog("CVE-2026-11111", "2026-09-04")
    rc = kevcheck.recheck(kevcheck.load_briefs(tmp_path), at("2026-09-07"), TZ)
    real = sorted((ROOT / "eval" / "runs" / "sept" / "seq1" / "state" / "briefs").glob("2026-09-*.json"))
    if not real:
        pytest.skip("September replay briefs not present")
    md = briefs.render_markdown({**json.loads(real[0].read_text()), "kev_recheck": rc})
    assert "Exploited since it first appeared in a brief: 1 (90-day CISA KEV re-check)" in md
    assert "listed by CISA after it first appeared in the brief of 2026-09-03" in md


def test_live_tool_watchlist_read_reports_the_recheck(tmp_path, monkeypatch, catalog):
    """The 08:00 agent's own tool: watchlist_read returns kev_recheck and names the new listing in changes."""
    import importlib, sys
    sys.path.insert(0, str(ROOT / "mcp_server"))
    server = importlib.import_module("server")
    d = Path(tmp_path / "state" / "briefs")                                      # the conftest's ANALYST_STATE_DIR
    d.mkdir(parents=True)
    (d / "2026-09-03.json").write_text(json.dumps(_brief("2026-09-03", "CVE-2026-11111")))   # company/settings.toml: New York
    catalog("CVE-2026-11111", "2026-09-04", "2026-09-25")
    w = server.watchlist_read(as_of="2026-09-07")
    assert [x["cve_id"] for x in w["kev_recheck"]] == ["CVE-2026-11111"]
    [c] = [c for c in w["changes"] if c["cve_id"] == "CVE-2026-11111"]
    assert "listed by CISA after it first appeared in the brief of 2026-09-03" in c["change"] and "exploited never waits" in c["change"]
    assert "1 exploited CVE(s) from earlier briefs (90-day KEV re-check)" in w["summary"]
