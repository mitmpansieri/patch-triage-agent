"""Scoring on REAL cached data (NVD day 2026-09-08 from Project 1, KEV feeds). Offline."""
import gzip
import json
import subprocess
import sys
from pathlib import Path

import pandas as pd
import pytest

from analyst import clock, config, kev, scoring
from analyst.p1 import scorer

ROOT = Path(__file__).resolve().parents[1]
SNAP = ROOT / "data" / "cache" / "nvd" / "day_20260908.json.gz"
TZ = "America/New_York"
pytestmark = pytest.mark.skipif(not SNAP.exists(), reason="cached NVD day 2026-09-08 missing")


@pytest.fixture(scope="module")
def day():
    snap = json.loads(gzip.decompress(SNAP.read_bytes()))
    return scorer.records_to_df(snap["records"], snap["fetched_at"])


def test_thresholds_match_project1_defaults():
    assert scoring.thresholds() == {"patch_now_percentile": 95.77, "watch_percentile": 81.01}


def test_subset_scores_equal_full_scores(day):
    full = scorer.Tool().score(day, explain_top=0).set_index("cve_id")
    sub = day.sample(50, random_state=1)
    part = scorer.Tool().score(sub, explain_top=0).set_index("cve_id")
    for c in ("score", "percentile", "probability_%"):
        assert (part[c] == full.loc[part.index, c]).all()


def test_kev_cut_at_as_of_gives_project1_scores(day):
    """Leakage consistency: KEV cut at as_of (fresh feed) vs Project 1's pinned 2026-11-20 snapshot give the SAME
    scores for CVEs published before as_of: history features only count KEV entries before publication."""
    if not list((ROOT / "data" / "cache" / "kev").glob("kev_*.json")):
        pytest.skip("no cached KEV feed")
    import os
    os.environ.pop("ANALYST_CACHE_DIR", None)
    kev._feed.cache_clear()
    as_of = clock.parse_ts("2026-09-09", TZ)
    pinned = scorer.Tool().score(day, explain_top=0).set_index("cve_id")
    ours, meta = scoring.score(day, as_of, TZ, explain_top=0)
    ours = ours.set_index("cve_id")
    assert meta["kev_cut"] == "KEV entries dated before 2026-09-09"
    diff = (ours["score"] - pinned.loc[ours.index, "score"]).abs()
    assert diff.max() == 0.0


def test_explanations_are_reproducible(day):
    top = day.head(40)
    a = scorer.Tool().score(top, explain_top=3)
    b = scorer.Tool().score(top, explain_top=3)
    assert a[["reason_1", "reason_2", "reason_3"]].equals(b[["reason_1", "reason_2", "reason_3"]])


@pytest.mark.slow
@pytest.mark.skipif(not (ROOT / "p1_source" / "ciso_tool.py").exists(),
                    reason="p1_source/ (local clone of the Project 1 repo, not committed) missing; "
                           "the saved result is p1_model/equivalence_report.json")
def test_exact_match_with_project1(tmp_path):
    """Runs Project 1's own ciso_tool.py (unchanged, in a separate process) and compares every column."""
    r = subprocess.run([sys.executable, str(ROOT / "p1_model" / "verify_equivalence.py"), "--explain-top", "5",
                        "--report", str(tmp_path / "report.json")],
                       capture_output=True, text=True, cwd=ROOT)
    assert r.returncode == 0, r.stdout[-2000:] + r.stderr[-2000:]
    assert '"all_identical": true' in r.stdout
    assert not list((ROOT / "p1_source").rglob("__pycache__")), "p1_source must stay untouched"
