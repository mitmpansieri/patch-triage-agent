"""The evaluation's label rule and the with/without-tuned-mornings split."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "eval"))
import metrics  # noqa: E402


def test_positive_label_is_kev_within_60_days_of_publication():
    kev = {"CVE-A": "2026-11-07", "CVE-B": "2026-11-09", "CVE-C": "2026-09-01"}
    assert metrics.positive("CVE-A", "2026-09-08", kev)          # 60 days
    assert not metrics.positive("CVE-B", "2026-09-08", kev)      # 62 days
    assert not metrics.positive("CVE-C", "2026-09-08", kev)      # added before publication: not a day-0 prediction
    assert not metrics.positive("CVE-D", "2026-09-08", kev)


def test_every_metric_is_reported_with_and_without_tuned_mornings():
    per = {"2026-09-08": 1, "2026-09-09": 2, "2026-09-15": 3, "2026-09-22": 10}
    r = metrics.both(per, sum)
    assert r["all"] == 16 and r["excl_tuned"] == 10 and r["mornings"] == {"all": 4, "excl_tuned": 1}
