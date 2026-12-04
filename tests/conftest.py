"""Shared test setup. Every test runs OFFLINE with its own temporary state folder; tests that need data build
synthetic NVD/KEV/EPSS files in a temporary cache. Tests marked `realdata` read the real cached September data
(data/cache, read-only) and the pinned Project 1 KEV snapshot."""
from __future__ import annotations

import gzip
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


@pytest.fixture(autouse=True)
def isolated(monkeypatch, tmp_path):
    monkeypatch.setenv("ANALYST_OFFLINE", "1")
    monkeypatch.setenv("ANALYST_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.delenv("ANALYST_AS_OF", raising=False)
    monkeypatch.delenv("ANALYST_FIXTURES_DIR", raising=False)
    from analyst import nvd, pipeline
    nvd.window.cache_clear()
    nvd._WINDOW_INDEX.clear()
    pipeline._match_cached.cache_clear()
    pipeline._SCORES.clear()
    yield


@pytest.fixture
def synthetic_cache(monkeypatch, tmp_path):
    """A temporary cache folder; returns helpers to write NVD days, KEV feeds and EPSS answers."""
    cache = tmp_path / "cache"
    cache.mkdir()
    monkeypatch.setenv("ANALYST_CACHE_DIR", str(cache))
    from analyst import kev
    kev._feed.cache_clear()

    class C:
        root = cache

        @staticmethod
        def nvd_day(day: str, records: list[dict], fetched_at: str):
            d = cache / "nvd"
            d.mkdir(exist_ok=True)
            snap = {"fetched_at": fetched_at, "params": {}, "records": records}
            (d / f"day_{day.replace('-', '')}.json.gz").write_bytes(gzip.compress(json.dumps(snap).encode()))

        @staticmethod
        def kev_feed(entries: list[dict], name="kev_20991231.json", version="test"):
            d = cache / "kev"
            d.mkdir(exist_ok=True)
            (d / name).write_text(json.dumps({"catalogVersion": version, "dateReleased": "x", "vulnerabilities": entries}))

        @staticmethod
        def epss_answer(day: str, cve: str, value):
            d = cache / "epss" / day
            d.mkdir(parents=True, exist_ok=True)
            (d / f"{cve}.json").write_text(json.dumps(value))
    return C


def record(cve_id, published, vendor="Acme", product="Widget", cna="psirt@acme.example", desc="A bug.",
           vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", score=9.8, refs=None, extra_affected=()):
    """A minimal NVD API 2.0 record with CNA-supplied fields."""
    affected = [{"vendor": vendor, "product": product, "defaultStatus": "affected"}]
    affected += [{"vendor": v, "product": p, "defaultStatus": "affected"} for v, p in extra_affected]
    metrics = {"cvssMetricV31": [{"source": cna, "type": "Secondary",
                                  "cvssData": {"version": "3.1", "vectorString": vector, "baseScore": score,
                                               "baseSeverity": "CRITICAL", "attackVector": "NETWORK"}}]} if vector else {}
    return {"id": cve_id, "sourceIdentifier": cna, "published": published, "lastModified": published,
            "vulnStatus": "Received", "descriptions": [{"lang": "en", "value": desc}],
            "affected": [{"source": cna, "affectedData": affected}], "metrics": metrics,
            "weaknesses": [{"source": cna, "type": "Secondary", "description": [{"lang": "en", "value": "CWE-787"}]}],
            "references": refs or []}


def kev_entry(cve, date_added, vendor="Acme", product="Widget", ransomware="Unknown"):
    return {"cveID": cve, "vendorProject": vendor, "product": product, "dateAdded": date_added,
            "knownRansomwareCampaignUse": ransomware, "dueDate": date_added, "requiredAction": "Apply updates."}
