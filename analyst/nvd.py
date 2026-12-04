"""fetch_new_cves: the CVEs published in a time window, as Project 1's parser sees them.

Source: NVD CVE API 2.0 (public, no key). Each UTC day is downloaded once and cached as a snapshot
(data/cache/nvd/day_YYYYMMDD.json.gz, same format as Project 1's cache, with the time it was fetched).

Leakage protection (as_of):
  * the window never ends after as_of;
  * only CNA-supplied, publication-day fields are used (Project 1's parse_cve); NVD/CISA enrichment and CPE
    configurations, which are added later, are never read;
  * Project 1's day-0 rule: if the snapshot was fetched more than 7 days after publication, exploitation
    wording is removed from the description (it may have been added later);
  * residual risk (stated as a limitation): a CNA can edit its own record after publication, and CVEs
    rejected later are missing from the API.
"""
from __future__ import annotations

import gzip
import json
import time
from datetime import date, datetime, timedelta, timezone
from functools import lru_cache

import pandas as pd

from . import config, net
from .p1 import scorer

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAUSE = 6.5           # public rate limit without a key: 5 requests per rolling 30 s
CVE_RE = r"^CVE-\d{4}-\d{4,}$"


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _query(params: dict) -> list[dict]:
    records, total, start = [], None, 0
    while total is None or start < total:
        page = net.get_json(NVD_URL, {**params, "startIndex": start, "resultsPerPage": 2000})
        total = page["totalResults"]
        records += [v["cve"] for v in page.get("vulnerabilities", [])]
        start += 2000
        if start < total:
            time.sleep(PAUSE)
    return records


def load_day(d: date) -> dict:
    """Snapshot of every CVE published on UTC day d: {'fetched_at', 'params', 'records'}. Cached forever."""
    path = config.cache_dir("nvd") / f"day_{d:%Y%m%d}.json.gz"
    if path.exists():
        return json.loads(gzip.decompress(path.read_bytes()))
    params = {"pubStartDate": f"{d:%Y-%m-%d}T00:00:00.000", "pubEndDate": f"{d:%Y-%m-%d}T23:59:59.999", "noRejected": ""}
    snap = {"fetched_at": _now(), "params": params, "records": _query(params)}
    if d < datetime.now(timezone.utc).date():          # never cache a day that is still in progress
        path.write_bytes(gzip.compress(json.dumps(snap).encode()))
    return snap


def load_one(cve_id: str) -> dict:
    """Snapshot for one CVE id (cached)."""
    path = config.cache_dir("nvd") / f"cve_{cve_id}.json.gz"
    if path.exists():
        return json.loads(gzip.decompress(path.read_bytes()))
    snap = {"fetched_at": _now(), "params": {"cveId": cve_id}, "records": _query({"cveId": cve_id})}
    path.write_bytes(gzip.compress(json.dumps(snap).encode()))
    return snap


def _fixture_snapshots() -> list[dict]:
    """Evaluation only: extra NVD-format records (e.g. planted prompt-injection CVEs)."""
    folder = config.fixtures_dir()
    if not folder or not folder.exists():
        return []
    return [json.loads(p.read_text()) for p in sorted(folder.glob("*.json"))]


def _published(r: dict) -> pd.Timestamp:
    return pd.Timestamp(r["published"]).tz_localize("UTC") if pd.Timestamp(r["published"]).tzinfo is None \
        else pd.Timestamp(r["published"]).tz_convert("UTC")


def affected_pairs(r: dict) -> list[tuple[str, str]]:
    """ALL (vendor, product) pairs from the CNA's own 'affected' block, for asset matching.
    (Project 1's parser keeps only the first pair, which is right for scoring but would miss e.g. a Microsoft
    CVE listing Windows 11 first and Windows Server second.)"""
    cna = r.get("sourceIdentifier", "")
    out = []
    for a in r.get("affected", []):
        if a.get("source") != cna:
            continue
        for d in a.get("affectedData", []):
            v, p = (d.get("vendor") or "").strip(), (d.get("product") or "").strip()
            if (v or p) and (v, p) not in out:
                out.append((v, p))
    return out


@lru_cache(maxsize=16)
def window(since_iso: str, until_iso: str) -> tuple[pd.DataFrame, dict]:
    """All CVEs with since <= published < until. Returns (parsed DataFrame, {cve_id: raw record + fetched_at})."""
    since, until = pd.Timestamp(since_iso), pd.Timestamp(until_iso)
    snaps = []
    d = since.date()
    while d <= until.date():
        snaps.append(load_day(d))
        d += timedelta(days=1)
    snaps += _fixture_snapshots()
    frames, raw = [], {}
    for snap in snaps:
        recs = [r for r in snap["records"] if since <= _published(r) < until and r["id"] not in raw]
        if not recs:
            continue
        for r in recs:
            raw[r["id"]] = {"record": r, "fetched_at": snap["fetched_at"]}
        frames.append(scorer.records_to_df(recs, snap["fetched_at"]))
    if not frames:
        return pd.DataFrame(), {}
    df = pd.concat(frames, ignore_index=True).drop_duplicates("cve_id")
    df["affected_pairs"] = df["cve_id"].map(lambda c: affected_pairs(raw[c]["record"]))
    return df.sort_values("published").reset_index(drop=True), raw


def get_cve(cve_id: str, as_of: pd.Timestamp) -> tuple[pd.DataFrame | None, dict | None, str]:
    """One CVE as of a date. Returns (parsed row, raw entry, note). Refuses CVEs published after as_of."""
    cve_id = cve_id.strip().upper()
    for (s, u), _ in list(_WINDOW_INDEX.items()):
        df, raw = window(s, u)
        if cve_id in raw and _published(raw[cve_id]["record"]) < as_of:
            return df[df["cve_id"] == cve_id], raw[cve_id], ""
    snap = load_one(cve_id)
    if not snap["records"]:
        return None, None, f"{cve_id} not found in NVD."
    r = snap["records"][0]
    if _published(r) >= as_of:
        return None, None, f"{cve_id} was published after as_of ({as_of.isoformat()}); not visible on that morning."
    df = scorer.records_to_df([r], snap["fetched_at"])
    df["affected_pairs"] = [affected_pairs(r)]
    return df, {"record": r, "fetched_at": snap["fetched_at"]}, ""


_WINDOW_INDEX: dict[tuple[str, str], bool] = {}


def fetch_window(since: pd.Timestamp, until: pd.Timestamp) -> tuple[pd.DataFrame, dict]:
    key = (since.isoformat(), until.isoformat())
    _WINDOW_INDEX[key] = True
    return window(*key)
