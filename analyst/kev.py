"""CISA Known Exploited Vulnerabilities (KEV): kev_status and the KEV table the scorer uses.

Source: CISA's public KEV JSON feed, downloaded at most once a day (data/cache/kev/kev_YYYYMMDD.json).
Leakage protection: an entry counts only if dateAdded is STRICTLY BEFORE as_of's local date (CISA adds entries
during the US working day, so an entry dated "today" may not exist yet at 08:00).
Known small leak (stated): CISA can update an entry's ransomware flag later; the feed keeps only the latest value.
"""
from __future__ import annotations

import hashlib
import json
import shutil
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

import pandas as pd

from . import clock, config, net
from .p1 import scorer

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def _latest_cached() -> Path | None:
    files = sorted(config.cache_dir("kev").glob("kev_*.json"))
    return files[-1] if files else None


def ensure_feed() -> tuple[Path, str]:
    """Path of today's KEV feed (download if needed) and a note. Falls back to the newest cached copy."""
    today = datetime.now(timezone.utc).strftime("%Y%m%d")
    path = config.cache_dir("kev") / f"kev_{today}.json"
    if path.exists():
        return path, ""
    try:
        feed = net.get_json(KEV_URL, timeout=60, tries=3)
        path.write_text(json.dumps(feed))
        meta = {"downloaded_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "catalogVersion": feed.get("catalogVersion"), "dateReleased": feed.get("dateReleased"),
                "count": len(feed.get("vulnerabilities", []))}
        path.with_suffix(".meta.json").write_text(json.dumps(meta, indent=2))
        return path, ""
    except Exception as exc:                       # offline or CISA down: newest cache beats nothing
        old = _latest_cached()
        if old is None:
            raise RuntimeError(f"no KEV feed available: {exc}") from exc
        return old, f"using cached KEV feed {old.name} (download failed or offline)"


@lru_cache(maxsize=4)
def _feed(path_str: str) -> dict:
    return json.loads(Path(path_str).read_text())


def feed() -> tuple[dict, dict]:
    path, note = ensure_feed()
    f = _feed(str(path))
    meta = {"catalog_version": f.get("catalogVersion"), "date_released": f.get("dateReleased"),
            "file": path.name, "note": note}
    return f, meta


def entries_before(as_of: pd.Timestamp, tz: str) -> tuple[list[dict], dict]:
    f, meta = feed()
    cutoff = clock.local_date(as_of, tz).isoformat()
    return [v for v in f.get("vulnerabilities", []) if v.get("dateAdded", "9999") < cutoff], meta


def kev_table(as_of: pd.Timestamp, tz: str) -> tuple[pd.DataFrame, pd.Timestamp, dict]:
    """The KEV table in Project 1's format, cut at as_of; plus the 'snapshot date' the scorer reports."""
    rows, meta = entries_before(as_of, tz)
    return scorer.kev_from_records(rows), pd.Timestamp(clock.local_date(as_of, tz)), meta


def kev_status(cve_id: str, as_of: pd.Timestamp, tz: str, published: str | None = None) -> dict:
    cve_id = cve_id.strip().upper()
    rows, meta = entries_before(as_of, tz)
    hit = next((v for v in rows if v.get("cveID", "").upper() == cve_id), None)
    out = {"cve_id": cve_id, "as_of_date": clock.local_date(as_of, tz).isoformat(), "in_kev": hit is not None,
           "catalog": meta}
    if hit:
        out.update(date_added=hit.get("dateAdded"), ransomware=hit.get("knownRansomwareCampaignUse"),
                   vendor=hit.get("vendorProject"), product=hit.get("product"), due_date_cisa=hit.get("dueDate"),
                   required_action=hit.get("requiredAction"))
        if published:
            out["days_publication_to_kev"] = (pd.Timestamp(hit["dateAdded"]) - pd.Timestamp(published[:10])).days
    return out


def vendor_history(vendor: str | None, as_of: pd.Timestamp, tz: str) -> dict:
    """Vendor's KEV history before as_of (Project 1's vendor key cleaning): count, last date, ransomware count."""
    from .p1 import scorer as _s  # noqa: F401  (scorer puts features on the path)
    from features import KEV_VENDOR_ALIASES, clean_vendor
    if not vendor:
        return {"vendor_key": None, "kev_entries": 0, "last_added": None, "ransomware_known": 0}
    rows, _ = entries_before(as_of, tz)
    key = clean_vendor(pd.Series([vendor])).replace(KEV_VENDOR_ALIASES).iloc[0]
    if pd.isna(key):
        return {"vendor_key": None, "kev_entries": 0, "last_added": None, "ransomware_known": 0}
    df = pd.DataFrame(rows)
    if df.empty:
        return {"vendor_key": key, "kev_entries": 0, "last_added": None, "ransomware_known": 0}
    df["vkey"] = clean_vendor(df["vendorProject"]).replace(KEV_VENDOR_ALIASES)
    mine = df[df["vkey"] == key]
    return {"vendor_key": key, "kev_entries": int(len(mine)),
            "last_added": None if mine.empty else str(mine["dateAdded"].max()),
            "ransomware_known": int((mine["knownRansomwareCampaignUse"].str.lower() == "known").sum())}


def save_ground_truth(dest: Path) -> dict:
    """Evaluation labels: a FRESH download of today's KEV feed, saved with catalog version, download time, sha256."""
    path, note = ensure_feed()
    if note:
        raise RuntimeError("ground truth needs a fresh download, not a cached copy: " + note)
    dest.mkdir(parents=True, exist_ok=True)
    target = dest / path.name
    shutil.copyfile(path, target)
    f = json.loads(target.read_text())
    meta = {"file": target.name, "source": KEV_URL,
            "downloaded_at": json.loads(path.with_suffix(".meta.json").read_text())["downloaded_at"],
            "catalogVersion": f.get("catalogVersion"), "dateReleased": f.get("dateReleased"),
            "count": len(f.get("vulnerabilities", [])), "sha256": hashlib.sha256(target.read_bytes()).hexdigest(),
            "label_rule": "positive = CVE added to KEV within 60 days of its NVD publication (same window for every "
                          "replayed morning)"}
    (dest / (target.stem + ".meta.json")).write_text(json.dumps(meta, indent=2))
    return meta
