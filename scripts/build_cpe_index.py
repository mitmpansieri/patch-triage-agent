"""Build the CPE vendor/product NAME index used by match_assets layer 3 (retrieval).

Downloads the NVD CPE dictionary (public API, no key, 5 requests / 30 s), keeps only the unique
(part, vendor, product) names with one example title, and saves data/cache/cpe/cpe_names.csv.gz.
Resumable: each page is saved under data/cache/cpe/pages/ and skipped on re-run.

This is a list of product NAMES only (no CVE data), so it has no date and cannot leak future information
into a replayed morning (beyond a product name existing; documented as negligible in PLAN.md).

Run:  .venv/bin/python scripts/build_cpe_index.py
"""
from __future__ import annotations

import gzip
import json
import re
import sys
import time
from pathlib import Path

import pandas as pd
import requests

ROOT = Path(__file__).resolve().parents[1]
OUT_DIR = ROOT / "data" / "cache" / "cpe"
PAGES = OUT_DIR / "pages"
URL = "https://services.nvd.nist.gov/rest/json/cpes/2.0"
PAGE_SIZE = 10_000
PAUSE = 6.5
HEADERS = {"User-Agent": "vuln-analyst-research/0.1 (python-requests)"}   # generic, no key, no personal data


def unescape(s: str) -> str:
    return re.sub(r"\\(.)", r"\1", s)


def fetch_page(session: requests.Session, start: int) -> dict:
    for attempt in range(8):
        try:
            r = session.get(URL, params={"resultsPerPage": PAGE_SIZE, "startIndex": start}, timeout=120)
            if r.status_code == 200:
                return r.json()
            if r.status_code not in (403, 429, 500, 502, 503, 504):
                raise RuntimeError(f"NVD CPE API returned HTTP {r.status_code}")
        except requests.RequestException as exc:
            print(f"  network error at {start}: {exc}", flush=True)
        time.sleep(min(90, PAUSE * 2 ** attempt))
    raise RuntimeError(f"CPE page {start} failed after retries")


def compact(page: dict) -> list[list[str]]:
    rows = {}
    for p in page.get("products", []):
        c = p["cpe"]
        parts = re.split(r"(?<!\\):", c["cpeName"])
        part, vendor, product, version = parts[2], unescape(parts[3]), unescape(parts[4]), unescape(parts[5])
        key = (part, vendor, product)
        if key in rows:
            continue
        title = next((t["title"] for t in c.get("titles", []) if t.get("lang") == "en"), "")
        if version not in ("*", "-", ""):
            title = re.sub(r"\s*" + re.escape(version) + r"\b.*$", "", title).strip() or title
        rows[key] = [part, vendor, product, title, str(c.get("deprecated", False))]
    return list(rows.values())


def main() -> None:
    PAGES.mkdir(parents=True, exist_ok=True)
    session = requests.Session()
    session.headers.update(HEADERS)
    first = fetch_page(session, 0)
    total = first["totalResults"]
    print(f"CPE entries: {total:,}; pages: {(total + PAGE_SIZE - 1) // PAGE_SIZE}", flush=True)
    for start in range(0, total, PAGE_SIZE):
        path = PAGES / f"{start:08d}.json.gz"
        if path.exists():
            continue
        page = first if start == 0 else fetch_page(session, start)
        path.write_bytes(gzip.compress(json.dumps(compact(page)).encode()))
        print(f"  page {start:,} saved", flush=True)
        time.sleep(PAUSE)
    rows = [r for f in sorted(PAGES.glob("*.json.gz")) for r in json.loads(gzip.decompress(f.read_bytes()))]
    df = pd.DataFrame(rows, columns=["part", "vendor", "product", "title", "deprecated"])
    df = df.sort_values("deprecated").drop_duplicates(["part", "vendor", "product"]).sort_values(["vendor", "product"])
    df.to_csv(OUT_DIR / "cpe_names.csv.gz", index=False)
    (OUT_DIR / "cpe_names.meta.json").write_text(json.dumps(
        {"source": URL, "cpe_entries": total, "unique_names": len(df),
         "built_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}, indent=2))
    print(f"saved {len(df):,} unique (part, vendor, product) names", flush=True)


if __name__ == "__main__":
    sys.exit(main())
