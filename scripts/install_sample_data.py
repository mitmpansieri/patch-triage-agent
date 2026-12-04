"""Unpack the shipped sample data (data/sample_cache.tar.gz, ~8 MB) into data/cache/, so a fresh clone can
  * run every test (none skipped for missing NVD days),
  * replay any September 2026 morning offline (eval/replay.py --offline), and
  * match assets without the ~45-minute CPE index build (scripts/build_cpe_index.py rebuilds it from NVD).

Contents (public data, downloaded 2026-12-03/04, unchanged):
  nvd/day_2026MMDD.json.gz   NVD CVE records published 31 Aug - 30 Sep 2026 (NVD, public domain)
  epss/<date>/<cve>.json     FIRST EPSS scores looked up during the September replays (api.first.org)
  kev/kev_20261204.json      CISA KEV catalog 2026.12.03 (same file as eval/ground_truth/)
  cpe/cpe_names.csv.gz       vendor/product names from the NVD CPE dictionary (built by build_cpe_index.py)
Existing files in data/cache/ are never overwritten.
  .venv/bin/python scripts/install_sample_data.py
"""
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ARCHIVE = ROOT / "data" / "sample_cache.tar.gz"
CACHE = ROOT / "data" / "cache"


def main() -> None:
    CACHE.mkdir(parents=True, exist_ok=True)
    added = kept = 0
    with tarfile.open(ARCHIVE, "r:gz") as tar:
        for m in tar.getmembers():
            if not m.isfile():
                continue
            target = CACHE / m.name
            if target.exists():
                kept += 1
                continue
            tar.extract(m, CACHE, filter="data")      # "data" filter: no absolute paths, no "..", no links
            added += 1
    print(f"data/cache/: {added} files added, {kept} already present")


if __name__ == "__main__":
    main()
