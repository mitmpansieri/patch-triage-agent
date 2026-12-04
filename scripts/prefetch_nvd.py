"""Download (and cache) NVD snapshots for the given UTC days. Run: .venv/bin/python scripts/prefetch_nvd.py 2026-09-14 ..."""
import sys
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from analyst import nvd  # noqa: E402

for d in sys.argv[1:]:
    snap = nvd.load_day(date.fromisoformat(d))
    print(d, len(snap["records"]), "records, fetched", snap["fetched_at"], flush=True)
