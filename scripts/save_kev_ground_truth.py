"""Save today's CISA KEV feed (fresh download) as the evaluation ground truth, with catalog version,
download time and sha256. Labels: added to KEV within 60 days of publication.
Run: .venv/bin/python scripts/save_kev_ground_truth.py"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from analyst import kev  # noqa: E402

print(json.dumps(kev.save_ground_truth(Path(__file__).resolve().parents[1] / "eval" / "ground_truth"), indent=2))
