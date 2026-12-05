"""Build the CISO Console HTML from a state folder.

  .venv/bin/python scripts/build_console.py                                  # state/ -> state/console.html
  .venv/bin/python scripts/build_console.py --state eval/runs/pilot/seq1/state --out /tmp/x.html
  .venv/bin/python scripts/build_console.py --demo --state <replay state>     # -> docs/index.html (GitHub Pages)
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from analyst import console  # noqa: E402

REPO_URL = "https://github.com/mitmpansieri/patch-triage-agent"    # shown on the public demo only ("What is this?")


def collected_tests() -> int | None:
    """pytest's own count of the suite (collect only: nothing is run). None if pytest cannot collect."""
    import re
    import subprocess
    r = subprocess.run([sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider", "tests"], cwd=ROOT,
                       capture_output=True, text=True, timeout=300)
    m = re.search(r"(\d+) tests? collected", r.stdout)
    return int(m.group(1)) if m and r.returncode == 0 else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--state", default=None)
    ap.add_argument("--out", default=None)
    ap.add_argument("--demo", action="store_true", help="public demo with saved data -> docs/index.html")
    ap.add_argument("--max-briefs", type=int, default=20)
    a = ap.parse_args()
    out = a.out or (ROOT / "docs" / "index.html" if a.demo else None)
    tests = console._test_summary(collected_tests()) if a.demo else None      # Proof tile on GitHub Pages (state/ is gitignored)
    p = console.build(a.state, out, mode="demo" if a.demo else "local", max_briefs=a.max_briefs,
                      repo_url=REPO_URL if a.demo else None, tests=tests)
    print(p, p.stat().st_size, "bytes")


if __name__ == "__main__":
    main()
