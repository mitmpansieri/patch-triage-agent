"""Rebuild the console from the LIVE saved briefs (state/) and write the publish copy into publish_run/outbox/,
without running the agent. Use after a change to the console or the publish setup.
  .venv/bin/python scripts/publish_copy.py
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from analyst import config, console  # noqa: E402

if __name__ == "__main__":
    html = console.build(config.state_dir())
    out = console.write_publish_copy(html)
    print(f"console rebuilt: {html}\npublish copy: {out}" if out else "not the live store: nothing written")
