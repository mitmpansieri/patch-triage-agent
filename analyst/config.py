"""Where things live. Every location can be overridden by an environment variable, so tests and evaluation
replays use their own folders and never touch the live state.

  ANALYST_COMPANY_DIR   company profile (settings.toml, assets.csv, aliases.csv)   default: company/
  ANALYST_STATE_DIR     briefs, tickets, watchlist, approvals, match decisions     default: state/
  ANALYST_CACHE_DIR     NVD / KEV / EPSS / CPE downloads                           default: data/cache/
  ANALYST_FIXTURES_DIR  extra NVD-format records (evaluation: planted test CVEs)   default: none
  ANALYST_OFFLINE=1     never use the network (tests)
  ANALYST_AS_OF         replay clock: no tool may look later than this moment      default: none (live)
"""
from __future__ import annotations

import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
USER_AGENT = "vuln-analyst-research/0.1 (python-requests)"   # generic: no names, no e-mail, no key


def _dir(env: str, default: Path, create: bool = True) -> Path:
    p = Path(os.environ.get(env) or default)
    if create:
        p.mkdir(parents=True, exist_ok=True)
    return p


def company_dir() -> Path:
    return _dir("ANALYST_COMPANY_DIR", ROOT / "company", create=False)


def state_dir() -> Path:
    return _dir("ANALYST_STATE_DIR", ROOT / "state")


def publish_dir() -> Path | None:
    """The publish session's outbox: publish_run/outbox/ (console.html + artifact.json). The CISO-triggered
    /publish-console session reads only its own folder, so the copy is written INTO it (2026-12-05; no
    cross-folder reads). Only the LIVE store is copied there: replays (ANALYST_AS_OF) and any other state
    folder (tests, eval runs) never touch it, unless ANALYST_PUBLISH_DIR names a folder explicitly."""
    env = os.environ.get("ANALYST_PUBLISH_DIR")
    if env:
        return Path(env)
    if replay_as_of() or state_dir().resolve() != (ROOT / "state").resolve():
        return None
    return ROOT / "publish_run" / "outbox"


def cache_dir(sub: str = "") -> Path:
    base = _dir("ANALYST_CACHE_DIR", ROOT / "data" / "cache")
    if not sub:
        return base
    (base / sub).mkdir(parents=True, exist_ok=True)
    return base / sub


def fixtures_dir() -> Path | None:
    v = os.environ.get("ANALYST_FIXTURES_DIR")
    return Path(v) if v else None


def offline() -> bool:
    return os.environ.get("ANALYST_OFFLINE") == "1"


def replay_as_of() -> str | None:
    return os.environ.get("ANALYST_AS_OF") or None
