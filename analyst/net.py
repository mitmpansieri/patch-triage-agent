"""One place for HTTP: generic User-Agent, no API keys, certifi certificates, polite retries."""
from __future__ import annotations

import time

import certifi
import requests

from . import config

_session: requests.Session | None = None


class OfflineError(RuntimeError):
    pass


def session() -> requests.Session:
    global _session
    if _session is None:
        _session = requests.Session()
        _session.headers["User-Agent"] = config.USER_AGENT
        _session.verify = certifi.where()
    return _session


def get_json(url: str, params: dict | None = None, timeout: int = 60, tries: int = 6, pause: float = 6.5) -> dict:
    if config.offline():
        raise OfflineError(f"offline mode: not fetching {url}")
    for attempt in range(tries):
        try:
            r = session().get(url, params=params, timeout=timeout)
            if r.status_code == 200:
                return r.json()
            if r.status_code not in (403, 429, 500, 502, 503, 504):
                raise RuntimeError(f"{url} returned HTTP {r.status_code}")
        except requests.RequestException:
            if attempt == tries - 1:
                raise
        time.sleep(min(60, pause * 2 ** attempt))
    raise RuntimeError(f"{url}: failed after {tries} tries")
