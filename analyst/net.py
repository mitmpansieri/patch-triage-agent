"""One place for HTTP: generic User-Agent, no API keys, certifi certificates, polite retries.

Egress allowlist (2026-12-05): the tools only ever call three hard-coded HTTPS endpoints (NVD, CISA KEV, FIRST
EPSS). URLs are module constants in nvd.py / kev.py / epss.py; nothing Claude or a CVE record says can become a
URL (CVE ids reach EPSS only as a query parameter, after the server checks them against CVE-YYYY-NNNN). This
module refuses any other scheme, host or path and does not follow redirects, so even a bug elsewhere cannot make
the tools fetch an attacker's URL. (Claude Code's sandbox does not cover MCP servers, so this check is ours.)
"""
from __future__ import annotations

import time
from urllib.parse import urlsplit

import certifi
import requests

from . import config

_session: requests.Session | None = None
ALLOWED = {                                   # host -> allowed path prefix (https only, default port)
    "services.nvd.nist.gov": "/rest/json/cves/2.0",
    "www.cisa.gov": "/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "api.first.org": "/data/v1/epss",
}


class EgressError(PermissionError):
    pass


def check_url(url: str) -> None:
    u = urlsplit(url)
    if u.scheme != "https" or u.port not in (None, 443) or u.username or u.password or u.query or u.fragment:
        raise EgressError(f"refused URL (not a plain https endpoint): {url!r}")
    prefix = ALLOWED.get(u.hostname or "")
    if prefix is None or u.path != prefix:
        raise EgressError(f"refused URL (host or path not on the allowlist): {url!r}")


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
    check_url(url)
    if config.offline():
        raise OfflineError(f"offline mode: not fetching {url}")
    for attempt in range(tries):
        try:
            r = session().get(url, params=params, timeout=timeout, allow_redirects=False)
            if r.status_code == 200:
                return r.json()
            if r.status_code not in (403, 429, 500, 502, 503, 504):
                raise RuntimeError(f"{url} returned HTTP {r.status_code}")
        except requests.RequestException:
            if attempt == tries - 1:
                raise
        time.sleep(min(60, pause * 2 ** attempt))
    raise RuntimeError(f"{url}: failed after {tries} tries")
