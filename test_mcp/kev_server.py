"""Feasibility-test MCP server (stdio) exposing ONE tool: kev_lookup(cve_id).

Downloads CISA's public Known Exploited Vulnerabilities (KEV) JSON feed,
caches it next to this file, and answers whether a CVE is listed.
"""

import json
import re
import ssl
import time
import urllib.request
from pathlib import Path

from mcp.server.mcpserver import MCPServer

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
CACHE_FILE = Path(__file__).resolve().parent / "kev_cache.json"
CACHE_MAX_AGE_SECONDS = 24 * 3600
CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$")

server = MCPServer(name="kev")


def _ssl_context() -> ssl.SSLContext:
    # python.org macOS builds may lack system CA certs; use certifi if present.
    try:
        import certifi

        return ssl.create_default_context(cafile=certifi.where())
    except ImportError:
        return ssl.create_default_context()


def _load_feed() -> tuple[dict, str]:
    """Return (feed, source) where source describes cache vs. fresh download."""
    if CACHE_FILE.exists() and time.time() - CACHE_FILE.stat().st_mtime < CACHE_MAX_AGE_SECONDS:
        return json.loads(CACHE_FILE.read_text()), "cache"
    try:
        req = urllib.request.Request(KEV_URL, headers={"User-Agent": "kev-lookup-mcp/0.1"})
        with urllib.request.urlopen(req, timeout=30, context=_ssl_context()) as resp:
            raw = resp.read()
        feed = json.loads(raw)
        CACHE_FILE.write_bytes(raw)
        return feed, "download"
    except Exception as exc:
        if CACHE_FILE.exists():  # stale cache beats nothing
            return json.loads(CACHE_FILE.read_text()), f"stale cache (download failed: {exc})"
        raise RuntimeError(f"Could not download KEV feed and no cache exists: {exc}") from exc


@server.tool()
def kev_lookup(cve_id: str) -> dict:
    """Check whether a CVE is in CISA's Known Exploited Vulnerabilities (KEV) catalog.

    Args:
        cve_id: A CVE identifier such as "CVE-2024-3400".

    Returns whether it is listed, plus dateAdded and knownRansomwareCampaignUse if so.
    """
    cve = cve_id.strip().upper()
    if not CVE_PATTERN.match(cve):
        return {"cve_id": cve_id, "error": "Not a valid CVE id (expected CVE-YYYY-NNNN)."}

    feed, source = _load_feed()
    meta = {
        "catalog_version": feed.get("catalogVersion"),
        "catalog_released": feed.get("dateReleased"),
        "data_source": source,
    }
    for vuln in feed.get("vulnerabilities", []):
        if vuln.get("cveID", "").upper() == cve:
            return {
                "cve_id": cve,
                "in_kev": True,
                "dateAdded": vuln.get("dateAdded"),
                "knownRansomwareCampaignUse": vuln.get("knownRansomwareCampaignUse"),
                "vendor": vuln.get("vendorProject"),
                "product": vuln.get("product"),
                **meta,
            }
    return {"cve_id": cve, "in_kev": False, **meta}


if __name__ == "__main__":
    server.run("stdio")
