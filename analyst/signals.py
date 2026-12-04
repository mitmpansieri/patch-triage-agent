"""cve_signals: cheap, replay-safe evidence about one CVE (no web search in v1; future extension).

  * CNA CVSS vector in words (attack vector, privileges, user interaction, ...), CNA CWE;
  * exploitation wording in the day-0 description (Project 1's phrase list and 7-day rule);
  * vendor's CISA KEV history before as_of: entries, last date, entries with known ransomware use;
  * CNA references: count, domains, links that look like public exploit code (exploit-db, packetstorm, 'poc').
Reference TAGS ('Vendor Advisory', 'Exploit', 'Patch', ...) are added by NVD analysts after publication, so they
are reported only when the NVD snapshot was taken within 2 days of as_of (live mode). In a replay they are
withheld and the output says why. (Project 1 excluded them for the same reason.)
"""
from __future__ import annotations

import re
from urllib.parse import urlparse

import pandas as pd

from . import kev, nvd
from .p1 import scorer
from description_leak import PHRASES, _phrase_names  # noqa: E402  (on the path via scorer)

TAG_WINDOW_DAYS = 2
EXPLOIT_URL = re.compile(r"exploit-db|packetstormsecurity|/poc\b|proof[-_]of[-_]concept|/exploits?/", re.I)


def vector_in_words(vector: str | None) -> dict:
    if not isinstance(vector, str) or not vector:      # CNA gave no CVSS: pandas stores a missing value (NaN)
        return {}
    out = {}
    for part in vector.split("/"):
        if ":" not in part:
            continue
        k, v = part.split(":", 1)
        k = {"VC": "C", "VI": "I", "VA": "A"}.get(k, k)
        if k in scorer.LETTERS and scorer.LETTERS[k][0] not in out:
            name, m = scorer.LETTERS[k]
            out[name] = m.get(v, v)
    return out


def cve_signals(cve_id: str, as_of: pd.Timestamp, tz: str) -> dict:
    df, entry, note = nvd.get_cve(cve_id, as_of)
    if df is None:
        return {"cve_id": cve_id.upper(), "error": note}
    row = df.iloc[0]
    r, fetched_at = entry["record"], pd.Timestamp(entry["fetched_at"])
    fetched_at = fetched_at.tz_localize("UTC") if fetched_at.tzinfo is None else fetched_at
    cna = r.get("sourceIdentifier", "")
    refs = [x for x in r.get("references", []) if x.get("source") == cna]
    published = nvd._published(r)
    live = (fetched_at - as_of).total_seconds() <= TAG_WINDOW_DAYS * 86400
    out = {
        "cve_id": row["cve_id"], "published": str(published), "days_since_published": round((as_of - published).total_seconds() / 86400, 1),
        "cna": scorer.org_name(cna), "vendor": row["vendor"], "product": row["product"],
        "cna_cvss": None if pd.isna(row["cvss_cna_score"]) else float(row["cvss_cna_score"]),
        "cvss_in_words": vector_in_words(row["cvss_cna_vector"]), "cwe": row["cwe"],
        "exploitation_wording_day0": sorted(_phrase_names(row["description_day0"])),
        "day0_note": row.get("day0_note", ""),
        "vendor_kev_history": kev.vendor_history(row["vendor"], as_of, tz),
        "cna_references": {"count": len(refs), "domains": sorted({urlparse(x["url"]).netloc for x in refs})[:10],
                           "exploit_like_links": [x["url"] for x in refs if EXPLOIT_URL.search(x["url"])][:5]},
    }
    if live:
        tags = sorted({t for x in refs for t in x.get("tags", [])})
        out["cna_references"]["tags"] = tags
    else:
        out["cna_references"]["tags"] = None
        out["cna_references"]["tags_note"] = (f"withheld: NVD snapshot taken {fetched_at.date()}, after as_of "
                                              f"{as_of.date()}; tags are added by NVD analysts later and would leak")
    return out
