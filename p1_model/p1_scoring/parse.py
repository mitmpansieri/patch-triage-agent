"""COPIED from Project 1 src/build_cve_dataset.py (commit 11667eb): the NVD record parser ONLY.
Lines 30, 33-34 (constants) and 140-262 (parse_cve and helpers) verbatim. NOT copied: the downloader,
_api_key() / python-dotenv (it reads .env), KEV download, dataset building. See p1_model/PROVENANCE.md."""
from __future__ import annotations

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_SOURCE = "nvd@nist.gov"
CISA_ADP_SOURCE = "134c704f-9b21-4f2e-91b3-4a467353bcc0"   # CISA-ADP (Vulnrichment)


# 2. Parse one CVE record -> publication-day features only
# ----------------------------------------------------------------------------------------------
# Deliberately NOT read (leakage, see CLAUDE.md decision 4): cisa* fields, metrics.ssvcV203,
# references (+ tags), configurations/CPEs. They describe what happened AFTER publication.
CVSS_KEYS = ["cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"]   # preference order
V2_LEVEL = {"NONE": "NONE", "PARTIAL": "LOW", "COMPLETE": "HIGH"}
V2_AUTH = {"NONE": "NONE", "SINGLE": "LOW", "MULTIPLE": "HIGH"}


def _missing(x) -> bool:
    return x is None or str(x).strip().lower() in ("", "n/a", "na", "none", "unknown", "-")


def _pick_cvss(metrics: dict, cna: str) -> tuple[dict | None, str, str]:
    """Return (metric, version_key, cvss_source). Source order cna > other > nvd; within it v3.1>v3.0>v4.0>v2."""
    for source_kind in ("cna", "other", "nvd"):
        for key in CVSS_KEYS:
            for m in metrics.get(key, []):
                src = m.get("source", "")
                kind = "cna" if src == cna else ("nvd" if src == NVD_SOURCE else "other")
                if kind == source_kind:
                    return m, key, source_kind
    return None, "", "none"


def _cvss_features(m: dict | None, key: str) -> dict:
    """Flatten the chosen metric to one common vocabulary (v3 names; v2/v4 mapped onto them)."""
    f = dict.fromkeys(["cvss_version", "cvss_score", "cvss_vector", "attack_vector", "attack_complexity",
                       "privileges_required", "user_interaction", "scope", "conf_impact", "integ_impact",
                       "avail_impact", "exploitability_score", "impact_score"])
    if m is None:
        return f
    d = m["cvssData"]
    f.update(cvss_version=d.get("version"), cvss_score=d.get("baseScore"), cvss_vector=d.get("vectorString"),
             exploitability_score=m.get("exploitabilityScore"), impact_score=m.get("impactScore"))
    if key in ("cvssMetricV31", "cvssMetricV30"):
        f.update(attack_vector=d.get("attackVector"), attack_complexity=d.get("attackComplexity"),
                 privileges_required=d.get("privilegesRequired"), user_interaction=d.get("userInteraction"),
                 scope=d.get("scope"), conf_impact=d.get("confidentialityImpact"),
                 integ_impact=d.get("integrityImpact"), avail_impact=d.get("availabilityImpact"))
    elif key == "cvssMetricV40":    # no scope / sub-scores in v4; UI is NONE/PASSIVE/ACTIVE
        av = d.get("attackVector")
        ui = d.get("userInteraction")
        f.update(attack_vector="ADJACENT_NETWORK" if av == "ADJACENT" else av,
                 attack_complexity=d.get("attackComplexity"), privileges_required=d.get("privilegesRequired"),
                 user_interaction=None if ui is None else ("NONE" if ui == "NONE" else "REQUIRED"),
                 conf_impact=d.get("vulnConfidentialityImpact"), integ_impact=d.get("vulnIntegrityImpact"),
                 avail_impact=d.get("vulnAvailabilityImpact"))
    else:                           # v2
        uir = m.get("userInteractionRequired")
        f.update(attack_vector=d.get("accessVector"), attack_complexity=d.get("accessComplexity"),
                 privileges_required=V2_AUTH.get(d.get("authentication")),
                 user_interaction=None if uir is None else ("REQUIRED" if uir else "NONE"),
                 conf_impact=V2_LEVEL.get(d.get("confidentialityImpact")),
                 integ_impact=V2_LEVEL.get(d.get("integrityImpact")),
                 avail_impact=V2_LEVEL.get(d.get("availabilityImpact")))
    return f


def _cvss_provenance(metrics: dict, cna: str) -> dict:
    """Who supplied CVSS, and the CNA-only score (day-0 safe). Flags/ids are for analysis, NEVER model features."""
    all_m = [m for key in CVSS_KEYS for m in metrics.get(key, [])]
    sources = {m.get("source", "") for m in all_m}
    out = {"has_cna_cvss": cna in sources, "has_adp_cvss": CISA_ADP_SOURCE in sources,
           "has_nvd_cvss": NVD_SOURCE in sources,
           "cvss_cna_score": None, "cvss_cna_severity": None, "cvss_cna_vector": None, "cvss_cna_version": None}
    for key in CVSS_KEYS:                                   # v3.1 > v3.0 > v4.0 > v2, CNA only
        m = next((m for m in metrics.get(key, []) if m.get("source") == cna), None)
        if m:
            d = m["cvssData"]
            out.update(cvss_cna_score=d.get("baseScore"), cvss_cna_vector=d.get("vectorString"),
                       cvss_cna_version=d.get("version"),
                       cvss_cna_severity=d.get("baseSeverity") or m.get("baseSeverity"))   # v2: top level
            break
    return out


def _source_kind(src: str, cna: str) -> str:
    return "cna" if src == cna else "nvd" if src == NVD_SOURCE else "cisa_adp" if src == CISA_ADP_SOURCE else "other"


def _pick_cwe(weaknesses: list, cna: str) -> dict:
    """cwe / n_cwes = CNA's weakness entry ONLY (day-0). cwe_fallback* = old 'CNA else any' pick, analysis only."""
    def cwes(entries):
        out = []
        for w in entries:
            for d in w.get("description", []):
                v = d.get("value")
                if v and v not in out:
                    out.append(v)
        return out
    cna_cwes = cwes([w for w in weaknesses if w.get("source") == cna])
    fb_entry = next((w for w in weaknesses if w.get("source") == cna and cwes([w])), None) \
        or next((w for w in weaknesses if cwes([w])), None)
    return {"cwe": cna_cwes[0] if cna_cwes else "NVD-CWE-noinfo", "n_cwes": len(cna_cwes),
            "cwe_fallback": cwes([fb_entry])[0] if fb_entry else "NVD-CWE-noinfo",
            "cwe_fallback_source": _source_kind(fb_entry.get("source", ""), cna) if fb_entry else "none"}


def _pick_vendor_product(affected: list, cna: str) -> tuple[str | None, str | None]:
    """Vendor/product from the CNA's own 'affected' block (day-0 info). Prefer an entry marked affected."""
    entries = [d for a in affected if a.get("source") == cna for d in a.get("affectedData", [])]
    def is_affected(d):
        return d.get("defaultStatus") == "affected" or any(v.get("status") == "affected"
                                                            for v in d.get("versions", []))
    entries.sort(key=lambda d: not is_affected(d))     # stable: affected entries first
    for d in entries:
        vendor, product = d.get("vendor"), d.get("product")
        if not (_missing(vendor) and _missing(product)):
            return (None if _missing(vendor) else vendor.strip(), None if _missing(product) else product.strip())
    return None, None


def parse_cve(r: dict) -> dict:
    cna = r.get("sourceIdentifier", "")
    desc = next((d["value"] for d in r.get("descriptions", []) if d.get("lang") == "en"), "")
    cwe_info = _pick_cwe(r.get("weaknesses", []), cna)
    vendor, product = _pick_vendor_product(r.get("affected", []), cna)
    m, key, cvss_source = _pick_cvss(r.get("metrics", {}), cna)
    return {"cve_id": r["id"], "published": r["published"], "cna": cna, "description": desc,
            **cwe_info, "vendor": vendor, "product": product,
            "cvss_source": cvss_source, "cvss_source_id": m.get("source") if m else None,
            **_cvss_features(m, key), **_cvss_provenance(r.get("metrics", {}), cna)}
