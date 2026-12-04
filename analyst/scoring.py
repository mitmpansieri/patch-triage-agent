"""score_cves: Project 1's day-0 KEV model, with the KEV history cut at as_of.

Numbers are Project 1's, unchanged (verified bit-identical, see p1_model/PROVENANCE.md):
  percentile   share of July 2026 CVEs scoring lower (PRIMARY output)
  probability  indicative chance of a CISA KEV listing within 90 days
  tier_global  Project 1's own tier at its default capacity (4.22% of a month's CVEs)
  reasons      top-3 SHAP contributions in plain English (computed only for the top N: SHAP is slow)
Scoring a subset gives the same numbers as scoring everything (each CVE is scored on its own).
"""
from __future__ import annotations

import threading

import pandas as pd

from . import kev
from .p1 import scorer

_TOOL: scorer.Tool | None = None
_LOCK = threading.Lock()


def tool() -> scorer.Tool:
    global _TOOL
    if _TOOL is None:
        _TOOL = scorer.Tool()
    return _TOOL


def thresholds() -> dict:
    """Project 1's tier thresholds at its default capacity, as percentiles of the reference month."""
    t = tool()
    t.set_capacity()
    return {"patch_now_percentile": round(t.percentile_of(t.threshold), 2),
            "watch_percentile": round(t.percentile_of(t.threshold_watch), 2)}


def score(df: pd.DataFrame, as_of: pd.Timestamp, tz: str, explain_top: int = 15) -> tuple[pd.DataFrame, dict]:
    if df is None or df.empty:
        return pd.DataFrame(), {}
    table, kev_date, meta = kev.kev_table(as_of, tz)
    with _LOCK:
        t = tool()
        t.kev, t.kev_date = table, kev_date
        t.set_capacity()
        res = t.score(df.drop(columns=["affected_pairs"], errors="ignore"), explain_top=explain_top)
    res = res.rename(columns={"decision": "tier_global", "probability_%": "probability_pct"})
    res["reasons"] = res[["reason_1", "reason_2", "reason_3"]].apply(lambda r: [x for x in r if x], axis=1)
    res = res.drop(columns=["reason_1", "reason_2", "reason_3"])
    res["tier_global_label"] = res["tier_global"].map(scorer.TIER_LABEL)
    res["cna_warning"] = res["cna_status"].map(scorer.CNA_WARNING).fillna("")
    return res, {"kev_catalog": meta, "kev_cut": f"KEV entries dated before {kev_date.date()}"}


def plain(row) -> dict:
    return {"percentile_text": scorer.plain_percentile(row["percentile"]),
            "probability_text": scorer.plain_probability(row["probability_pct"])}
