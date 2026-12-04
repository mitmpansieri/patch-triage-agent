"""score_cves: Project 1's day-0 KEV model, with the KEV history cut at as_of.

Numbers are Project 1's, unchanged (verified bit-identical, see p1_model/PROVENANCE.md):
  percentile   share of July 2026 CVEs scoring lower (PRIMARY output)
  probability  indicative chance of a CISA KEV listing within 90 days
  tier_global  Project 1's own tier at its default capacity (4.22% of a month's CVEs)
  reasons      top-3 SHAP contributions in plain English (computed only for the top N: SHAP is slow)
Scoring a subset gives the same numbers as scoring everything (each CVE is scored on its own).

Unverified description text (injection mitigation, 2026-12-05): the description is written by the CNA and is
attacker-controllable. Project 1 reads it through two features (exploitation phrase present, description length).
For every CVE whose day-0 description contains an exploitation phrase, the SAME frozen model scores it a second
time with those sentences removed (Project 1's own drop_sentences_with): `percentile_without_wording`. Callers
flag "score relies on unverified description text" when the section would be lower without it.
"""
from __future__ import annotations

import threading

import pandas as pd

from . import kev
from .p1 import scorer
from description_leak import _phrase_names, drop_sentences_with  # noqa: E402  (on the path via scorer)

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
    res = _without_wording(res, df.drop(columns=["affected_pairs"], errors="ignore"))
    res["cna_warning"] = res["cna_status"].map(scorer.CNA_WARNING).fillna("")
    return res, {"kev_catalog": meta, "kev_cut": f"KEV entries dated before {kev_date.date()}"}


def plain(row) -> dict:
    return {"percentile_text": scorer.plain_percentile(row["percentile"]),
            "probability_text": scorer.plain_probability(row["probability_pct"])}


UNVERIFIED = "unverified CNA claim"


def _without_wording(res: pd.DataFrame, df: pd.DataFrame) -> pd.DataFrame:
    """Add wording_day0 (phrases) and percentile_without_wording (same model, exploitation sentences removed)."""
    names = df.set_index("cve_id")["description_day0"].map(_phrase_names)
    res["wording_day0"] = res["cve_id"].map(lambda c: sorted(names.get(c, set())))
    res["percentile_without_wording"] = None
    has = df[df["cve_id"].map(lambda c: bool(names.get(c)))].copy()
    if has.empty:
        return res
    has["description_day0"] = [drop_sentences_with(t, names[c]) for t, c in zip(has["description_day0"], has["cve_id"])]
    with _LOCK:
        alt = tool().score(has, explain_top=0).set_index("cve_id")["percentile"]
    res["percentile_without_wording"] = res["cve_id"].map(alt).astype(object)
    return res


def text_reliance(pct: float, pct_without, th: dict) -> dict | None:
    """'score relies on unverified description text' when removing the wording lowers the section."""
    if pct_without is None or pd.isna(pct_without):
        return None
    def level(x):
        return 2 if x >= th["patch_now_percentile"] else 1 if x >= th["watch_percentile"] else 0
    relies = level(pct_without) < level(pct)
    return {"percentile_without_wording": round(float(pct_without), 2), "relies": relies,
            "note": ("score relies on unverified description text: without the exploitation wording the percentile "
                     f"would be {float(pct_without):.2f} instead of {pct:.2f}") if relies else
                    f"exploitation wording present ({UNVERIFIED}); without it the percentile would be {float(pct_without):.2f}"}
