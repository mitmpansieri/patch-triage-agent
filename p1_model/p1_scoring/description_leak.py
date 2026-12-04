"""COPIED from Project 1 src/description_leak.py (commit 11667eb), lines 1-58 verbatim (build_description_day0,
which needs the NVD change-history cache, is not copied). See p1_model/PROVENANCE.md."""
from __future__ import annotations

import re

import pandas as pd

# Phrases that STATE exploitation. Case-insensitive except KEV (an acronym).
PHRASES = {
    "exploited in the wild": r"exploited in the wild",
    "actively exploited": r"actively exploited",
    "may have been exploited": r"may have been exploited",
    "known exploited": r"known exploited",
    "KEV": r"(?-i:\bKEV\b)",
    "aware of a report": r"aware of a report",
}
EXTRA = {  # close variants, reported separately
    "limited, targeted exploitation": r"limited,? targeted exploitation",
    "under active exploitation": r"under active exploitation",
    "exploitation in the wild": r"exploitation in the wild",
    "has/have been exploited": r"(?<!could )(?<!would )(?<!might )(?<!may )ha(?:s|ve) been exploited",
}   # "could have been exploited" (Mozilla boilerplate) and "being exploited" are hypothetical -> excluded
ALL = {**PHRASES, **EXTRA}
ANY_RE = re.compile("|".join(f"(?:{p})" for p in ALL.values()), re.IGNORECASE)


def phrase_flags(text: pd.Series, phrases: dict = ALL) -> pd.DataFrame:
    t = text.fillna("")
    return pd.DataFrame({name: t.str.contains(p, flags=re.IGNORECASE, regex=True) for name, p in phrases.items()})


def has_phrase(text: str) -> bool:
    return bool(ANY_RE.search(text or ""))


# ----------------------------------------------------------------------------------------------
# description_day0 (Decision 10): today's text, minus exploitation phrases added after publication
# ----------------------------------------------------------------------------------------------
_SENT_SPLIT = re.compile(r"(?<=[.!?])\s+")


def _phrase_names(text: str) -> set[str]:
    return {n for n, p in PHRASES.items() if re.search(p, text or "", re.IGNORECASE)}


def drop_sentences_with(text: str, names: set[str]) -> str:
    """Remove the CLAUSE containing each named phrase (e.g. ", as exploited in the wild in 2024"); if the phrase
    survives, remove the whole sentence. No mask token: a token would itself leak the label."""
    out = text or ""
    for n in names:
        p = PHRASES[n]
        out = re.sub(r"[,;:]?[^,.;:!?]*" + p + r"[^,.;:!?]*", "", out, flags=re.IGNORECASE)
    if any(re.search(PHRASES[n], out, re.IGNORECASE) for n in names):
        pats = [PHRASES[n] for n in names]
        out = " ".join(s for s in _SENT_SPLIT.split(out) if not any(re.search(q, s, re.IGNORECASE) for q in pats))
    out = re.sub(r"\s+([.,;:!?])", r"\1", out)          # tidy " ." left behind
    out = re.sub(r"(^|[.!?]\s*)[.,;:]+", r"\1", out)     # drop orphan punctuation at sentence start
    return re.sub(r"\s{2,}", " ", out).strip()
