"""Project 1 deploy-model scorer, adapted from Project 1 ciso_tool.py (commit 11667eb).

Everything that computes a number is copied unchanged: Tool.__init__ / set_capacity / cna_status / score /
explain, reason_text, records_to_df, the plain-language helpers and tier labels. The ONLY changes:
  1. paths point to p1_model/ (models/, data/);
  2. the KEV table is passed in (`kev`, `kev_date`) instead of "newest kev_*.csv in data/raw", so Project 2
     can give the model a KEV table already cut at `as_of`. Default = the pinned Project 1 snapshot
     kev_20261120.csv, which reproduces Project 1 exactly;
  3. SHAP explanations use a fixed seed (Project 1 passed seed=None, so its reasons could change from run to
     run). Scores, percentiles, probabilities and tiers do not use randomness and are unaffected;
  4. no network code (NVD fetching is Project 2's analyst/nvd.py; CNA names refresh is not needed).
p1_model/verify_equivalence.py checks this file against Project 1 on the cached 2026-09-08 day.
"""
from __future__ import annotations

import hashlib
import json
import sys
from datetime import datetime
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))                    # the copied modules import each other by plain name
from description_leak import _phrase_names, drop_sentences_with   # noqa: E402
from features import CATEGORICAL, load_kev_raw                    # noqa: E402
from parse import parse_cve                                       # noqa: E402
from tabular import build_X                                       # noqa: E402

P1 = HERE.parent
MODELS = P1 / "models"
DATA = P1 / "data"
PINNED_KEV = DATA / "kev_20261120.csv"
SOURCES_CSV = DATA / "nvd_sources.csv"
SHAP_SEED = 0

BUDGET_SHARE = 0.0422                 # 110 / (93,842 dev CVEs / 36 months): the evaluated volume-scaled policy
WATCH_MULT = 3.5                      # default WATCH list size = 3.5 x capacity
VOLUME_MONTHS = ("2026-05", "2026-06", "2026-07")   # trailing 3 complete labelled months -> expected CVEs per month
DAY0_GRACE_DAYS = 7                   # phrases in descriptions fetched later than this are not provably day-0

LETTERS = {
    "AV": ("attack vector", {"N": "network", "A": "adjacent network", "L": "local", "P": "physical"}),
    "AC": ("attack complexity", {"L": "low", "H": "high"}),
    "PR": ("privileges required", {"N": "none", "L": "low", "H": "high"}),
    "UI": ("user interaction", {"N": "none", "R": "required", "P": "passive", "A": "active"}),
    "S": ("scope", {"U": "unchanged", "C": "changed"}),
    "C": ("confidentiality impact", {"H": "high", "L": "low", "N": "none"}),
    "I": ("integrity impact", {"H": "high", "L": "low", "N": "none"}),
    "A": ("availability impact", {"H": "high", "L": "low", "N": "none"}),
    "AT": ("attack requirements (v4)", {"N": "none", "P": "present"}),
}

# ------------------------------------------------------------------ CNA identifier -> organisation name
_NAMES: dict[str, str] = {}


def load_source_names() -> dict[str, str]:
    if not _NAMES and SOURCES_CSV.exists():
        s = pd.read_csv(SOURCES_CSV, keep_default_na=False)
        _NAMES.update(dict(zip(s["identifier"], s["name"])))
    return _NAMES


def org_name(identifier) -> str:
    """'3c1d8aa1-...' -> 'Ivanti'; unknown identifiers are shown as they are."""
    if identifier is None or (isinstance(identifier, float) and np.isnan(identifier)):
        return "(unknown)"
    return load_source_names().get(str(identifier).lower(), str(identifier))


def kev_from_records(rows: list[dict]) -> pd.DataFrame:
    """CISA KEV JSON 'vulnerabilities' -> the same table load_kev_raw() builds from the CSV."""
    import io
    df = pd.DataFrame(rows, columns=["cveID", "vendorProject", "product", "dateAdded"])
    buf = io.StringIO()
    df.to_csv(buf, index=False)
    buf.seek(0)
    return load_kev_raw(buf)


# ------------------------------------------------------------------ model bundle
class Tool:
    def __init__(self, kev: pd.DataFrame | None = None, kev_date: pd.Timestamp | None = None):
        meta = json.loads((MODELS / "deploy_models.json").read_text())
        assert hashlib.sha256((MODELS / "deploy_hgb.joblib").read_bytes()).hexdigest() == meta["sha256"]["hgb"], \
            "deploy model file does not match its recorded sha256"
        self.model = joblib.load(MODELS / "deploy_hgb.joblib")
        self.cal = joblib.load(MODELS / "calibrator_deploy.joblib")
        self.ref = np.sort(pd.read_csv(MODELS / "demo_reference_2026-07.csv")["score"].to_numpy())
        mo = pd.read_csv(DATA / "00_evo_monthly.csv").set_index("month")
        self.volume_default = float(mo.loc[list(VOLUME_MONTHS), "cves"].mean())     # 8,216 CVEs / month
        self.volume = self.volume_default
        self.set_capacity()
        if kev is None:                                   # pinned Project 1 snapshot
            self.kev_path = PINNED_KEV
            kev_date = pd.Timestamp(datetime.strptime(PINNED_KEV.stem.split("_")[1], "%Y%m%d"))
            kev = load_kev_raw(PINNED_KEV)
        self.kev_date = pd.Timestamp(kev_date)
        self.kev = kev
        head = pd.read_csv(MODELS / "shap_background.csv", nrows=0).columns
        self.bg = pd.read_csv(MODELS / "shap_background.csv", dtype={c: str for c in CATEGORICAL}, keep_default_na=False,
                              na_values={c: [""] for c in head if c not in CATEGORICAL})
        self.meta = meta
        self.base_rate = meta["positives"] / meta["n"]       # 613 / 196,403 = 0.31% of CVEs listed in KEV within 90 d
        enc = self.model["pre"].named_transformers_["hc"]
        i = list(enc.feature_names_in_).index("cna")
        infreq = set() if enc.infrequent_categories_[i] is None else set(enc.infrequent_categories_[i])
        self.cna_seen = {str(c) for c in enc.categories_[i]}
        self.cna_learned = self.cna_seen - {str(c) for c in infreq}
        load_source_names()

    def set_capacity(self, capacity: float | None = None, watch: float | None = None, volume: float | None = None) -> "Tool":
        self.volume = self.volume_default if volume is None else float(volume)
        self.share_patch = BUDGET_SHARE if capacity is None else min(1.0, capacity / self.volume)
        self.capacity = self.share_patch * self.volume
        self.watch = WATCH_MULT * self.capacity if watch is None else float(watch)
        self.share_watch = min(1.0, self.share_patch + self.watch / self.volume)
        self.threshold = float(np.quantile(self.ref, 1 - self.share_patch))
        self.threshold_watch = float(np.quantile(self.ref, 1 - self.share_watch))
        return self

    def percentile_of(self, score: float) -> float:
        return float(100 * np.searchsorted(self.ref, score, side="left") / len(self.ref))

    def cna_status(self, cna) -> str:
        """'learned' (>= 100 training CVEs), 'rare' (seen, < 100) or 'unseen' (never in training)."""
        c = str(cna).lower()
        return "learned" if c in self.cna_learned else "rare" if c in self.cna_seen else "unseen"

    # -------------------------------------------------------------- scoring (unchanged from Project 1)
    def score(self, df: pd.DataFrame, explain_top: int | None = None) -> pd.DataFrame:
        """df = parsed CVEs (training columns). Returns one row per CVE, ranked by score."""
        df = df.reset_index(drop=True)
        X = build_X(df, self.kev)
        s = self.model.predict_proba(X)[:, 1]
        x = np.log(np.clip(s, 1e-7, 1 - 1e-7) / (1 - np.clip(s, 1e-7, 1 - 1e-7)))
        out = pd.DataFrame({
            "cve_id": df["cve_id"], "published": df["published"].dt.strftime("%Y-%m-%d"),
            "vendor": df["vendor"].fillna("(not stated)"), "product": df["product"].fillna(""),
            "cna": df["cna"].map(org_name), "cna_status": df["cna"].map(self.cna_status), "cna_cvss": df["cvss_cna_score"],
            "cvss_vector": df["cvss_cna_vector"].fillna(""), "score": s,
            "percentile": 100 * np.searchsorted(self.ref, s, side="left") / len(self.ref),
            "probability_%": 100 * self.cal.predict_proba(x.reshape(-1, 1))[:, 1],
            "x_base_rate": self.cal.predict_proba(x.reshape(-1, 1))[:, 1] / self.base_rate,
            "decision": np.select([s >= self.threshold, s >= self.threshold_watch], ["PATCH NOW", "WATCH"], "MONITOR"),
            "notes": df.get("day0_note", pd.Series("", index=df.index)).fillna(""),
        })
        late = df["published"].dt.normalize() > self.kev_date
        out.loc[late, "notes"] = (out.loc[late, "notes"] + " KEV snapshot older than publication: vendor history may miss "
                                  "the newest KEV entries.").str.strip()
        order = np.argsort(-s, kind="stable")
        n_exp = len(df) if explain_top is None else min(explain_top, len(df))
        idx = order[:n_exp]
        reasons = self.explain(X.iloc[idx]) if n_exp else []
        for j in range(3):
            out[f"reason_{j + 1}"] = ""
            out.loc[idx, f"reason_{j + 1}"] = [r[j] if len(r) > j else "" for r in reasons]
        out = out.iloc[order].reset_index(drop=True)
        out.insert(0, "rank", np.arange(1, len(out) + 1))
        return out

    def explain(self, X: pd.DataFrame) -> list[list[str]]:
        import shap
        cols = list(X.columns)
        cat = [c for c in cols if not pd.api.types.is_numeric_dtype(X[c])]
        bg = self.bg[cols].copy()
        for c in cat:
            bg[c] = bg[c].astype(str)
        both = pd.concat([X.astype({c: str for c in cat}), bg], ignore_index=True)
        cats = {c: pd.Index(both[c].astype(str).unique()) for c in cat}
        dtypes = X.dtypes.to_dict()

        def enc(df):
            A = df.copy()
            for c in cat:
                A[c] = cats[c].get_indexer(df[c].astype(str))
            return A.astype(float).to_numpy()

        def dec(A):
            df = pd.DataFrame(A, columns=cols)
            for c in cat:
                df[c] = cats[c].to_numpy()[df[c].astype(int)]
            return df.astype(dtypes)

        f = lambda A: self.model["clf"]._raw_predict(self.model["pre"].transform(dec(A))).ravel()
        ex = shap.PermutationExplainer(f, shap.maskers.Independent(enc(bg), max_samples=100), seed=SHAP_SEED)  # change 3
        r = ex(enc(X), max_evals=500, silent=True)
        out = []
        for i in range(len(X)):
            v = pd.Series(r.values[i], index=cols)
            top = v.reindex(v.abs().sort_values(ascending=False).index[:3])
            out.append([reason_text(c, X.iloc[i][c], val) for c, val in top.items()])
        return out


def _strength(v: float) -> str:
    a = abs(v)
    return ("strongly " if a >= 1 else "moderately " if a >= 0.4 else "slightly ") + ("raises" if v > 0 else "lowers")


def reason_text(feat: str, value, shap_value: float) -> str:
    """One SHAP contribution in plain words: '<fact> -> strongly raises risk'."""
    if feat == "vendor_key":
        fact = f"vendor not stated (publisher {org_name(str(value)[4:])})" if str(value).startswith("cna:") else f"vendor '{value}'"
    elif feat == "cna":
        fact = f"published by CNA {org_name(value)}"
    elif feat == "cwe":
        fact = f"weakness {value}" if value != "NVD-CWE-noinfo" else "no weakness (CWE) given by the CNA"
    elif feat == "cvss_cna_score":
        fact = "no CVSS score from the CNA" if pd.isna(value) else f"CNA CVSS score {float(value):.1f}"
    elif feat == "has_cna_cvss":
        fact = "CNA gave a CVSS score" if value else "CNA gave no CVSS score"
    elif feat == "n_cwes":
        fact = f"{int(value)} CWE(s) given by the CNA"
    elif feat == "phrase_day0":
        fact = "description says it is exploited (day 0)" if value else "no exploitation wording in the description"
    elif feat == "desc_len":
        fact = f"description length {int(value):,} characters"
    elif feat == "vendor_kev_log_all":
        fact = f"vendor has {int(round(np.expm1(value))):,} earlier CISA KEV entries"
    elif feat == "vendor_kev_log_365":
        fact = f"vendor had {int(round(np.expm1(value))):,} KEV entries in the year before publication"
    elif feat == "vendor_kev_days_since":
        fact = "vendor never in KEV before" if value >= 3650 else f"vendor's last KEV entry {int(value)} days before publication"
    elif feat == "vendor_kev_any":
        fact = "vendor already in KEV" if value else "vendor never in KEV"
    elif feat == "product_kev_log_all":
        fact = f"product has {int(round(np.expm1(value))):,} earlier KEV entries"
    elif feat.startswith("cvss_") and feat[5:] in LETTERS:
        name, m = LETTERS[feat[5:]]
        fact = f"no CNA CVSS vector ({name})" if value in ("none", "", None) else f"{name}: {m.get(value, value)}"
    else:
        fact = f"{feat} = {value}"
    return f"{fact} -> {_strength(shap_value)} risk"


def records_to_df(records: list[dict], fetched_at: str) -> pd.DataFrame:
    """Same parser as training. Strict day-0 text: NVD returns TODAY's description; if it was fetched more than
    7 days after publication, exploitation phrases cannot be proven day-0 and are removed (Decision 10c rule)."""
    df = pd.DataFrame([parse_cve(r) for r in records])
    df["published"] = pd.to_datetime(df["published"])
    for c in ["cvss_score", "cvss_cna_score"]:
        df[c] = pd.to_numeric(df[c], errors="coerce")
    age = (pd.Timestamp(fetched_at).tz_localize(None) - df["published"]).dt.days
    names = df["description"].map(_phrase_names)
    strip = (age > DAY0_GRACE_DAYS) & names.map(bool)
    df["description_day0"] = [drop_sentences_with(t, n) if s else t for t, n, s in zip(df["description"], names, strip)]
    df["day0_note"] = np.where(strip, f"exploitation wording removed (fetched {DAY0_GRACE_DAYS}+ days after publication, "
                                      "not provably day-0).", "")
    return df.sort_values("published").reset_index(drop=True)


# ------------------------------------------------------------------ labels and plain language (display only)
TIER_LABEL = {"PATCH NOW": "Emergency patch (PATCH NOW)", "WATCH": "Watch", "MONITOR": "Monitor"}
TIER_TEXT = {"PATCH NOW": "within your monthly patching capacity",
             "WATCH": "elevated risk, not in this month's budget; recheck when news appears",
             "MONITOR": "below the watch list; normal patch cycle"}
CNA_WARNING = {
    "unseen": "⚠️ This publisher was not seen in training; the model treats rare/unseen publishers as higher risk. "
              "Interpret with caution.",
    "rare": "⚠️ This publisher had fewer than 100 CVEs in training, so the model groups it with rare/unseen publishers, "
            "which it treats as higher risk. Interpret with caution.",
}


def plain_percentile(pct: float) -> str:
    x = min(999, int(np.floor(pct * 10 + 1e-9)))
    return f"Riskier than {x:,} of every 1,000 CVEs published in a typical month"


def fmt_percentile(pct: float) -> str:
    return ">99.9" if pct >= 99.95 else f"{pct:.1f}"


def _round_n(n: float) -> int:
    step = 1 if n < 20 else 5 if n < 100 else 10 if n < 200 else 50
    return int(max(1, step * round(n / step)))


def plain_probability(prob_pct: float) -> str:
    p = prob_pct / 100
    head = "Fewer than 1 in 1,000" if p < 0.001 else f"About 1 in {_round_n(1 / p):,}"
    return f"{head} CVEs like this one end up exploited (added to CISA KEV) within 90 days"


def plain_base_rate(x: float, base_rate: float) -> str:
    fmt = lambda v: f"{v:.1f}" if v < 10 else f"{v:,.0f}"
    rel = f"{fmt(x)}x riskier than average" if x >= 1 else f"{fmt(1 / x)}x less risky than average"
    return f"On average, {1000 * base_rate:.0f} in 1,000 CVEs get exploited. This one is {rel}"
