"""match_assets: does a CVE's vendor/product (as the CNA wrote it) correspond to a DECLARED company asset?

Layers (first that answers wins):
  1. alias table: exact name after Project 1's cleaning (clean_vendor / clean_product), or a row of
     company/aliases.csv. Vendor-only alias rows (alias_product empty) teach a vendor spelling, e.g.
     "Apache Software Foundation" = Apache; the product must still match.
  2. fuzzy (rapidfuzz): vendor must match (same key, alias, or token-set similarity >= 90); then product
     token-set similarity >= 90 -> matched, 75-90 -> candidate. A product that matches exactly but under a
     different vendor (e.g. after an acquisition) -> candidate.
  3. retrieval over NVD CPE vendor/product names (TF-IDF on character n-grams): if a CPE name that belongs to
     an asset is among the 5 closest names to the CNA's spelling -> candidate, with the evidence.
     Only for UNKNOWN vendor spellings: when the vendor is already a declared vendor and the CVE names a product,
     the product decides (product-level rule, added 2026-12-04 after the 8 Sep check: retrieval had proposed
     SharePoint / Skype for Business -> Exchange and Windows 11 -> Windows Server).
Platform rule (2026-12-05): a product that runs ON an asset is not that asset. If the asset's product name appears
only after "for" / "on" in the CVE's product ("Agent for Windows Server", "SQL Server on Windows Server"), the
pair never matches or becomes a candidate for that asset ("Firefox for iOS" still matches Firefox: the asset
name comes first).
Add-on rule (2026-12-05): a plugin / extension / add-on / theme / module of X is not X ("Jenkins Gradle Plugin" is
not Jenkins, a "WordPress plugin" is not WordPress), unless the declared asset is itself such an add-on.
Candidates are NOT counted as matches: Claude decides (decide_match), citing the evidence.
Out of scope (limitation): version-level matching. A match means "same product", not "vulnerable version".
"""
from __future__ import annotations

import fnmatch
import re
from functools import lru_cache

import pandas as pd
from rapidfuzz import fuzz

from . import config
from .p1 import scorer as _s  # noqa: F401  (puts Project 1's features module on the path)
from features import clean_product, clean_vendor  # noqa: E402

MATCH, CANDIDATE = 90, 75
RANK = {"matched": 2, "candidate": 1, "none": 0}


@lru_cache(maxsize=20000)
def vkey(s: str | None) -> str | None:
    if s is None:
        return None
    k = clean_vendor(pd.Series([s])).iloc[0]
    return None if pd.isna(k) else str(k)


@lru_cache(maxsize=20000)
def pkey(s: str | None) -> str | None:
    if s is None:
        return None
    k = clean_product(pd.Series([s])).iloc[0]
    return None if pd.isna(k) else str(k)


_PLATFORM = re.compile(r"\b(?:for|on|running on)\b")


def runs_on(product_key: str | None, asset_key: str | None) -> bool:
    """True if the asset's name appears only in the platform part ("... for <asset>" / "... on <asset>")."""
    if not product_key or not asset_key:
        return False
    parts = _PLATFORM.split(product_key, maxsplit=1)
    if len(parts) < 2:
        return False
    head, tail = set(parts[0].split()), set(parts[1].split())
    want = set(asset_key.split())
    return want <= tail and not want <= head


_ADDON = re.compile(r"\b(?:plug ?ins?|extensions?|add ?ons?|themes?|modules?)\b")


_SUPPORT_STREAM = re.compile(r"\bsupport\b")


def is_addon(product_key: str | None, asset_key: str | None) -> bool:
    """True if the CVE's product is an add-on (plugin, extension, ...) and the declared asset is not.

    A vendor *support stream* sold as an add-on ("RHEL 8.4 Extended Update Support Long-Life Add-On") ships the
    product itself, so it is not an add-on here. (This exception was added after scoring the old, tuned gold set.)"""
    if not product_key or _SUPPORT_STREAM.search(product_key):
        return False
    return bool(_ADDON.search(product_key) and not _ADDON.search(asset_key or ""))


def _alias_vendor_key(raw: str) -> str | None:
    raw = raw.strip()
    return raw.lower() if raw.lower().startswith("cna:") else vkey(raw)


class Matcher:
    def __init__(self, profile, retriever: "CpeRetriever | None" = None):
        self.profile = profile
        self.assets = []
        for a in profile.assets:
            self.assets.append({**a, "vkey": vkey(a["vendor"]), "pkey": pkey(a["product"]),
                                "cpe_globs": [g.strip().lower() for g in a.get("cpe", "").split(";") if g.strip()]})
        by_id = {a["asset_id"]: a for a in self.assets}
        self.vendor_alias: dict[str, str] = {}
        self.exact_alias: dict[tuple[str, str], dict] = {}
        for al in profile.aliases:
            av = _alias_vendor_key(al["alias_vendor"])
            if not av:
                continue
            if al.get("alias_product"):
                self.exact_alias[(av, pkey(al["alias_product"]))] = al
            else:
                self.vendor_alias[av] = by_id[al["asset_id"]]["vkey"]
        self.retriever = retriever
        self.profile_pkeys = {a["asset_id"]: a["pkey"] for a in self.assets}

    # ---------------------------------------------------------------- one (vendor, product) pair
    def match_pair(self, vendor: str | None, product: str | None, cna: str | None = None) -> dict:
        v, p = vkey(vendor), pkey(product)
        if v is None and cna:
            v = "cna:" + cna.strip().lower()
        shown = f"{vendor or '(no vendor)'} / {product or '(no product)'}"
        if v is None and p is None:
            return {"status": "none", "evidence": "no vendor or product given"}
        # layer 1: alias table + exact names
        al = self.exact_alias.get((v, p))
        if al:
            return self._hit("matched", al["asset_id"], "alias", 1.0,
                             f"alias table: '{shown}' -> {al['asset_id']} (source: {al['source']})")
        vc = self.vendor_alias.get(v, v)
        for a in self.assets:
            if a["vkey"] == vc and a["pkey"] == p:
                via = f" (vendor alias '{v}')" if vc != v else ""
                return self._hit("matched", a["asset_id"], "alias", 1.0, f"exact name after cleaning{via}: '{shown}'")
        # layer 2: fuzzy
        best, vendor_declared = None, False
        for a in self.assets:
            if runs_on(p, a["pkey"]) or is_addon(p, a["pkey"]):
                continue
            if vc == a["vkey"]:
                vs = 100.0
            elif vc and not vc.startswith("cna:") and a["vkey"]:
                vs = fuzz.token_set_ratio(vc, a["vkey"])
            else:
                vs = 0.0
            if vs >= MATCH:
                vendor_declared = True
                if p is None:
                    cand = ("candidate", 0.5, f"vendor matches {a['vendor']}, but no product stated")
                else:
                    ps = fuzz.token_set_ratio(p, a["pkey"])
                    if ps >= MATCH:
                        cand = ("matched", ps / 100, f"vendor '{vc}' ~ '{a['vkey']}' ({vs:.0f}), product '{p}' ~ "
                                                     f"'{a['pkey']}' ({ps:.0f})")
                    elif ps >= CANDIDATE:
                        cand = ("candidate", ps / 100, f"vendor matches; product '{p}' only partly like '{a['pkey']}' "
                                                       f"({ps:.0f})")
                    else:
                        continue
            elif p and a["pkey"] and len(a["pkey"]) >= 6 and fuzz.ratio(p, a["pkey"]) >= 90:
                cand = ("candidate", 0.6, f"product '{p}' matches '{a['pkey']}' but vendor '{v}' differs from "
                                          f"'{a['vkey']}' (acquisition or rebrand?)")
            else:
                continue
            key = (RANK[cand[0]], cand[1])
            if best is None or key > best[0]:
                best = (key, a["asset_id"], cand)
        if best:
            _, aid, (status, conf, ev) = best
            return self._hit(status, aid, "fuzzy", round(conf, 3), ev)
        # layer 3: retrieval over CPE names
        if vendor_declared and p is not None:
            return {"status": "none", "evidence": f"vendor of '{shown}' is declared, but not this product"}
        if self.retriever is not None:
            hit = self.retriever.query(f"{vendor or ''} {product or ''}".strip())
            if hit and (runs_on(p, self.profile_pkeys.get(hit["asset_id"])) or is_addon(p, self.profile_pkeys.get(hit["asset_id"]))):
                return {"status": "none", "evidence": f"'{shown}' runs on {hit['asset_id']} but is not that asset"}
            if hit:
                return self._hit("candidate", hit["asset_id"], "retrieval", hit["similarity"], hit["evidence"])
        return {"status": "none", "evidence": f"no declared asset matches '{shown}'"}

    def _hit(self, status, asset_id, layer, conf, evidence) -> dict:
        a = self.profile.asset(asset_id)
        return {"status": status, "asset_id": asset_id, "asset": f"{a['vendor']} {a['product']}", "layer": layer,
                "confidence": conf, "evidence": evidence}

    # ---------------------------------------------------------------- one CVE (all its affected pairs)
    def match_cve(self, pairs: list[tuple[str, str]], vendor: str | None, product: str | None, cna: str | None,
                  description: str = "") -> dict:
        pairs = list(pairs) or [(vendor or "", product or "")]
        results = [self.match_pair(v or None, p or None, cna) for v, p in pairs]
        results.sort(key=lambda r: (RANK[r["status"]], r.get("confidence", 0)), reverse=True)
        best = dict(results[0])
        if best["status"] == "matched":
            best["also_matches"] = sorted({r["asset_id"] for r in results[1:] if r["status"] == "matched"} - {best["asset_id"]})
        if best["status"] == "none":
            hint = self.description_hint(description)
            no_vendor = not any(vkey(v) for v, _ in pairs)
            if hint and no_vendor:
                best = {"status": "needs_review", "asset_id": hint["asset_id"], "asset": hint["asset"],
                        "layer": "description", "confidence": 0.0,
                        "evidence": f"vendor not stated; description mentions '{hint['phrase']}'"}
        return best

    def description_hint(self, text: str) -> dict | None:
        """An asset named in the description (multi-word product name, or product + vendor both present)."""
        t = (text or "").lower()
        for a in self.assets:
            prod = a["product"].lower()
            if len(prod) < 4 or not re.search(rf"\b{re.escape(prod)}\b", t):
                continue
            if len(prod.split()) >= 2 or a["vendor"].lower() in t:
                return {"asset_id": a["asset_id"], "asset": f"{a['vendor']} {a['product']}", "phrase": a["product"]}
        return None


# -------------------------------------------------------------------- layer 3
class CpeRetriever:
    """TF-IDF (character 3-4-grams) over the unique CPE vendor/product names (scripts/build_cpe_index.py)."""

    def __init__(self, assets: list[dict], names: pd.DataFrame, min_similarity: float = 0.5, top: int = 5):
        from sklearn.feature_extraction.text import TfidfVectorizer
        self.names = names.reset_index(drop=True)
        self.text = (self.names["vendor"] + " " + self.names["product"]).str.replace(r"[_\-\\]+", " ", regex=True).str.lower()
        self.vec = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 4), min_df=1, sublinear_tf=True)
        self.M = self.vec.fit_transform(self.text)
        cpe = (self.names["vendor"].str.lower() + ":" + self.names["product"].str.lower())
        linked = []
        for a in assets:
            globs = [g.strip().lower() for g in a.get("cpe", "").split(";") if g.strip()]
            for i in cpe.index[cpe.map(lambda c: any(fnmatch.fnmatchcase(c, g) for g in globs))]:
                linked.append((i, a["asset_id"]))
        self.linked_rows = [i for i, _ in linked]
        self.linked_asset = [aid for _, aid in linked]
        self.L = self.M[self.linked_rows] if linked else None
        self.min_similarity, self.top = min_similarity, top
        self.cpe = cpe

    def query(self, text: str) -> dict | None:
        if self.L is None or not text.strip():
            return None
        q = self.vec.transform([re.sub(r"[_\-]+", " ", text.lower())])
        sl = (self.L @ q.T).toarray().ravel()
        j = int(sl.argmax())
        s = float(sl[j])
        if s < self.min_similarity:
            return None
        allsim = (self.M @ q.T).toarray().ravel()
        rank = int((allsim > s + 1e-12).sum())
        if rank >= self.top:
            return None
        row = self.linked_rows[j]
        return {"asset_id": self.linked_asset[j], "similarity": round(s, 3),
                "evidence": f"closest CPE names to '{text}': '{self.cpe[row]}' (similarity {s:.2f}, rank {rank + 1} of "
                            f"{len(self.cpe):,} names) belongs to asset {self.linked_asset[j]}"}


@lru_cache(maxsize=2)
def _cpe_names(path_str: str, mtime: float) -> pd.DataFrame:
    df = pd.read_csv(path_str, keep_default_na=False, dtype=str)
    return df[df["deprecated"].str.lower() != "true"][["part", "vendor", "product", "title"]]


_RETRIEVERS: dict = {}


def retriever_for(profile) -> CpeRetriever | None:
    path = config.cache_dir("cpe") / "cpe_names.csv.gz"
    if not path.exists():
        return None
    key = (str(profile.folder), path.stat().st_mtime, tuple(a.get("cpe", "") for a in profile.assets))
    if key not in _RETRIEVERS:
        _RETRIEVERS.clear()
        _RETRIEVERS[key] = CpeRetriever(profile.assets, _cpe_names(str(path), path.stat().st_mtime))
    return _RETRIEVERS[key]


def matcher_for(profile, use_retrieval: bool = True) -> Matcher:
    return Matcher(profile, retriever_for(profile) if use_retrieval else None)
