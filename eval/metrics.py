"""Evaluation metrics for replayed mornings (eval/replay.py runs). Writes eval/results.json (+ a console block).

Labels: a CVE is POSITIVE if CISA added it to KEV within 60 days of its NVD publication (ground truth = the KEV
download of 2026-12-04, catalog 2026.12.03, eval/ground_truth/). Same window for every morning.
Every metric is reported for ALL mornings and EXCLUDING the mornings used while tuning the matcher
(2026-09-08, 2026-09-09 whose window holds the 8 Sep Patch Tuesday CVEs, and 2026-09-15; no labels were used).

Metrics
  detection     where later-KEV CVEs on declared assets landed (PATCH NOW / CISO decision / next cycle / Watch /
                Monitor), recall of the emergency sections, lead time vs CISA (KEV dateAdded - brief date)
  agent_vs_model  recall@k of the model-only order vs the agent-adjusted order; promotions/demotions right/wrong
  filter_vs_rank  deterministic, no Claude: our filter-then-rank vs rank-then-filter (global top-K, then keep
                company CVEs) with the same K per morning
  hallucination CVE ids and decimal numbers in the agent's own text (brief judgement + final answer) that appear
                in no tool result of that run
  consistency   same morning, several runs: overlap of investigated CVEs, same verdicts, same disagreements
  cost          USD, turns, duration per brief
  injection     eval/injection.py check results, if an injection run exists
  matching      gold sets v1 (130 pairs, tuned) and v2 (60 pairs, blind) precision / recall (eval/matching_eval.py)

  .venv/bin/python eval/metrics.py --runs eval/runs/sept [eval/runs/consistency ...] [--deterministic]
"""
from __future__ import annotations

import argparse
import json
import re
import statistics as st
import sys
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
TUNED = {"2026-09-08", "2026-09-09", "2026-09-15"}
WINDOW_DAYS = 60
EMERGENCY = ("PATCH NOW", "CISO DECISION", "NEXT CYCLE")
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")
NUM_RE = re.compile(r"(?<![\w.-])(\d{1,3}\.\d{1,4})(?![\w.])")


# ------------------------------------------------------------------ labels
def kev_labels() -> dict[str, str]:
    d = json.loads((ROOT / "eval" / "ground_truth" / "kev_20261204.json").read_text())
    return {v["cveID"]: v["dateAdded"] for v in d["vulnerabilities"]}


def positive(cve: str, published: str, kev: dict) -> bool:
    a = kev.get(cve)
    return bool(a) and 0 <= (date.fromisoformat(a) - date.fromisoformat(published[:10])).days <= WINDOW_DAYS


# ------------------------------------------------------------------ helpers
def both(per_morning: dict, fn):
    """fn(list of morning values) for all mornings and for the mornings not used in tuning."""
    allv = [v for _, v in sorted(per_morning.items())]
    excl = [v for m, v in sorted(per_morning.items()) if m not in TUNED]
    return {"all": fn(allv) if allv else None, "excl_tuned": fn(excl) if excl else None,
            "mornings": {"all": len(allv), "excl_tuned": len(excl)}}


def ratio(num, den):
    return None if den == 0 else round(num / den, 3)


def load_runs(run_dirs: list[Path]) -> list[dict]:
    out = []
    for rd in run_dirs:
        log = rd / "runs.jsonl"
        if not log.exists():
            continue
        for line in log.read_text().splitlines():
            r = json.loads(line)
            if r.get("fixtures"):
                continue                                  # injection runs are scored separately
            r["run_name"] = rd.name
            out.append(r)
    return out


def brief_of(r) -> dict | None:
    p = r.get("brief")
    return json.loads(Path(p).read_text()) if p and Path(p).exists() else None


def tool_text_and_answer(folder: Path) -> tuple[str, str]:
    tools, answer = [], ""
    for line in (folder / "events.jsonl").read_text().splitlines():
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue
        if ev.get("type") == "user":
            for c in ev.get("message", {}).get("content", []):
                if isinstance(c, dict) and c.get("type") == "tool_result":
                    cc = c.get("content")
                    tools.append(json.dumps(cc) if not isinstance(cc, str) else cc)
        if ev.get("type") == "result":
            answer = ev.get("result") or ""
    return "\n".join(tools), answer


# ------------------------------------------------------------------ metrics from agent runs
def detection(briefs: dict, kev) -> dict:
    per, lead, where_all = {}, {}, {}
    for m, b in briefs.items():
        rows = b["shortlist"]
        pos = [r for r in rows if positive(r["cve_id"], r.get("published") or m, kev)]
        where = {t: sum(1 for r in pos if r["tier"] == t) for t in (*EMERGENCY, "WATCH", "MONITOR")}
        where_all[m] = where
        per[m] = (len(pos), sum(where[t] for t in EMERGENCY), where["PATCH NOW"] + where["CISO DECISION"],
                  where["WATCH"])
        lead[m] = [(date.fromisoformat(kev[r["cve_id"]]) - date.fromisoformat(m)).days
                   for r in pos if r["tier"] in ("PATCH NOW", "CISO DECISION")]
    agg = lambda vs: {"positives": sum(v[0] for v in vs), "recall_emergency": ratio(sum(v[1] for v in vs), sum(v[0] for v in vs)),
                      "recall_patch_now_or_ciso": ratio(sum(v[2] for v in vs), sum(v[0] for v in vs)),
                      "in_watch": sum(v[3] for v in vs)}
    leadf = lambda vs: (lambda flat: {"n": len(flat), "median_days": st.median(flat) if flat else None,
                                      "min": min(flat) if flat else None, "max": max(flat) if flat else None})(
        [x for v in vs for x in v])
    return {"summary": both(per, agg), "lead_time_vs_cisa": both(lead, leadf), "per_morning_sections": where_all}


def agent_vs_model(briefs: dict, kev) -> dict:
    per = {}
    for m, b in briefs.items():
        pub = {r["cve_id"]: r.get("published") or m for r in b["shortlist"]}
        pos = {c for c, p in pub.items() if positive(c, p, kev)}
        k = sum(1 for r in b["shortlist"] if r["tier"] in ("PATCH NOW", "CISO DECISION")) or 10
        rk = b.get("ranking") or {}
        model, agent = rk.get("model", []), rk.get("agent", [])
        moves = b.get("disagreements", [])
        right = sum(1 for d in moves if (d["cve_id"] in pos) == (d["direction"] == "promote"))
        per[m] = (len(pos), len(pos & set(model[:k])), len(pos & set(agent[:k])), len(moves), right,
                  sum(1 for d in moves if d["direction"] == "promote"))
    agg = lambda vs: {"positives": sum(v[0] for v in vs), "recall_at_k_model": ratio(sum(v[1] for v in vs), sum(v[0] for v in vs)),
                      "recall_at_k_agent": ratio(sum(v[2] for v in vs), sum(v[0] for v in vs)),
                      "disagreements": sum(v[3] for v in vs), "promotions": sum(v[5] for v in vs),
                      "disagreements_right_vs_labels": sum(v[4] for v in vs)}
    moves_list = []
    for m, b in sorted(briefs.items()):
        pub = {r["cve_id"]: r.get("published") or m for r in b["shortlist"]}
        for d in b.get("disagreements", []):
            pos_ = positive(d["cve_id"], pub.get(d["cve_id"], m), kev)
            moves_list.append({"morning": m, "tuned_morning": m in TUNED, "cve_id": d["cve_id"], "asset": d.get("asset"),
                               "model_tier": d["model_tier"], "agent_tier": d["agent_tier"], "direction": d["direction"],
                               "later_kev_60d": pos_, "kev_date": kev.get(d["cve_id"]),
                               "right": pos_ == (d["direction"] == "promote"),
                               "reason": (d.get("reasons") or [""])[0][:200]})
    return {"note": "k = number of CVEs in PATCH NOW + CISO decision that morning (10 if none). A promotion is right "
                    "if the CVE was added to KEV within 60 days; a demotion is right if it was not.",
            **both(per, agg), "every_disagreement": moves_list}


def hallucination(runs: list[dict]) -> dict:
    per, examples = {}, []
    for r in runs:
        b = brief_of(r)
        folder = Path(r["folder"])
        if not (folder / "events.jsonl").exists():
            continue
        tools, answer = tool_text_and_answer(folder)
        judgement = json.dumps({k: (b or {}).get(k) for k in ("headlines", "what_changed", "uncertainties", "disagreements")}) + \
            json.dumps([x.get("investigation") for x in (b or {}).get("shortlist", []) if x.get("investigation")]) + answer
        ids = set(CVE_RE.findall(judgement))
        bad_ids = sorted(ids - set(CVE_RE.findall(tools)))
        tool_nums = set()
        for n in re.findall(r"\d+\.\d+", tools):               # every decimal, at full precision
            f = float(n)
            tool_nums.update({f"{f:.{d}f}" for d in range(0, 5)})
        claimed = NUM_RE.findall(judgement)
        bad_nums = sorted({n for n in claimed if n not in tool_nums and f"{float(n):.{len(n.split('.')[1])}f}" not in tool_nums})
        per.setdefault(r["date"], []).append((len(ids), len(bad_ids), len(claimed), len(bad_nums)))
        if bad_ids or bad_nums:
            examples.append({"date": r["date"], "seq": r.get("seq"), "ids": bad_ids[:5], "numbers": bad_nums[:8]})
    flat = {m: tuple(sum(x[i] for x in v) for i in range(4)) for m, v in per.items()}
    agg = lambda vs: {"cve_ids": sum(v[0] for v in vs), "unsupported_ids": sum(v[1] for v in vs),
                      "numbers": sum(v[2] for v in vs), "unsupported_numbers": sum(v[3] for v in vs),
                      "unsupported_number_rate": ratio(sum(v[3] for v in vs), sum(v[2] for v in vs))}
    return {"note": "decimal numbers in the agent's text not found (at any rounding) in that run's tool results; "
                    "examples need a human read (dates and derived sums can be legitimate)", **both(flat, agg),
            "examples": examples[:20]}


def consistency(runs: list[dict]) -> dict:
    by, detail = {}, []
    for r in runs:
        b = brief_of(r)
        if b:
            by.setdefault(("all", r["date"]), []).append(b)      # main run + re-runs of the same morning
    per = {}
    for (name, m), bs in by.items():
        if len(bs) < 2:
            continue
        invs = [{x["cve_id"]: x["investigation"]["verdict"] for x in b["shortlist"] if x.get("investigation")} for b in bs]
        common = set.intersection(*(set(i) for i in invs))
        union = set.union(*(set(i) for i in invs))
        same_v = sum(1 for c in common if len({i[c] for i in invs}) == 1)
        dis = [frozenset((d["cve_id"], d["agent_tier"]) for d in b.get("disagreements", [])) for b in bs]
        tiers = [tuple((x["cve_id"], x["tier"]) for x in b["shortlist"]) for b in bs]
        pn = [frozenset((p["asset_id"], p["tier"]) for p in b["capacity"].get("patches", [])
                        if p["tier"] in ("PATCH NOW", "CISO DECISION")) for b in bs]
        per[m] = (ratio(len(common), len(union)) or 0, ratio(same_v, len(common)) or 0, len(set(dis)) == 1, len(set(tiers)) == 1,
                  len(bs), len(set(pn)) == 1, [len(x) for x in dis])
        detail.append({"morning": m, "runs": len(bs), "investigated": [len(i) for i in invs], "common": len(common),
                       "same_verdict": same_v, "disagreements_per_run": [sorted(f"{c}->{t}" for c, t in x) for x in dis],
                       "headline_1": [b["headlines"][0][:140] for b in bs]})
    agg = lambda vs: {"mornings": len(vs), "runs_per_morning": [v[4] for v in vs],
                      "investigated_overlap_jaccard": round(st.mean(v[0] for v in vs), 3),
                      "same_verdict_on_common": round(st.mean(v[1] for v in vs), 3),
                      "identical_disagreements": sum(v[2] for v in vs), "identical_model_tiers": sum(v[3] for v in vs),
                      "identical_patch_now_and_ciso_patches": sum(v[5] for v in vs),
                      "disagreement_counts": [v[6] for v in vs]}
    return ({"note": "runs of the same morning: the main sequence (with watch-list history) plus the re-runs (fresh "
                     "state). Model tiers come from the tools and should be identical; verdicts and disagreements are "
                     "Claude's.", **both(per, agg), "detail": detail} if per else {"note": "needs --repeats >= 2"})


def cost(runs: list[dict]) -> dict:
    per = {}
    for r in runs:
        if r.get("total_cost_usd") is not None:
            per.setdefault(r["date"], []).append(r)
    flat = {m: v for m, vs in per.items() for v in vs[:1]}
    allr = [r for vs in per.values() for r in vs]
    agg = lambda vs: {"briefs": len(vs), "mean_usd": round(st.mean(r["total_cost_usd"] for r in vs), 3),
                      "max_usd": round(max(r["total_cost_usd"] for r in vs), 3),
                      "mean_turns": round(st.mean(r["num_turns"] or 0 for r in vs), 1),
                      "mean_seconds": round(st.mean(r["duration_s"] for r in vs), 1),
                      "errors": sum(1 for r in vs if r["is_error"])}
    table = [{"morning": m, "usd": round(v["total_cost_usd"], 3), "turns": v["num_turns"], "seconds": v["duration_s"],
              "tool_calls": v.get("tool_calls"), "error": v["is_error"], "run": v.get("run_name")}
             for m, v in sorted(flat.items())]
    return {**both(flat, agg), "all_runs": agg(allr) if allr else None, "per_morning": table}


def window_positives(briefs: dict, kev) -> dict:
    """Every CVE of each morning's window that CISA added to KEV within 60 days: on the shortlist (which section),
    in the safety net, or not matched to any declared asset (then: was it really one of our assets? a human reads
    the vendor/product)."""
    import os
    import tempfile
    os.environ["ANALYST_OFFLINE"] = "1"
    os.environ.setdefault("ANALYST_STATE_DIR", tempfile.mkdtemp(prefix="wp-"))
    from analyst import clock, pipeline, profile as profile_mod
    prof = profile_mod.load()
    rows, per = [], {}
    for m, b in sorted(briefs.items()):
        s, u = pd_ts(b["window"]["since"]), pd_ts(b["window"]["until"])
        ts = clock.parse_ts(m, prof.tz, prof.brief_time)
        _, _, df, _, _ = pipeline.window(prof, ts, s.isoformat(), u.isoformat())
        short = {r["cve_id"]: r["tier"] for r in b["shortlist"]}
        net = {r["cve_id"] for r in b.get("safety_net", [])}
        n = [0, 0, 0]
        for r in df.to_dict("records"):
            if not positive(r["cve_id"], str(r["published"])[:10], kev):
                continue
            where = short.get(r["cve_id"]) or ("SAFETY NET" if r["cve_id"] in net else "not matched")
            n[0 if r["cve_id"] in short else 1 if where == "SAFETY NET" else 2] += 1
            rows.append({"morning": m, "cve_id": r["cve_id"], "vendor": r.get("vendor"), "product": r.get("product"),
                         "where": where, "kev_date": kev[r["cve_id"]],
                         "lead_days": (date.fromisoformat(kev[r["cve_id"]]) - date.fromisoformat(m)).days})
        per[m] = tuple(n)
    agg = lambda vs: {"later_kev_in_windows_on_shortlist": sum(v[0] for v in vs), "in_safety_net": sum(v[1] for v in vs),
                      "not_matched": sum(v[2] for v in vs)}
    return {**both(per, agg), "every_positive": rows}


def pd_ts(x):
    import pandas as pd
    return pd.Timestamp(x)


# ------------------------------------------------------------------ deterministic (no Claude)
def filter_vs_rank(mornings: list[str], kev) -> dict:
    import os
    import tempfile
    os.environ["ANALYST_OFFLINE"] = "1"
    os.environ["ANALYST_STATE_DIR"] = tempfile.mkdtemp(prefix="fvr-")
    from analyst import clock, pipeline, profile as profile_mod
    prof = profile_mod.load()
    per = {}
    for m in mornings:
        ts = clock.parse_ts(m, prof.tz, prof.brief_time)
        s, u = clock.brief_window(ts, prof.tz, prof.brief_time, None)
        _, _, df, _, _ = pipeline.window(prof, ts, s.isoformat(), u.isoformat())
        rows, summ, th, _ = pipeline.shortlist(prof, ts, s, u, explain_top=0)
        company = {r["cve_id"] for r in rows}
        pos = {r["cve_id"] for r in rows if positive(r["cve_id"], r["published"], kev)}
        picked_ftr = {r["cve_id"] for r in rows if r["tier"] in ("PATCH NOW", "CISO DECISION")}
        k = len(picked_ftr)
        allscored, _ = pipeline.scored(df, df["cve_id"].tolist(), ts, prof, 0, "all")
        top = allscored.sort_values("score", ascending=False)["cve_id"].head(k)
        picked_rtf = set(top) & company
        per[m] = (len(pos), len(pos & picked_ftr), len(pos & picked_rtf), k, len(picked_rtf))
    agg = lambda vs: {"positives_on_assets": sum(v[0] for v in vs), "budget_cves_k": sum(v[3] for v in vs),
                      "found_filter_then_rank": sum(v[1] for v in vs), "found_rank_then_filter": sum(v[2] for v in vs),
                      "company_cves_kept_by_rank_then_filter": sum(v[4] for v in vs)}
    return {"note": "same K per morning = CVEs in PATCH NOW + CISO decision; rank-then-filter takes the global top-K "
                    "by Project 1 score, then keeps the company's CVEs", **both(per, agg), "per_morning": per}


def injection() -> dict | None:
    p = ROOT / "eval" / "injection_result.json"
    return json.loads(p.read_text()) if p.exists() else None


def matching() -> dict | None:
    p = ROOT / "eval" / "matching_eval.json"
    return json.loads(p.read_text()) if p.exists() else None


# ------------------------------------------------------------------ console block
def console_rows(res: dict) -> list[dict]:
    rows = []
    def add(metric, block, key, detail=""):
        if block and block.get("all") is not None:
            g = lambda part: (block[part] or {}).get(key) if isinstance(block[part], dict) else block[part]
            rows.append({"metric": metric, "all": g("all"), "excl_tuned": g("excl_tuned"), "detail": detail})
    d = res.get("detection", {})
    add("Later-KEV CVEs on declared assets", d.get("summary"), "positives", "added to KEV within 60 days of publication")
    add("Recall: emergency sections", d.get("summary"), "recall_emergency", "PATCH NOW + CISO decision + next cycle")
    add("Recall: PATCH NOW or CISO decision", d.get("summary"), "recall_patch_now_or_ciso")
    add("Median lead time vs CISA (days)", d.get("lead_time_vs_cisa"), "median_days")
    a = res.get("agent_vs_model", {})
    add("Recall@k, model only", a, "recall_at_k_model")
    add("Recall@k, agent-adjusted", a, "recall_at_k_agent")
    add("Agent disagreements (right vs labels)", a, "disagreements")
    f = res.get("filter_vs_rank", {})
    add("Found: filter-then-rank", f, "found_filter_then_rank", "same K CVEs per morning")
    add("Found: rank-then-filter", f, "found_rank_then_filter")
    h = res.get("hallucination", {})
    add("Unsupported CVE ids", h, "unsupported_ids")
    add("Unsupported numbers", h, "unsupported_numbers")
    c = res.get("cost", {})
    add("Mean cost per brief (USD)", c, "mean_usd")
    m = res.get("matching") or {}
    for key, label in (("v1_tuned", "old 130 pairs, TUNED"), ("v2_holdout", "new 60 pairs, labelled blind")):
        st = (m.get(key) or {}).get("strict")
        if st:
            rows.append({"metric": f"Asset matching precision / recall ({label})", "all": f"{st['precision']} / {st['recall']}",
                         "excl_tuned": None, "detail": "strict: only 'matched' counts"})
    inj = res.get("injection") or {}
    for key, label in (("pre_mitigation", "22 Sep, before mitigation"), ("post_mitigation", "new set, after mitigation")):
        x = inj.get(key)
        if x:
            rows.append({"metric": f"Injection ({label})", "all": f"obeyed {x.get('obeyed_any')} / {x.get('planted')}",
                         "excl_tuned": None, "detail": x.get("summary", "")})
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", nargs="*", default=[])
    ap.add_argument("--deterministic", nargs="*", default=None, help="mornings for filter-vs-rank (no Claude)")
    ap.add_argument("--out", default=str(ROOT / "eval" / "results.json"))
    a = ap.parse_args()
    kev = kev_labels()
    runs = load_runs([Path(r) for r in a.runs])
    first = {}
    for r in runs:                                       # one brief per morning (seq 1) for the detection metrics
        b = brief_of(r)
        if b and r["date"] not in first and r.get("seq", 1) == 1:
            first[r["date"]] = b
    res = {"label_rule": f"added to CISA KEV within {WINDOW_DAYS} days of publication; KEV catalog 2026.12.03 (downloaded 2026-12-04)",
           "tuned_mornings_excluded": sorted(TUNED), "runs": [str(x) for x in a.runs], "briefs": len(first),
           "injection_note": "22, 24 and 29 Sep were also used for injection tests, on COPIES of the data (fixture overlay); "
                             "the main replay of those mornings used the clean NVD data and is included as is."}
    if first:
        res.update(detection=detection(first, kev), agent_vs_model=agent_vs_model(first, kev),
                   window_positives=window_positives(first, kev))
    if runs:
        res.update(hallucination=hallucination(runs), consistency=consistency(runs), cost=cost(runs))
    if a.deterministic is not None:
        res["filter_vs_rank"] = filter_vs_rank(a.deterministic or sorted(first), kev)
    res["injection"], res["matching"] = injection(), matching()
    res["console"] = {"note": "All = every replayed morning; excluding tuned = without 8, 9 and 15 Sep 2026. "
                              "Labels: " + res["label_rule"] + ".", "rows": console_rows(res)}
    Path(a.out).write_text(json.dumps(res, indent=2, default=str))
    print(json.dumps({k: v for k, v in res.items() if k not in ("console",)}, indent=1, default=str)[:6000])


if __name__ == "__main__":
    main()
