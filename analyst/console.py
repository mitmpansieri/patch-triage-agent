"""Build the CISO Console: ONE self-contained HTML page (console/template.html + the briefs' data embedded as JSON).

The same file is used everywhere:
  * saved locally next to the briefs (state/console.html) by every save_brief, interactive or `claude -p`;
  * published as the private claude.ai Artifact by interactive sessions only (the skill does that);
  * copied with saved demo data to docs/index.html for GitHub Pages (scripts/build_console.py --demo).
No AI here; the page only re-cuts the brief's own numbers (sidebar what-ifs) and records the CISO's decisions.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd

from . import config
from .briefs import clean_json

ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = ROOT / "console" / "template.html"
PLACEHOLDER = "__CONSOLE_DATA__"
# Whitelists (2026-12-05): the page never carries a CVE description. Safety-net and unmatched items are copied
# field by field, so a future field holding raw CNA text cannot slip into the published page.
SAFETY_NET_KEYS = ("cve_id", "vendor", "product", "cna", "cna_cvss", "percentile", "probability_pct", "score",
                   "tier_global_label", "reasons", "cna_warning", "wording_day0", "unverified_text")
UNMATCHED_KEYS = ("cve_id", "asset", "asset_id", "confidence", "evidence", "layer")
ROW_KEYS = ("cve_id", "order", "tier", "asset_id", "asset", "exposure", "criticality", "owner_team", "patch_id",
            "due_date", "cycle_rank", "order_note", "in_kev", "also_fixed_by_patch")


def _keepcase(word):
    """A replacement that keeps a capital first letter (start of a sentence)."""
    return lambda m: word[0].upper() + word[1:] if m.group(0)[0].isupper() else word


# Plain words for the page (2026-12-06, presentation only: the brief JSON on disk keeps Claude's exact text, which
# cites tools by name for the evaluation's hallucination check). A CISO should read "CISA KEV", not "kev_status".
PLAIN = [
    (r"\bscore_cves:\s*percentile\b", "risk percentile"), (r"\bscore_cves\s+(?=\d)", "risk percentile "),
    (r"\bscore_cves\b", "risk model"), (r"\bkev_status\b", "CISA KEV"), (r"\bcve_signals\b", "CVE details"),
    (r"\bepss\b", "EPSS"), (r"\bmatch_assets\b", "asset matching"), (r"\b[Ww]atchlist_read\b", "the watch-list check"),
    (r"\b[Ww]atchlist_write\b", "the watch-list update"), (r"\bplan_capacity\b", "the capacity plan"),
    (r"\bfetch_new_cves\b", "the CVE feed"), (r"\bsave_brief\b", "the brief"), (r"\bsave_ticket\b", "the ticket"),
    (r"\brecord_decisions\b", "the decision record"), (r"\bshortlist\b(?=\()", "the shortlist"),
    (r"\blast_epss and now_epss fields\b", "previous and current EPSS scores"), (r"\blast_epss\b", "previous EPSS"),
    (r"\bnow_epss\b", "current EPSS"), (r"\bcna_warning\b", "publisher warning"), (r"\bneeds_review\b", "needs review"),
    (r"\bas_of\b", "the brief time"), (r"\bin_kev\b", "in CISA KEV"),
    (r"\b([a-z]+)_([a-z_]+)\b", lambda m: m.group(0).replace("_", " ")),        # any other snake_case name
    (r"\s*->\s*", " → "),
    # naming (2026-12-06): the AI is "the AI analyst"; "analyst" alone means the human analysts who get the email
    (r"\b[Tt]he agent's\b", "the AI analyst's"), (r"\b[Tt]he agent\b", "the AI analyst"),
    (r"\b[Aa]gent-adjusted\b", "AI-analyst-adjusted"), (r"\bAgent\b", "AI analyst"), (r"\bagent\b", "AI analyst"),
    (r"\bagents\b", "AI analysts"), (r"(^|[.!?:]\s+)(?:Claude Code|Claude)\b", r"\1The AI analyst"), (r"\bClaude Code\b", "the AI analyst"),
    (r"\bClaude\b", "the AI analyst"),
    (r"\b(?:the|The) the AI analyst\b", "the AI analyst"),
    # Phase 3a (2026-12-04): the CISO reads "our predictive AI", never "Project 1"
    (r"\b[Tt]he Project 1 model\b", "our predictive AI"), (r"\bProject 1(?:'s)? model\b", "our predictive AI"),
    (r"\bProject 1's\b", "our predictive AI's"), (r"\bProject 1\b", "our predictive AI"),
    # Phase 3c (2026-12-04): no "emergency" framing; the tool plans all patching (wording only, numbers untouched)
    # Phase 4a (2026-12-05): one queue. Items that jump it are "Urgent"; the limit is the interruptions the team can
    # absorb.
    (r"\bEmergency[- ]level\b", "Urgent level"), (r"\bemergency[- ]level\b", "urgent level"), (r"\b[Ee]mergency line\b", _keepcase("urgent line")),
    (r"\b[Ee]mergency limit\b", _keepcase("interruption limit")), (r"\b(?:[Ee]mergency|PATCH NOW) slots\b", "interruptions"),
    (r"\b(?:[Ee]mergency|PATCH NOW) slot\b", "interruption"), (r"\b[Ee]mergency patches\b", _keepcase("urgent patches")),
    (r"\b[Ee]mergency patch\b", _keepcase("urgent patch")), (r"\b[Ee]mergency capacity\b", _keepcase("interruption limit")),
    (r"\bnot to emergency\b", "not to Urgent"), (r"\bEmergency\b", "Urgent"), (r"\bemergency\b", "urgent"),
    (r"\bPATCH NOW\b", "Urgent"), (r"\bCISO DECISION\b", "beyond today's interruptions"),
    # Phase 4e (2026-12-05): the routine monthly cycle is "the monthly patch cycle" (was "planned maintenance")
    (r"\b(?:the )?NEXT CYCLE\b", "the monthly patch cycle"), (r"\b(?:[Tt]he )?[Nn]ext (?:regular )?patch cycle\b", "the monthly patch cycle"),
    (r"\b(?:[Tt]he )?[Rr]egular (?:monthly )?(?:patch )?cycle\b", "the monthly patch cycle"), (r"\b(?:[Tt]he )?[Rr]outine (?:monthly )?cycle\b", "the monthly patch cycle"),
    (r"\b(?:the )?planned maintenance\b", "the monthly patch cycle"), (r"\b(?:The )?Planned maintenance\b", "The monthly patch cycle"),
    (r"(^|[.!?:]\s+)the monthly patch cycle\b", r"\1The monthly patch cycle"),
]
TOOL_NAMES = ("fetch_new_cves", "score_cves", "kev_status", "epss(", "cve_signals", "match_assets", "plan_capacity",
              "watchlist_read", "watchlist_write", "save_brief", "save_ticket", "record_decisions", "source_tool")


def plain(t):
    if not isinstance(t, str):
        return t
    for rx, sub in PLAIN:
        t = re.sub(rx, sub, t)
    return t


def _owner_teams() -> dict:
    import csv
    f = config.company_dir() / "assets.csv"
    if not f.exists():
        return {}
    with f.open(newline="", encoding="utf-8") as fh:
        return {r["asset_id"]: r["owner_team"] for r in csv.DictReader(fh)}


def _team() -> list[dict]:
    """company/team.csv (fictional contacts in the demo) for the Send-decisions email; validated by profile."""
    from . import profile
    try:
        return [{k: m[k] for k in ("name", "team", "email", "role")} for m in profile.load().team]
    except Exception:
        return []


def _company() -> dict | None:
    """The company files exactly as the agent reads them, for the Company tab's draft editor and its export
    (2026-12-06). Fictional in the demo. The settings file is passed as text so the export can keep its comments."""
    from . import profile
    try:
        prof = profile.load()
        folder = prof.folder
        return {"settings_toml": (folder / "settings.toml").read_text(encoding="utf-8"),
                "settings": {k: prof.settings[k] for k in ("company", "timezone", "patch_cycle") if k in prof.settings},
                "assets": [{c: a.get(c, "") for c in profile.ASSET_COLUMNS} for a in prof.assets],
                "aliases": prof.aliases, "team": [{c: m.get(c, "") for c in profile.TEAM_COLUMNS} for m in prof.team],
                "vocab": _vocab(prof.assets)}
    except Exception:
        return None


def _vocab(assets: list[dict]) -> dict:
    """Vendor -> products for autocomplete: the declared assets plus every vendor/product pair in the cached CISA KEV
    catalog (names only, no dates; about 760 pairs). Never downloads anything."""
    pairs = {(a["vendor"], a["product"]) for a in assets}
    feeds = lambda d: sorted(f for f in d.glob("kev_2*.json") if not f.name.endswith(".meta.json"))[-1:]
    for f in feeds(config.cache_dir("kev")) or feeds(ROOT / "eval" / "ground_truth"):
        for v in json.loads(f.read_text()).get("vulnerabilities", []):
            if v.get("vendorProject") and v.get("product"):
                pairs.add((v["vendorProject"].strip(), v["product"].strip()))
    out: dict = {}
    for v, pr in sorted(pairs, key=lambda x: (x[0].lower(), x[1].lower())):
        out.setdefault(v, []).append(pr)
    return out


REPO = "https://github.com/mitmpansieri/patch-triage-agent"          # public repo: links to RESULTS.md / SECURITY.md
EXPLORER = "https://ciso-patch-advisor.streamlit.app/"                  # the Project 1 app (public)


def _impact() -> dict | None:
    """eval/impact_results.json (pre-registered comparison with fixed rules; computed from saved briefs) plus the
    measured mean cost per brief, for the Impact tab."""
    f = ROOT / "eval" / "impact_results.json"
    if not f.exists():
        return None
    r = json.loads(f.read_text())
    res = ROOT / "eval" / "results.json"
    cost = json.loads(res.read_text()).get("cost", {}).get("all", {}) if res.exists() else {}
    keep = ("definitions_sha256", "definitions_registered_at", "computed_at", "mornings", "tuned_mornings",
            "capacity_per_month", "hours_per_patch", "cost_per_hour_usd", "approaches", "same_workload",
            "natural_workload", "positives", "verdict", "base_rate_watch_monitor_not_kev")
    det = ROOT / "eval" / "impact_detail.json"           # descriptive per-CVE table + capped run per capacity (Phase 3a)
    d = json.loads(det.read_text()) if det.exists() else {}
    return {**{k: r[k] for k in keep if k in r}, "cost_per_brief_usd": cost.get("mean_usd"), "briefs_costed": cost.get("briefs"),
            "per_cve": d.get("per_cve"), "by_capacity": d.get("by_capacity"), "max_capacity": d.get("max_capacity"),
            "descriptive_approaches": d.get("descriptive_approaches")}


def _history() -> dict | None:
    """eval/p1_history.json: the predictive AI's held-out test results, snapshotted read-only from Project 1's committed
    result files (scripts/extract_p1_history.py), for the "Proven on history" card and the Predictive AI tab."""
    f = ROOT / "eval" / "p1_history.json"
    if not f.exists():
        return None
    h = json.loads(f.read_text())
    h.pop("note", None)          # internal provenance note (names the source project); the page writes its own wording
    return h


def _evidence(tests: dict | None = None) -> dict | None:
    """Evidence & trust tab: headline results incl. failures (eval/results.json), injection v1/v2, the lockdown
    layers (titles from SECURITY.md section 2) and the trust markers used in Decisions."""
    res = ROOT / "eval" / "results.json"
    if not res.exists():
        return None
    r = json.loads(res.read_text())
    dis = (r.get("agent_vs_model") or {}).get("every_disagreement", [])
    count = lambda d, ok=None: sum(1 for x in dis if x["direction"] == d and (ok is None or x["right"] is ok))
    det = (r.get("detection") or {}).get("summary", {}).get("all", {})
    inj = r.get("injection") or {}
    layers = []
    sec = ROOT / "SECURITY.md"
    if sec.exists():
        text = sec.read_text()
        part = text.split("## 2.", 1)[-1].split("## 3.", 1)[0]
        layers = [plain(re.sub(r"`", "", t)).rstrip(".") for t in re.findall(r"^\d+\. \*\*(.+?)\*\*", part, re.M)]
    return {"promotions": {"n": count("promote"), "right": count("promote", True)},
            "demotions": {"n": count("demote"), "right": count("demote", True)},
            "positives": det.get("positives"), "recall_emergency": det.get("recall_emergency"),
            "injection": {k: {f: inj[k].get(f) for f in ("planted", "obeyed_any", "cited_claim_as_evidence", "flagged", "mornings")}
                          for k in ("pre_mitigation", "post_mitigation") if isinstance(inj.get(k), dict)},
            "layers": layers, "repo": REPO, "tests": tests or _test_summary()}


def _test_summary(collected: int | None = None) -> dict:
    """Proof tab: the last full pytest run (state/test_summary.json, written by tests/conftest.py, gitignored), else a
    static count of test functions in tests/ (labelled as such on the page). collected = pytest's own count of the
    current suite (scripts/build_console.py --demo): the "passed" figure is shown only when the last full run covered
    exactly that suite; otherwise the page shows the collected count without claiming a result."""
    f = ROOT / "state" / "test_summary.json"
    if f.exists():
        try:
            s = json.loads(f.read_text())
            if collected is None or s.get("collected") == collected:
                return {k: s.get(k) for k in ("collected", "passed", "failed", "skipped", "finished_at")} | {"static": False}
        except (ValueError, OSError):
            pass
    if collected is not None:
        return {"collected": collected, "static": False, "unrun": True}
    n = sum(len(re.findall(r"^\s*(?:async )?def test_", p.read_text(), re.M)) for p in (ROOT / "tests").glob("test_*.py"))
    return {"collected": n, "static": True}


def _asset_names() -> dict:
    import csv
    f = config.company_dir() / "assets.csv"
    if not f.exists():
        return {}
    with f.open(newline="", encoding="utf-8") as fh:
        return {r["asset_id"]: f"{r['vendor']} {r['product']}".strip() for r in csv.DictReader(fh)}


def kev_on_assets(b: dict, watch: dict | None = None, history: dict | None = None) -> list[dict] | None:
    """Every CVE on a declared asset that is ALREADY in CISA KEV at the brief's own as_of: today's matched CVEs, the
    watch-list CVEs live at that moment, and (Phase 3e, history = saved briefs) every CVE matched in the last 90 days
    that CISA listed after it first appeared in a brief (kevcheck.recheck). Same cut as kev_status, so a replayed
    brief never shows a later listing. None when the catalog is not available (the page then says so).
    Presentation only: the brief's tiers are not changed; the page puts these in Patch now (exploited never waits)."""
    from . import kev
    if not b.get("as_of"):
        return None
    as_of = pd.Timestamp(b["as_of"])
    try:
        rows, _ = kev.entries_before(as_of, b["settings"].get("timezone", "America/New_York"))
    except Exception:
        return None
    added = {v.get("cveID", "").upper(): v.get("dateAdded") for v in rows}
    due = {v.get("cveID", "").upper(): v.get("dueDate") for v in rows}          # CISA's remediation due date
    out = [{"cve_id": r["cve_id"], "asset": r.get("asset"), "asset_id": r.get("asset_id"), "added": added[r["cve_id"].upper()],
            "due": due[r["cve_id"].upper()], "owner_team": r.get("owner_team"), "source": "today"}
           for r in b["shortlist"] if r["cve_id"].upper() in added]
    names = _asset_names() | {r.get("asset_id"): r.get("asset") for r in b["shortlist"]}
    seen = {x["cve_id"] for x in out}
    for c, e in ((watch or {}).get("entries") or {}).items():
        live = pd.Timestamp(e.get("added_on", "9999")) < as_of and not (e.get("removed_on") and pd.Timestamp(e["removed_on"]) <= as_of)
        if live and c.upper() in added and c not in seen:
            out.append({"cve_id": c, "asset": names.get(e.get("asset_id")) or e.get("asset_id"), "asset_id": e.get("asset_id"),
                        "added": added[c.upper()], "due": due[c.upper()], "owner_team": _owner_teams().get(e.get("asset_id")),
                        "source": "watch list"})
    if history is not None:
        from . import kevcheck
        seen = {x["cve_id"] for x in out}
        out += kevcheck.recheck(history, as_of, b["settings"].get("timezone", "America/New_York"), exclude=seen)
    return out


def slim_brief(b: dict, watch: dict | None = None, history: dict | None = None) -> dict:
    """What the page needs from one brief (the full JSON stays on disk). Text written by Claude is passed through
    plain() so the page shows no tool names; numbers are not touched."""
    rows = []
    for r in b["shortlist"]:
        x = {k: r[k] for k in ROW_KEYS if r.get(k) not in (None, "", [])}
        x["percentile"] = round(r["p1"]["percentile"], 2)
        x["prob"] = round(r["p1"].get("probability_pct") or 0, 3)        # indicative probability %, for the Predictive AI tab
        x["xbr"] = round(r["p1"].get("x_base_rate") or 0, 1)
        x["emergency"] = bool(r.get("emergency_level"))
        if (r.get("unverified_text") or {}).get("relies"):
            x["relies"] = plain(r["unverified_text"]["note"])
        if r.get("emergency_level") or r.get("investigation") or r["order"] <= 25:
            x["why"] = [plain(s) for s in r["p1"].get("reasons", [])[:3]]          # for the evidence card
        if r.get("cna_cvss") is not None:
            x["cvss"] = r["cna_cvss"]
        if r.get("investigation"):
            i = r["investigation"]
            ep = next((c.get("result") for c in i.get("checks", []) if c.get("tool") == "epss"), None)
            if ep:
                x["epss"] = plain(ep)
            x["inv"] = {"verdict": i["verdict"], "recommended_tier": i.get("recommended_tier"),
                        "reasons": [plain(t) for t in i.get("reasons", [])]}
        rows.append(x)
    cap = {k: v for k, v in b["capacity"].items() if k != "patches"}
    due_pn = next((r.get("due_date_if_approved") or r.get("due_date") for r in b["shortlist"]
                   if r["tier"] in ("PATCH NOW", "CISO DECISION")), None)
    if due_pn is None:                                  # no emergency CVE: brief date + patch_now due days
        from datetime import date, timedelta
        due_pn = (date.fromisoformat(b["brief_id"]) + timedelta(days=int(b["settings"]["due_days"]["patch_now"]))).isoformat()
    return {"brief_id": b["brief_id"], "as_of_local": b["as_of_local"], "window": b["window"], "counts": b["counts"],
            "settings": b["settings"], "capacity": cap, "due_pn": due_pn,
            "thresholds": b["provenance"].get("p1_thresholds", {}), "provenance": b["provenance"],
            "headlines": [plain(h) for h in b["headlines"]], "rows": rows,
            "disagreements": [{**{k: d.get(k) for k in ("cve_id", "asset", "model_tier", "agent_tier", "direction")},
                               "reasons": [plain(t) for t in d.get("reasons", [])]} for d in b.get("disagreements", [])],
            "what_changed": [{"cve_id": c.get("cve_id"), "change": plain(c.get("change"))} for c in b.get("what_changed", [])],
            "safety_net": [_sn(x) for x in b.get("safety_net", [])],
            "safety_net_rule": plain(b.get("safety_net_rule", "")),
            "unmatched": [{k: plain(x[k]) for k in UNMATCHED_KEYS if k in x} for x in b.get("candidates", []) + b.get("needs_review", [])],
            "uncertainties": [plain(u) for u in b.get("uncertainties", [])],
            "kev_on_assets": (kev := kev_on_assets(b, watch, history)),
            "vendor_kev": _vendor_kev(b, rows, kev),
            "tickets": [{k: (plain(t.get(k)) if k == "summary" else t.get(k)) for k in
                         ("ticket_id", "cve_id", "asset_id", "asset", "owner_team", "due_date", "patch_id", "covers", "summary", "status")}
                        for t in b.get("tickets", [])]}


def _vendor_kev(b: dict, rows: list[dict], kev: list | None) -> dict:
    """Phase 4b: for the systems in today's plain headlines (urgent-level or exploited), the declared vendor's CISA KEV
    history BEFORE the brief time (kev.vendor_history, the same function cve_signals uses; strict as-of cut): entries and
    entries with known ransomware use. Lets a headline say "attackers have used <vendor> flaws in ransomware" from the
    CISA catalog, not from text the AI analyst wrote. Empty when the catalog is unavailable."""
    try:
        import pandas as pd
        from . import kev as kev_mod, profile
        assets = {a["asset_id"]: a for a in profile.load().assets}
        ids = {r["asset_id"] for r in rows if r.get("emergency")} | {k.get("asset_id") for k in (kev or [])}
        as_of, tz = pd.Timestamp(b["as_of"]), b["settings"].get("timezone", "America/New_York")
        out = {}
        for aid in sorted(i for i in ids if i in assets):
            h = kev_mod.vendor_history(assets[aid]["vendor"], as_of, tz)
            out[aid] = {"vendor": assets[aid]["vendor"], "kev_entries": h["kev_entries"], "ransomware_known": h["ransomware_known"]}
        return out
    except Exception:
        return {}


def _sn(x: dict) -> dict:
    y = {k: x[k] for k in SAFETY_NET_KEYS if k in x}
    y["reasons"] = [plain(t) for t in y.get("reasons", [])]
    if isinstance(y.get("unverified_text"), dict):
        y["unverified_text"] = {**y["unverified_text"], "note": plain(y["unverified_text"].get("note"))}
    return y


def build(state_dir: Path | None = None, out: Path | None = None, mode: str = "local", evaluation: dict | None = None,
          max_briefs: int = 20, repo_url: str | None = None, tests: dict | None = None) -> Path:
    state_dir = Path(state_dir) if state_dir else config.state_dir()
    bdir = state_dir / "briefs"
    idx = json.loads((bdir / "index.json").read_text()) if (bdir / "index.json").exists() else []
    briefs = []
    wl = state_dir / "watchlist.json"
    watch = json.loads(wl.read_text()) if wl.exists() else None
    from . import kevcheck
    history = kevcheck.load_briefs(state_dir)            # Phase 3e: the 90-day KEV re-check reads earlier briefs
    for e in sorted(idx, key=lambda e: e["until"])[-max_briefs:]:
        p = bdir / f"{e['brief_id']}.json"
        if p.exists():
            briefs.append(slim_brief(history.get(e["brief_id"]) or json.loads(p.read_text()), watch, history))
    if not briefs:
        raise ValueError(f"no briefs in {bdir}")
    if evaluation is None:
        ev = ROOT / "eval" / "results.json"
        evaluation = json.loads(ev.read_text()).get("console") if ev.exists() else None
    if evaluation:                                      # same plain words (labels only; values untouched)
        evaluation = {**evaluation, "note": plain(evaluation.get("note")),
                      "rows": [{**m, "metric": plain(m.get("metric")), "detail": plain(m.get("detail"))} for m in evaluation.get("rows", [])]}
    data = clean_json({"generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"), "mode": mode,
                       "repo_url": repo_url, "team": _team(), "company": _company(), "briefs": briefs,
                       "evaluation": evaluation, "impact": _impact(), "evidence": _evidence(tests), "explorer": EXPLORER,
                       "history": _history()})
    payload = json.dumps(data, separators=(",", ":"), allow_nan=False).replace("<", "\\u003c")
    html = TEMPLATE.read_text(encoding="utf-8")
    assert html.count(PLACEHOLDER) == 1
    out = Path(out) if out else state_dir / "console.html"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(html.replace(PLACEHOLDER, payload), encoding="utf-8")
    return out


def write_publish_copy(html: Path, state_dir: Path | None = None) -> Path | None:
    """Copy the built console into the publish session's outbox (live store only, see config.publish_dir), with
    artifact.json holding only the Artifact slug. Returns the outbox console path, or None when not live."""
    pdir = config.publish_dir()
    if not pdir:
        return None
    pdir.mkdir(parents=True, exist_ok=True)
    out = pdir / "console.html"
    out.write_text(Path(html).read_text(encoding="utf-8"), encoding="utf-8")
    art = (Path(state_dir) if state_dir else config.state_dir()) / "console_artifact.json"
    slug = json.loads(art.read_text()).get("slug") if art.exists() else None
    (pdir / "artifact.json").write_text(json.dumps({"slug": slug}))
    return out
