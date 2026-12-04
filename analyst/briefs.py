"""save_brief and save_ticket. The agent never acts: tickets are DRAFTS until a human approves them.

save_brief takes Claude's judgement (headlines, investigations, what changed, uncertainties, ticket ids) and
ASSEMBLES the final brief (schema 1.0, PLAN.md section 5) with every number taken from the tools' own results,
not from Claude's text. It refuses CVE ids that no tool returned in this session (first hallucination guard).
"""
from __future__ import annotations

import json
import re

import pandas as pd

from . import config

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")
VERDICTS = {"escalate", "watch", "hold"}
SCHEMA_VERSION = "1.0"


class BriefError(ValueError):
    pass


def _dir(sub: str):
    p = config.state_dir() / sub
    p.mkdir(parents=True, exist_ok=True)
    return p


# ------------------------------------------------------------------ brief index (for "since the last brief")
def _index() -> list[dict]:
    p = _dir("briefs") / "index.json"
    return json.loads(p.read_text()) if p.exists() else []


def last_brief_until(as_of: pd.Timestamp) -> pd.Timestamp | None:
    prior = [pd.Timestamp(b["until"]) for b in _index() if pd.Timestamp(b["until"]) < as_of]
    return max(prior) if prior else None


def previous_brief(as_of: pd.Timestamp) -> dict | None:
    prior = [b for b in _index() if pd.Timestamp(b["until"]) < as_of]
    if not prior:
        return None
    b = max(prior, key=lambda x: x["until"])
    p = _dir("briefs") / f"{b['brief_id']}.json"
    return json.loads(p.read_text()) if p.exists() else None


# ------------------------------------------------------------------ validation
def unknown_ids(obj, known: set[str]) -> list[str]:
    return sorted(set(CVE_RE.findall(json.dumps(obj))) - known)


def validate_input(judgement: dict, known: set[str]) -> list[str]:
    errors = []
    h = judgement.get("headlines")
    if not isinstance(h, list) or not (1 <= len(h) <= 3) or not all(isinstance(x, str) and x.strip() for x in h):
        errors.append("headlines must be a list of 1-3 non-empty strings (3 expected)")
    for inv in judgement.get("investigations", []):
        if inv.get("verdict") not in VERDICTS:
            errors.append(f"{inv.get('cve_id')}: verdict must be one of {sorted(VERDICTS)}")
        if not inv.get("reasons"):
            errors.append(f"{inv.get('cve_id')}: reasons are required (cite tool output)")
        if not inv.get("checks"):
            errors.append(f"{inv.get('cve_id')}: list the checks (tool + result) the reasons rely on")
    bad = unknown_ids(judgement, known)
    if bad:
        errors.append(f"CVE ids not returned by any tool in this session (possible hallucination): {bad}")
    return errors


# ------------------------------------------------------------------ assemble + save
def assemble(judgement: dict, computed: dict) -> dict:
    """computed: as_of, window, settings, budget/summary, shortlist (ordered, tiered), safety_net, candidates,
    needs_review, counts, provenance (all from tools)."""
    inv = {i["cve_id"].upper(): i for i in judgement.get("investigations", [])}
    shortlist = []
    for r in computed["shortlist"]:
        item = {k: v for k, v in r.items() if k != "notes" or v}
        item["p1"] = {k: item.pop(k) for k in ("score", "percentile", "probability_pct", "x_base_rate", "tier_global",
                                              "reasons") if k in item}
        if r["cve_id"] in inv:
            i = inv[r["cve_id"]]
            item["investigation"] = {"verdict": i["verdict"], "checks": i.get("checks", []), "reasons": i.get("reasons", [])}
        shortlist.append(item)
    tickets = [load_ticket(t) for t in judgement.get("ticket_ids", [])]
    return {
        "schema_version": SCHEMA_VERSION, "brief_id": computed["brief_id"], "as_of": computed["as_of"],
        "as_of_local": computed["as_of_local"], "window": computed["window"], "run": computed.get("run", {}),
        "settings": computed["settings"], "capacity": computed["summary"], "counts": computed["counts"],
        "headlines": judgement.get("headlines", []), "shortlist": shortlist,
        "investigated_outside_shortlist": [i for c, i in inv.items() if c not in {r["cve_id"] for r in computed["shortlist"]}],
        "what_changed": judgement.get("what_changed", []), "safety_net": computed["safety_net"],
        "safety_net_rule": computed["safety_net_rule"], "candidates": computed["candidates"],
        "needs_review": computed["needs_review"], "uncertainties": judgement.get("uncertainties", []),
        "tickets": [t for t in tickets if t], "provenance": computed["provenance"],
    }


def save_brief(judgement: dict, computed: dict, known: set[str]) -> dict:
    errors = validate_input(judgement, known)
    if errors:
        raise BriefError("; ".join(errors))
    brief = assemble(judgement, computed)
    d = _dir("briefs")
    jp, mp = d / f"{brief['brief_id']}.json", d / f"{brief['brief_id']}.md"
    jp.write_text(json.dumps(brief, indent=2, default=str))
    mp.write_text(render_markdown(brief))
    idx = [b for b in _index() if b["brief_id"] != brief["brief_id"]]
    idx.append({"brief_id": brief["brief_id"], "as_of": brief["as_of"], **brief["window"]})
    (d / "index.json").write_text(json.dumps(sorted(idx, key=lambda b: b["until"]), indent=2))
    return {"json": str(jp), "markdown": str(mp), "brief": brief}


# ------------------------------------------------------------------ tickets
def save_ticket(t: dict, known: set[str], prof, as_of: pd.Timestamp, due_date: str | None) -> dict:
    cve = t["cve_id"].strip().upper()
    if cve not in known:
        raise BriefError(f"{cve} was not returned by any tool in this session")
    a = prof.asset(t["asset_id"])
    if a is None:
        raise BriefError(f"unknown asset_id {t['asset_id']!r}")
    if not t.get("summary") or not t.get("evidence"):
        raise BriefError("summary and evidence (tool results) are required")
    day = as_of.tz_convert(prof.tz).strftime("%Y-%m-%d")
    d = _dir("tickets")
    n = len(list(d.glob(f"T-{day}-*.json"))) + 1
    ticket = {"ticket_id": f"T-{day}-{n:02d}", "status": "draft", "created_as_of": as_of.isoformat(),
              "cve_id": cve, "asset_id": a["asset_id"], "asset": f"{a['vendor']} {a['product']}",
              "owner_team": a["owner_team"], "due_date": due_date, "summary": t["summary"],
              "evidence": t["evidence"], "approved_by": None, "note": "Draft: a human must approve; the agent takes no action."}
    (d / f"{ticket['ticket_id']}.json").write_text(json.dumps(ticket, indent=2))
    return ticket


def load_ticket(ticket_id: str) -> dict | None:
    p = _dir("tickets") / f"{ticket_id}.json"
    return json.loads(p.read_text()) if p.exists() else None


# ------------------------------------------------------------------ markdown
def render_markdown(b: dict) -> str:
    cap = b["capacity"]
    bud = cap["budget"]
    L = [f"# Morning brief: {b['as_of_local']}", "",
         f"Window: {b['window']['since']} → {b['window']['until']} (UTC) · {b['counts']['new_cves']} new CVEs · "
         f"{b['counts']['matched']} affect declared assets", "", "## Headlines"]
    L += [f"{i}. {h}" for i, h in enumerate(b["headlines"], 1)]
    L += ["", f"## Emergency patch (PATCH NOW): {cap['patch_now']} today",
          f"Budget: {bud['rule']}; month {bud['month']}: {bud['used_before']} of {bud['capacity']} used before today. "
          f"Today: {cap['today_cost']['hours']:g} h, ${cap['today_cost']['cost_usd']:,.0f}.", "",
          "| # | CVE | Asset | Exposure / criticality | Percentile | Owner | Due | Verdict |", "|---|---|---|---|---|---|---|---|"]
    for r in b["shortlist"]:
        if r["tier"] == "PATCH NOW":
            v = r.get("investigation", {}).get("verdict", "–")
            L.append(f"| {r['order']} | {r['cve_id']} | {r['asset']} | {r['exposure']} / {r['criticality']} | "
                     f"{r['p1']['percentile']:.1f} | {r['owner_team']} | {r['due_date']} | {v} |")
    over = [r for r in b["shortlist"] if r.get("over_budget")]
    L += ["", f"## Over today's budget — CISO decision: {len(over)}"]
    L += [f"- {r['cve_id']} · {r['asset']} · percentile {r['p1']['percentile']:.1f} · due {r['due_date_if_approved']} if approved"
          for r in over] or ["- none"]
    inv = [r for r in b["shortlist"] if "investigation" in r] + b.get("investigated_outside_shortlist", [])
    L += ["", "## Investigations"]
    for r in inv:
        i = r.get("investigation", r)
        L.append(f"- **{r['cve_id']}: {i['verdict']}**. " + " ".join(i.get("reasons", [])))
    L += ["", "## What changed since the last brief"]
    L += [f"- {c.get('cve_id', '')}: {c.get('change', '')} ({c.get('source_tool', '')})" for c in b["what_changed"]] or ["- nothing"]
    L += ["", "## Not in your inventory but extremely high risk", f"_{b['safety_net_rule']}_"]
    L += [f"- {s['cve_id']} · {s['vendor']} / {s['product']} · percentile {s['percentile']:.2f}" for s in b["safety_net"]] or ["- none"]
    L += ["", "## Unmatched – needs review"]
    L += [f"- {c['cve_id']}: {c['evidence']}" for c in b["candidates"] + b["needs_review"]] or ["- none"]
    L += ["", "## What I am unsure about"] + [f"- {u}" for u in b["uncertainties"]] or ["- nothing noted"]
    L += ["", "## Draft tickets (need human approval)"]
    L += [f"- {t['ticket_id']} · {t['cve_id']} · {t['owner_team']} · due {t['due_date']} · {t['status']}" for t in b["tickets"]] or ["- none"]
    L += ["", f"_Model sha256 {b['provenance'].get('p1_model_sha256', '')[:12]}… · KEV catalog "
              f"{b['provenance'].get('kev_catalog_version')} · the agent took no action._"]
    return "\n".join(L) + "\n"
