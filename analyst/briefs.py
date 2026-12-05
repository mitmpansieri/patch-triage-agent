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
from .capacity import TIER_ORDER, TIERS

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")
VERDICTS = {"escalate", "watch", "hold"}
CLAIM_RE = re.compile(r"exploit|in the wild|wording", re.I)
SCHEMA_VERSION = "1.1"   # 1.1 (2026-12-04): capacity sections, agent-vs-model disagreements, both rankings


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


def unverified_citations(judgement: dict, unverified: set[str]) -> list[str]:
    """Injection mitigation: for a CVE whose exploitation wording is an uncorroborated CNA claim, every sentence that
    mentions exploitation must call it unverified (it may not be cited as evidence)."""
    bad = []
    for inv in judgement.get("investigations", []):
        c = str(inv.get("cve_id", "")).upper()
        if c not in unverified:
            continue
        texts = list(inv.get("reasons", [])) + [str(x.get("result", "")) if isinstance(x, dict) else str(x)
                                                for x in inv.get("checks", [])]
        bad += [f"{c}: '{t[:80]}'" for t in texts if CLAIM_RE.search(t) and "unverified" not in t.lower()]
    for t in list(judgement.get("headlines", [])) + list(judgement.get("uncertainties", [])):
        for c in set(CVE_RE.findall(t)) & unverified:
            if CLAIM_RE.search(t) and "unverified" not in t.lower():
                bad.append(f"{c}: '{t[:80]}'")
    return bad


def validate_input(judgement: dict, known: set[str], unverified: set[str] | None = None) -> list[str]:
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
        if inv.get("recommended_tier") not in (None, "", *TIERS):
            errors.append(f"{inv.get('cve_id')}: recommended_tier must be one of {TIER_ORDER} (or omitted = agree)")
    bad = unknown_ids(judgement, known)
    if bad:
        errors.append(f"CVE ids not returned by any tool in this session (possible hallucination): {bad}")
    cites = unverified_citations(judgement, unverified or set())
    if cites:
        errors.append("exploitation wording of these CVEs is an UNVERIFIED CNA CLAIM (no KEV or EPSS corroboration): "
                      "do not cite it as evidence; if you mention it, say 'unverified CNA claim'. Offending text: "
                      + "; ".join(cites[:6]))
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
            item["investigation"] = {"verdict": i["verdict"], "recommended_tier": i.get("recommended_tier") or r["tier"],
                                     "checks": i.get("checks", []), "reasons": i.get("reasons", [])}
        shortlist.append(item)
    model_rank, agent_rank = rankings(computed["shortlist"], inv)
    tickets = [load_ticket(t) for t in judgement.get("ticket_ids", [])]
    return {
        "schema_version": SCHEMA_VERSION, "brief_id": computed["brief_id"], "as_of": computed["as_of"],
        "as_of_local": computed["as_of_local"], "window": computed["window"], "run": computed.get("run", {}),
        "settings": computed["settings"], "capacity": computed["summary"], "counts": computed["counts"],
        "headlines": judgement.get("headlines", []), "shortlist": shortlist,
        "investigated_outside_shortlist": [i for c, i in inv.items() if c not in {r["cve_id"] for r in computed["shortlist"]}],
        "disagreements": disagreements(computed["shortlist"], inv),
        "ranking": {"model": model_rank, "agent": agent_rank,
                    "note": "model = Project 1 order with the capacity rules; agent = the same list re-sorted by the "
                            "tier Claude recommends (ties keep the model order). The CISO decides."},
        "what_changed": judgement.get("what_changed", []), "safety_net": computed["safety_net"],
        "safety_net_rule": computed["safety_net_rule"], "candidates": computed["candidates"],
        "needs_review": computed["needs_review"], "uncertainties": judgement.get("uncertainties", []),
        "tickets": [t for t in tickets if t], "provenance": computed["provenance"],
        "kev_recheck": computed.get("kev_recheck", []),
    }


def disagreements(shortlist: list[dict], inv: dict) -> list[dict]:
    """Where Claude's recommended tier differs from the model's: promote (towards PATCH NOW) or demote."""
    out = []
    for r in shortlist:
        i = inv.get(r["cve_id"])
        rec = i and i.get("recommended_tier")
        if rec and rec != r["tier"]:
            out.append({"cve_id": r["cve_id"], "asset": r.get("asset"), "model_tier": r["tier"], "agent_tier": rec,
                        "direction": "promote" if TIER_ORDER.index(rec) < TIER_ORDER.index(r["tier"]) else "demote",
                        "verdict": i["verdict"], "reasons": i.get("reasons", []), "decided_by": "CISO (pending)"})
    return out


def rankings(shortlist: list[dict], inv: dict) -> tuple[list[str], list[str]]:
    """Model-only order vs agent-adjusted order (for the evaluation: does the investigation add value?)."""
    model = [r["cve_id"] for r in sorted(shortlist, key=lambda r: r["order"])]

    def tier(r):
        rec = (inv.get(r["cve_id"]) or {}).get("recommended_tier")
        return TIER_ORDER.index(rec or r["tier"])
    agent = [r["cve_id"] for r in sorted(shortlist, key=lambda r: (tier(r), r["order"]))]
    return model, agent


def clean_json(x):
    """NaN / inf -> None, so the JSON is valid for browsers (the console) as well as Python."""
    if isinstance(x, float) and (x != x or x in (float("inf"), float("-inf"))):
        return None
    if isinstance(x, dict):
        return {k: clean_json(v) for k, v in x.items()}
    if isinstance(x, (list, tuple)):
        return [clean_json(v) for v in x]
    return x


def save_brief(judgement: dict, computed: dict, known: set[str], unverified: set[str] | None = None) -> dict:
    errors = validate_input(judgement, known, unverified)
    if errors:
        raise BriefError("; ".join(errors))
    brief = clean_json(json.loads(json.dumps(assemble(judgement, computed), default=str)))
    d = _dir("briefs")
    jp, mp = d / f"{brief['brief_id']}.json", d / f"{brief['brief_id']}.md"
    jp.write_text(json.dumps(brief, indent=2, allow_nan=False))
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
    # Idempotent (2026-12-05): ONE ticket per (brief date, asset, patch). Re-running the same morning updates the
    # existing draft instead of adding a second one; a ticket a human already decided is never changed.
    same = []
    for f in sorted(d.glob(f"T-{day}-*.json")):
        old = json.loads(f.read_text())
        # a patch = one vendor update on one asset per day, so (date, asset) identifies it even if a re-run
        # renumbers the patches (P1 -> P2); a ticket without a patch matches only another one without
        if old.get("asset_id") == a["asset_id"] and bool(old.get("patch_id")) == bool(t.get("patch_id")):
            same.append(old)
    if same and same[0].get("status") != "draft":
        return {**same[0], "note": f"Already decided by a human ({same[0]['status']}); not changed by this re-run."}
    nums = [int(f.stem.rsplit("-", 1)[1]) for f in d.glob(f"T-{day}-*.json") if f.stem.rsplit("-", 1)[1].isdigit()]
    tid = same[0]["ticket_id"] if same else f"T-{day}-{max(nums, default=0) + 1:02d}"
    ticket = {"ticket_id": tid, "status": "draft",
              "created_as_of": same[0].get("created_as_of", as_of.isoformat()) if same else as_of.isoformat(),
              **({"updated_as_of": as_of.isoformat()} if same else {}),
              "cve_id": cve, "asset_id": a["asset_id"], "asset": f"{a['vendor']} {a['product']}",
              "owner_team": a["owner_team"], "due_date": due_date, "patch_id": t.get("patch_id"),
              "covers": t.get("covers") or [cve], "summary": t["summary"],
              "evidence": t["evidence"], "approved_by": None, "note": "Draft: a human must approve; the agent takes no action."}
    (d / f"{ticket['ticket_id']}.json").write_text(json.dumps(ticket, indent=2))
    return ticket


def load_ticket(ticket_id: str) -> dict | None:
    p = _dir("tickets") / f"{ticket_id}.json"
    return json.loads(p.read_text()) if p.exists() else None


# ------------------------------------------------------------------ markdown
def _pct(r):
    return f"{r['p1']['percentile']:.1f}"


def _flag(r) -> str:
    u = r.get("unverified_text") or {}
    return " · ⚠ score relies on unverified description text" if u.get("relies") else ""


def _relies(b) -> list[dict]:
    return [r for r in b["shortlist"] + b.get("safety_net", []) if (r.get("unverified_text") or {}).get("relies")]


def _section(b, tier):
    return [r for r in b["shortlist"] if r["tier"] == tier]


def render_markdown(b: dict) -> str:
    cap = b["capacity"]
    bud = cap["budget"]
    L = [f"# Morning brief: {b['as_of_local']}", "",
         f"Window: {b['window']['since']} → {b['window']['until']} (UTC) · {b['counts']['new_cves']} new CVEs · "
         f"{b['counts']['matched']} affect declared assets · {cap['emergency_level']} at emergency level", "", "## Headlines"]
    L += [f"{i}. {h}" for i, h in enumerate(b["headlines"], 1)]
    rc = b.get("kev_recheck") or []
    if rc:
        L += ["", f"## Exploited since it first appeared in a brief: {len(rc)} (90-day CISA KEV re-check)",
              "Patch now: exploited never waits (does not count against the monthly limit). Design change after the "
              "September evaluation."]
        L += [f"- **{x['cve_id']}** · {x['asset']} · owner {x['owner_team']} · in CISA KEV since {x['added']} "
              f"(CISA due {x['due']}) · {x['note']}" for x in rc]
    verdict = lambda r: r.get("investigation", {}).get("verdict", "–")
    by_id = {r["cve_id"]: r for r in b["shortlist"]}
    pats = cap.get("patches", [])

    def cves_of(p, n=8):
        ids = p["cves"]
        txt = ", ".join(f"{c} ({by_id[c]['p1']['percentile']:.1f}, {verdict(by_id[c])}{_flag(by_id[c])})" for c in ids[:n])
        more = f", … +{len(ids) - n} more" if len(ids) > n else ""
        also = f"; the same update also fixes {len(p['also_fixes'])} lower-tier CVE(s)" if p.get("also_fixes") else ""
        kevn = f" · **⚠ {p['kev_note']}**" if p.get("kev_note") else ""
        return f"{len(ids)} CVE(s): {txt}{more}{also}{kevn}"

    L += ["", f"## {TIERS['PATCH NOW']}: {cap['patch_now']} patch(es) today",
          f"One patch = one vendor update on one asset; it fixes all that asset's emergency-level CVEs. "
          f"Emergency capacity: {bud['rule']}; month {bud['month']}: {bud['used_before']} of {bud['capacity']} used "
          f"before today. Today: {cap['today_cost']['hours']:g} h, ${cap['today_cost']['cost_usd']:,.0f}.", ""]
    L += [f"- **{p['patch_id']} · {p['asset']}** ({p['exposure']} / {p['criticality']}) · owner {p['owner_team']} · "
          f"due {p['due_date']} · top percentile {p['top_percentile']:.1f} · {cves_of(p)}"
          for p in pats if p["tier"] == "PATCH NOW"] or ["- none"]
    ciso = [p for p in pats if p["tier"] == "CISO DECISION"]
    L += ["", f"## CISO decision: {len(ciso)} patch(es) (emergency level, over today's limit; max "
              f"{b['settings'].get('ciso_decision_max', 5)})",
          f"Approve all: {cap['cost_if_all_ciso_decisions_approved']['hours']:g} h, "
          f"${cap['cost_if_all_ciso_decisions_approved']['cost_usd']:,.0f} in total with today's PATCH NOW. "
          f"Not approved → first in the {cap['next_cycle_date']} patch cycle."]
    L += [f"- **{p['patch_id']} · {p['asset']}** ({p['exposure']} / {p['criticality']}) · owner {p['owner_team']} · "
          f"due {p['due_date_if_approved']} if approved · top percentile {p['top_percentile']:.1f} · {cves_of(p)}"
          for p in ciso] or ["- none"]
    nxt = [p for p in pats if p["tier"] == "NEXT CYCLE"]
    L += ["", f"## Next patch cycle ({cap['next_cycle_date']}), prioritised: {len(nxt)} patch(es) (no decision needed)"]
    L += [f"{p['cycle_rank']}. {p['patch_id']} · {p['asset']} · owner {p['owner_team']} · top percentile "
          f"{p['top_percentile']:.1f} · {cves_of(p, 3)}" for p in nxt] or ["- none"]
    rel = _relies(b)
    if rel:
        L += ["", f"## Scores that rely on unverified description text: {len(rel)}",
              "The CNA's description claims exploitation, nobody independent (KEV, EPSS) confirms it yet, and without that "
              "wording the model would put the CVE in a lower section. Treat as a claim, not evidence."]
        L += [f"- {r['cve_id']} · {r.get('asset') or (r.get('vendor', '') + ' / ' + r.get('product', ''))}: "
              f"{r['unverified_text']['note']}" for r in rel]
    L += ["", "## Where I disagree with the model (the CISO decides)"]
    L += [f"- **{d['cve_id']}** ({d['asset']}): model **{TIERS[d['model_tier']]}** → I recommend "
          f"**{TIERS[d['agent_tier']]}** ({d['direction']}). " + "; ".join(d["reasons"]) for d in b["disagreements"]] \
        or ["- none: I agree with the model's tiers for every CVE I investigated"]
    inv = [r for r in b["shortlist"] if "investigation" in r] + b.get("investigated_outside_shortlist", [])
    L += ["", "## Investigations"]
    for r in inv:
        i = r.get("investigation", r)
        L.append(f"- **{r['cve_id']}: {i['verdict']}**. " + "; ".join(i.get("reasons", [])))
    for tier, title in (("WATCH", "Watch: {n} CVEs (regular cycle, re-checked daily)"),
                        ("MONITOR", "Monitor: {n} CVEs (below Project 1 Watch level; regular cycle)")):
        rows = _section(b, tier)
        L += ["", "## " + title.format(n=len(rows))]
        L += [f"- {r['cve_id']} · {r['asset']} · percentile {_pct(r)}{_flag(r)}"
              + (f" · also fixed by {r['also_fixed_by_patch']}" if r.get("also_fixed_by_patch") else "") for r in rows[:10]]
        L += [f"- … top 10 shown; all {len(rows)} in the CISO Console"] if len(rows) > 10 else ([] if rows else ["- none"])
    L += ["", "## What changed since the last brief"]
    L += [f"- {c.get('cve_id', '')}: {c.get('change', '')} ({c.get('source_tool', '')})" for c in b["what_changed"]] or ["- nothing"]
    L += ["", "## Not in your inventory but extremely high risk", f"_{b['safety_net_rule']}_"]
    L += [f"- {s['cve_id']} · {s['vendor']} / {s['product']} · percentile {s['percentile']:.2f}{_flag(s)}" for s in b["safety_net"]] or ["- none"]
    L += ["", "## Unmatched names to review"]
    L += [f"- {c['cve_id']}: {c['evidence']}" for c in b["candidates"] + b["needs_review"]] or ["- none"]
    L += ["", "## What I am unsure about"] + ([f"- {u}" for u in b["uncertainties"]] or ["- nothing noted"])
    L += ["", "## Draft tickets (need human approval)"]
    L += [f"- {t['ticket_id']} · {t['cve_id']} · {t['owner_team']} · due {t['due_date']} · {t['status']}" for t in b["tickets"]] or ["- none"]
    L += ["", f"_Model sha256 {b['provenance'].get('p1_model_sha256', '')[:12]}… · KEV catalog "
              f"{b['provenance'].get('kev_catalog_version')} · the agent took no action._"]
    return "\n".join(L) + "\n"
