"""Build the CISO Console: ONE self-contained HTML page (console/template.html + the briefs' data embedded as JSON).

The same file is used everywhere:
  * saved locally next to the briefs (state/console.html) by every save_brief, interactive or `claude -p`;
  * published as the private claude.ai Artifact by interactive sessions only (the skill does that);
  * copied with saved demo data to docs/index.html for GitHub Pages (scripts/build_console.py --demo).
No AI here; the page only re-cuts the brief's own numbers (sidebar what-ifs) and records the CISO's decisions.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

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


def slim_brief(b: dict) -> dict:
    """What the page needs from one brief (the full JSON stays on disk)."""
    rows = []
    for r in b["shortlist"]:
        x = {k: r[k] for k in ROW_KEYS if r.get(k) not in (None, "", [])}
        x["percentile"] = round(r["p1"]["percentile"], 2)
        x["emergency"] = bool(r.get("emergency_level"))
        if (r.get("unverified_text") or {}).get("relies"):
            x["relies"] = r["unverified_text"]["note"]
        if r.get("investigation"):
            i = r["investigation"]
            x["inv"] = {"verdict": i["verdict"], "recommended_tier": i.get("recommended_tier"), "reasons": i.get("reasons", [])}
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
            "headlines": b["headlines"], "rows": rows, "disagreements": b.get("disagreements", []),
            "what_changed": b.get("what_changed", []),
            "safety_net": [{k: x[k] for k in SAFETY_NET_KEYS if k in x} for x in b.get("safety_net", [])],
            "safety_net_rule": b.get("safety_net_rule", ""),
            "unmatched": [{k: x[k] for k in UNMATCHED_KEYS if k in x} for x in b.get("candidates", []) + b.get("needs_review", [])],
            "uncertainties": b.get("uncertainties", []),
            "tickets": [{k: t.get(k) for k in ("ticket_id", "cve_id", "asset_id", "asset", "owner_team", "due_date", "patch_id",
                                               "covers", "summary", "status")} for t in b.get("tickets", [])]}


def build(state_dir: Path | None = None, out: Path | None = None, mode: str = "local", evaluation: dict | None = None,
          max_briefs: int = 20) -> Path:
    state_dir = Path(state_dir) if state_dir else config.state_dir()
    bdir = state_dir / "briefs"
    idx = json.loads((bdir / "index.json").read_text()) if (bdir / "index.json").exists() else []
    briefs = []
    for e in sorted(idx, key=lambda e: e["until"])[-max_briefs:]:
        p = bdir / f"{e['brief_id']}.json"
        if p.exists():
            briefs.append(slim_brief(json.loads(p.read_text())))
    if not briefs:
        raise ValueError(f"no briefs in {bdir}")
    if evaluation is None:
        ev = ROOT / "eval" / "results.json"
        evaluation = json.loads(ev.read_text()).get("console") if ev.exists() else None
    data = clean_json({"generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"), "mode": mode,
                       "briefs": briefs, "evaluation": evaluation})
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
