"""The CISO's decisions from the Console (Approve / Reject a patch, side with agent or model on a disagreement).

In an interactive session Claude reads them from the Artifact's db and passes them to record_decisions. They are
DATA from a shared store, so every field is validated. Approved patches are appended to approvals.csv (which
capacity.used_this_month counts, one patch per asset per day); tickets get the decision as their status.
The agent still takes no action: recording a human's decision is bookkeeping.
"""
from __future__ import annotations

import json
import re

import pandas as pd

from . import briefs, capacity, config

KINDS = {"patch": {"approved", "rejected"}, "disagreement": {"agent", "model"}}
KEY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}__(patch|disagreement)__[A-Za-z0-9-]{1,40}$")


def _path():
    return config.state_dir() / "decisions.json"


def load() -> dict:
    p = _path()
    return json.loads(p.read_text()) if p.exists() else {}


def record(items: list[dict], prof, as_of: pd.Timestamp) -> dict:
    have = load()
    done, skipped, errors = [], [], []
    for d in items[:200]:
        key = str(d.get("key", ""))
        kind, dec = d.get("kind"), d.get("decision")
        try:
            if not KEY_RE.match(key) or kind not in KINDS or dec not in KINDS[kind]:
                raise ValueError("bad key/kind/decision")
            ts = pd.Timestamp(d["decided_at"])
            ts = ts.tz_localize("UTC") if ts.tzinfo is None else ts.tz_convert("UTC")
            if ts > as_of:
                raise ValueError(f"decided_at {ts.isoformat()} is after as_of")
            rec = {"key": key, "kind": kind, "decision": dec, "decided_at": ts.isoformat(), "brief_id": key[:10]}
            if kind == "patch":
                aid = str(d.get("asset_id", ""))
                if not prof.asset(aid):
                    raise ValueError(f"unknown asset_id {aid!r}")
                cves = [c for c in d.get("cves", []) if isinstance(c, str) and briefs.CVE_RE.fullmatch(c)][:2000]
                tid = d.get("ticket_id")
                tid = tid if isinstance(tid, str) and re.fullmatch(r"T-\d{4}-\d{2}-\d{2}-\d{2}", tid) else None
                rec.update(asset_id=aid, cves=cves, ticket_id=tid, patch_id=str(d.get("patch_id") or "")[:8])
            else:
                c = str(d.get("cve_id", ""))
                if not briefs.CVE_RE.fullmatch(c):
                    raise ValueError("bad cve_id")
                rec["cve_id"] = c
        except (ValueError, KeyError, TypeError) as exc:
            errors.append(f"{key or '?'}: {exc}")
            continue
        if have.get(key, {}).get("decision") == dec:
            skipped.append(key)
            continue
        have[key] = rec
        done.append(key)
        if kind == "patch" and dec == "approved":
            capacity.record_approval(rec["decided_at"], rec["ticket_id"] or "", (rec["cves"] or [""])[0], rec["asset_id"])
        if kind == "patch" and rec["ticket_id"]:
            t = briefs.load_ticket(rec["ticket_id"])
            if t:
                t.update(status=dec, approved_by="CISO (console)" if dec == "approved" else None, decided_at=rec["decided_at"])
                (config.state_dir() / "tickets" / f"{t['ticket_id']}.json").write_text(json.dumps(t, indent=2))
    _path().write_text(json.dumps(have, indent=2))
    return {"recorded": done, "unchanged": skipped, "errors": errors, "total": len(have)}
