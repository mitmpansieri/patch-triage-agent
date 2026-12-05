"""The CISO's decisions from the Console (Approve / Reject a patch, side with agent or model on a disagreement).

In an interactive session Claude reads them from the Artifact's db and passes them to record_decisions. They are
DATA from a shared store, so every field is validated. Approved patches are appended to approvals.csv (which
capacity.used_this_month counts, one patch per asset per day); tickets get the decision as their status.
The agent still takes no action: recording a human's decision is bookkeeping.

Mode (2026-12-05): each decision stores its brief date (from the key) and a mode. It is 'live' only when this
server runs live AND the brief it refers to exists in this state folder as a live brief (provenance.replay false);
anything else (a pilot / replay brief shown in the console, an unknown brief) is 'replay'. Only live decisions of
the month spend the live emergency budget (capacity.used_this_month).
"""
from __future__ import annotations

import json
import re

import pandas as pd

from . import briefs, capacity, config

# 2026-12-06: "kev" = the console's KEV rule item (an exploited CVE on a declared asset, per asset); a rejection of a
# patch or kev item is a RISK ACCEPTANCE and must carry a reason and an expiry date. "audit" documents are the
# console's audit trail, kept in the same Artifact collection; they are not decisions and are skipped here. So are
# "workflow" documents (Phase 4b): where the CISO moved a card on the Patch dashboard's work-in-progress board.
KINDS = {"patch": {"approved", "rejected"}, "kev": {"approved", "rejected"}, "disagreement": {"agent", "model"}}
KEY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}__(patch|kev|disagreement)__[A-Za-z0-9-]{1,40}$")


def _path():
    return config.state_dir() / "decisions.json"


def mode_of(brief_id: str) -> str:
    if capacity.current_mode() == "replay":
        return "replay"
    p = config.state_dir() / "briefs" / f"{brief_id}.json"
    try:
        live = p.exists() and json.loads(p.read_text())["provenance"].get("replay") is False
    except (ValueError, KeyError, TypeError):
        live = False
    return "live" if live else "replay"


def load() -> dict:
    p = _path()
    return json.loads(p.read_text()) if p.exists() else {}


def record(items: list[dict], prof, as_of: pd.Timestamp) -> dict:
    have = load()
    done, skipped, errors, audit = [], [], [], 0
    for d in items[:500]:
        key = str(d.get("key", ""))
        kind, dec = d.get("kind"), d.get("decision")
        if kind in ("audit", "workflow"):        # audit trail and Patch-dashboard card moves (Phase 4b): not decisions
            audit += kind == "audit"
            continue
        try:
            if not KEY_RE.match(key) or kind not in KINDS or dec not in KINDS[kind]:
                raise ValueError("bad key/kind/decision")
            ts = pd.Timestamp(d["decided_at"])
            ts = ts.tz_localize("UTC") if ts.tzinfo is None else ts.tz_convert("UTC")
            if ts > as_of:
                raise ValueError(f"decided_at {ts.isoformat()} is after as_of")
            rec = {"key": key, "kind": kind, "decision": dec, "decided_at": ts.isoformat(), "brief_id": key[:10],
                   "mode": mode_of(key[:10])}
            rec["decided_by"] = re.sub(r"[^\w .,'@()-]", "", str(d.get("decided_by") or "CISO"))[:80]
            if kind in ("patch", "kev") and dec == "rejected":          # risk acceptance: reason + expiry required
                reason = str(d.get("reason") or "").strip()[:500]
                expiry = str(d.get("expiry") or "")
                if not reason or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", expiry) or expiry <= key[:10]:
                    raise ValueError("a rejection needs a reason and an expiry date after the brief date")
                rec.update(reason=reason, expiry=expiry)
            if kind in ("patch", "kev"):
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
        if kind in ("patch", "kev") and dec == "approved":
            capacity.record_approval(rec["decided_at"], rec["ticket_id"] or "", (rec["cves"] or [""])[0], rec["asset_id"],
                                     brief_id=rec["brief_id"], mode=rec["mode"])
        if kind == "patch" and rec["ticket_id"]:
            t = briefs.load_ticket(rec["ticket_id"])
            if t:
                t.update(status=dec, approved_by="CISO (console)" if dec == "approved" else None, decided_at=rec["decided_at"])
                (config.state_dir() / "tickets" / f"{t['ticket_id']}.json").write_text(json.dumps(t, indent=2))
    _path().write_text(json.dumps(have, indent=2))
    return {"recorded": done, "unchanged": skipped, "errors": errors, "total": len(have), "audit_entries_seen": audit,
            "modes": {k: have[k]["mode"] for k in done},
            "note": "only 'live' approvals of live briefs count against this month's live emergency budget"}
