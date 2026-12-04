"""Watch list (state/watchlist.json): CVEs to re-check each morning, and what changed since the last check.

Leakage protection: read(as_of) only returns entries added on or before as_of and not removed before it;
re-checks call kev_status / epss with the same as_of.
"""
from __future__ import annotations

import json

import pandas as pd

from . import config, epss, kev

EPSS_CHANGE_ABS = 0.05          # report an EPSS move of at least 5 points ...
EPSS_CHANGE_REL = 2.0           # ... or a doubling


def _path():
    return config.state_dir() / "watchlist.json"


def _load() -> dict:
    p = _path()
    return json.loads(p.read_text()) if p.exists() else {"entries": {}}


def _save(data: dict) -> None:
    _path().write_text(json.dumps(data, indent=2))


def read(as_of: pd.Timestamp, tz: str, recheck: bool = True) -> dict:
    iso = as_of.isoformat()
    data = _load()
    live = {c: e for c, e in data["entries"].items()
            if e["added_on"] <= iso and not (e.get("removed_on") and e["removed_on"] <= iso)}
    out = {"as_of": iso, "count": len(live), "entries": [], "changes": []}
    scores = epss.epss(list(live), as_of, tz)["scores"] if (recheck and live) else {}
    for c, e in sorted(live.items()):
        row = {"cve_id": c, **{k: e.get(k) for k in ("added_on", "asset_id", "reason", "last_tier", "last_percentile",
                                                       "last_epss", "last_in_kev", "last_checked")}}
        if recheck:
            k = kev.kev_status(c, as_of, tz)
            ep = (scores.get(c) or {}).get("epss")
            row.update(now_in_kev=k["in_kev"], now_kev_date=k.get("date_added"), now_ransomware=k.get("ransomware"),
                       now_epss=ep)
            if k["in_kev"] and not e.get("last_in_kev"):
                out["changes"].append({"cve_id": c, "change": f"added to CISA KEV on {k['date_added']}",
                                       "source_tool": "kev_status", "previous_tier": e.get("last_tier")})
            old = e.get("last_epss")
            if ep is not None and old is not None and (abs(ep - old) >= EPSS_CHANGE_ABS or
                                                       (old > 0 and (ep / old >= EPSS_CHANGE_REL or old / max(ep, 1e-9) >= EPSS_CHANGE_REL))):
                out["changes"].append({"cve_id": c, "change": f"EPSS moved from {old:.3f} to {ep:.3f}",
                                       "source_tool": "epss", "previous_tier": e.get("last_tier")})
        out["entries"].append(row)
    return out


def write(as_of: pd.Timestamp, updates: list[dict]) -> dict:
    """updates: [{cve_id, action: add|update|remove, reason?, asset_id?, tier?, percentile?, epss?, in_kev?}]"""
    iso = as_of.isoformat()
    data = _load()
    done = []
    for u in updates:
        c = u["cve_id"].strip().upper()
        action = u.get("action", "update")
        e = data["entries"].get(c)
        if action == "remove":
            if e:
                e["removed_on"], e["removed_reason"] = iso, u.get("reason", "")
                done.append(f"removed {c}")
            continue
        if e is None or (e.get("removed_on") and action == "add"):
            e = data["entries"][c] = {"added_on": iso, "history": []}
        for k_in, k_out in (("asset_id", "asset_id"), ("reason", "reason"), ("tier", "last_tier"),
                            ("percentile", "last_percentile"), ("epss", "last_epss"), ("in_kev", "last_in_kev")):
            if k_in in u and u[k_in] is not None:
                e[k_out] = u[k_in]
        e["last_checked"] = iso
        e.pop("removed_on", None)
        e["history"].append({"as_of": iso, **{k: u.get(k) for k in ("tier", "percentile", "epss", "in_kev")}})
        done.append(f"{action} {c}")
    _save(data)
    return {"as_of": iso, "done": done, "count": sum(1 for e in data["entries"].values() if not e.get("removed_on"))}
