"""EPSS (FIRST's Exploit Prediction Scoring System) for a CVE on a given date.

Source: api.first.org/data/v1/epss?cve=...&date=YYYY-MM-DD (public). Cached per (date, CVE).
Leakage protection: the date is never later than as_of's local date minus 1 day (EPSS for day D is published
around 00:00 UTC on D, so "yesterday" is always available by 08:00). A brand-new CVE often has no EPSS yet:
that is returned as null with a note, never as 0.
"""
from __future__ import annotations

import json
from datetime import date

import pandas as pd

from . import clock, config, net

URL = "https://api.first.org/data/v1/epss"


def _cache_path(d: date, cve: str):
    return config.cache_dir(f"epss/{d.isoformat()}") / f"{cve}.json"


def epss(cve_ids: list[str] | str, as_of: pd.Timestamp, tz: str, on_date: str | None = None) -> dict:
    ids = [cve_ids] if isinstance(cve_ids, str) else list(cve_ids)
    ids = list(dict.fromkeys(c.strip().upper() for c in ids))[:100]
    d, note = clock.clamp_date(on_date, as_of, tz, lag_days=1)
    results, todo = {}, []
    for c in ids:
        p = _cache_path(d, c)
        if p.exists():
            results[c] = json.loads(p.read_text())
        else:
            todo.append(c)
    if todo:
        try:
            page = net.get_json(URL, {"cve": ",".join(todo), "date": d.isoformat()}, timeout=60, tries=4, pause=2)
            got = {r["cve"]: {"epss": float(r["epss"]), "percentile": float(r["percentile"]), "date": r.get("date")}
                   for r in page.get("data", [])}
            for c in todo:
                results[c] = got.get(c)            # None = EPSS had no score for this CVE on that date
                _cache_path(d, c).write_text(json.dumps(results[c]))
        except Exception as exc:
            for c in todo:
                results[c] = None
            note = (note + " " if note else "") + f"EPSS unavailable ({type(exc).__name__}); not cached."
    missing = [c for c, v in results.items() if v is None]
    if missing:
        note = (note + " " if note else "") + f"No EPSS score on {d} for {len(missing)} CVE(s) (often: too new)."
    return {"date_used": d.isoformat(), "scores": results, "note": note.strip()}
