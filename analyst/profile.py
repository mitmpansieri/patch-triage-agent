"""The company profile: the ONLY description of the company the tools use (the CISO edits these files).

company/settings.toml   settings (capacity, hours, $/hour, due days, time zone, ...)
company/assets.csv      declared assets: asset_id, vendor, product, exposure, criticality, owner_team, cpe, notes
company/aliases.csv     alias_vendor, alias_product ('*' = any product of that vendor), asset_id, source
Nothing is ever discovered by scanning: if it is not declared here, it is not an asset.
"""
from __future__ import annotations

import csv
import tomllib
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from . import config

EXPOSURES = ("internet-facing", "internal")
CRITICALITIES = ("high", "medium", "low")
WEEKDAYS = ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday")
ASSET_COLUMNS = ["asset_id", "vendor", "product", "exposure", "criticality", "owner_team", "cpe", "notes"]
DEFAULTS = {
    "timezone": "America/New_York", "brief_time": "08:00", "emergency_patches_per_month": 4,
    "hours_per_patch": 16.0, "ciso_decision_max": 5,
    "patch_cycle": {"week_of_month": 3, "weekday": "Saturday", "regular_hours_per_month": 210}, "cost_per_hour_usd": 120.0, "due_days": {"patch_now": 7, "watch": 30},
    "investigate_top": 15, "safety_net": {"min_percentile": 99.5, "max_items": 5}, "tiebreak_band_pct": 1.0,
}


class ProfileError(ValueError):
    pass


@dataclass
class Profile:
    settings: dict
    assets: list[dict]
    aliases: list[dict] = field(default_factory=list)
    folder: Path | None = None

    @property
    def tz(self) -> str:
        return self.settings["timezone"]

    @property
    def brief_time(self) -> str:
        return self.settings["brief_time"]

    def asset(self, asset_id: str) -> dict | None:
        return next((a for a in self.assets if a["asset_id"] == asset_id), None)


def _read_csv(path: Path) -> list[dict]:
    with path.open(newline="", encoding="utf-8") as f:
        return [{k.strip(): (v or "").strip() for k, v in row.items()} for row in csv.DictReader(f)]


def load(folder: Path | None = None) -> Profile:
    folder = Path(folder) if folder else config.company_dir()
    return _load_cached(str(folder.resolve()), *(p.stat().st_mtime if p.exists() else 0 for p in
                        (folder / "settings.toml", folder / "assets.csv", folder / "aliases.csv")))


@lru_cache(maxsize=8)
def _load_cached(folder: str, *_mtimes) -> Profile:
    folder = Path(folder)
    if not (folder / "settings.toml").exists() or not (folder / "assets.csv").exists():
        raise ProfileError(f"company profile not found in {folder} (need settings.toml and assets.csv)")
    raw = tomllib.loads((folder / "settings.toml").read_text(encoding="utf-8"))
    settings = {**DEFAULTS, **raw}
    for k in ("due_days", "safety_net", "patch_cycle"):
        settings[k] = {**DEFAULTS[k], **raw.get(k, {})}
    errors = []
    for k in ("emergency_patches_per_month", "hours_per_patch", "cost_per_hour_usd", "ciso_decision_max"):
        if not isinstance(settings[k], (int, float)) or settings[k] < 0:
            errors.append(f"settings.{k} must be a number >= 0")
    pc = settings["patch_cycle"]
    if pc.get("weekday") not in WEEKDAYS or pc.get("week_of_month") not in (1, 2, 3, 4):
        errors.append(f"settings.patch_cycle: weekday must be one of {WEEKDAYS}, week_of_month 1-4")
    assets = _read_csv(folder / "assets.csv")
    missing = [c for c in ASSET_COLUMNS[:6] if assets and c not in assets[0]]
    if missing:
        errors.append(f"assets.csv is missing columns {missing}")
    seen = set()
    for i, a in enumerate(assets, start=2):
        for c in ASSET_COLUMNS:
            a.setdefault(c, "")
        if not a["asset_id"] or a["asset_id"] in seen:
            errors.append(f"assets.csv line {i}: asset_id missing or duplicated")
        seen.add(a["asset_id"])
        if a["exposure"] not in EXPOSURES:
            errors.append(f"assets.csv line {i}: exposure must be one of {EXPOSURES}")
        if a["criticality"] not in CRITICALITIES:
            errors.append(f"assets.csv line {i}: criticality must be one of {CRITICALITIES}")
        if not a["vendor"] or not a["product"] or not a["owner_team"]:
            errors.append(f"assets.csv line {i}: vendor, product and owner_team are required")
    aliases = _read_csv(folder / "aliases.csv") if (folder / "aliases.csv").exists() else []
    for i, al in enumerate(aliases, start=2):
        if al.get("asset_id") not in seen:
            errors.append(f"aliases.csv line {i}: unknown asset_id {al.get('asset_id')!r}")
    if errors:
        raise ProfileError("; ".join(errors))
    return Profile(settings=settings, assets=assets, aliases=aliases, folder=folder)
