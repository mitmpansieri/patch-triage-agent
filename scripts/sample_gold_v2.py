"""Draw the NEW asset-matching gold set (v2, 2026-12-05) WITHOUT running the matcher.

Pairs come from September 2026 days not used for tuning (8, 9, 14, 15 Sep excluded) and exclude every
(vendor, product) pair of the old gold set. Labels are written afterwards, by name only, into
eval/gold_asset_pairs_v2.csv; only then is eval/matching_eval.py run on it.
Strata (seed 20261205): 20 random, 20 vendor shares a word with a declared vendor, 20 vendor AND product share a
word with the same declared asset (enough positives).
"""
import csv, gzip, json, random, re, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from analyst.nvd import affected_pairs  # noqa: E402

TUNED = {"20260908", "20260909", "20260914", "20260915"}
old = {(r["vendor"].lower(), r["product"].lower()) for r in csv.DictReader((ROOT / "eval/gold_asset_pairs.csv").open())}
assets = list(csv.DictReader((ROOT / "company/assets.csv").open()))
W = lambda s: {w for w in re.findall(r"[a-z0-9]+", s.lower()) if len(w) > 2 and w not in {"inc", "corp", "the", "for", "and", "server", "software", "foundation", "project", "networks", "systems"}}
pairs = {}
for f in sorted((ROOT / "data/cache/nvd").glob("day_202609*.json.gz")):
    if f.stem.split("_")[1][:8] in TUNED:
        continue
    for r in json.loads(gzip.decompress(f.read_bytes()))["records"]:
        for v, p in affected_pairs(r):
            k = (v.strip(), p.strip())
            if all(k) and (k[0].lower(), k[1].lower()) not in old and k not in pairs:
                pairs[k] = r["id"]
keys = sorted(pairs)
vend = [k for k in keys if any(W(k[0]) & W(a["vendor"]) for a in assets)]
both = [k for k in vend if any(W(k[0]) & W(a["vendor"]) and W(k[1]) & W(a["product"]) for a in assets)]
rnd = random.Random(20261205)
pick, out = [], []
for name, pool, n in (("both_overlap_20", both, 20), ("vendor_declared_20", vend, 20), ("random_20", keys, 20)):
    pool = [k for k in pool if k not in pick]
    for k in rnd.sample(pool, n):
        pick.append(k); out.append((k, name))
with (ROOT / "eval/gold_asset_pairs_v2.csv").open("w", newline="") as fh:
    w = csv.writer(fh); w.writerow(["pair_id", "vendor", "product", "example_cve", "expected_asset", "note", "stratum"])
    for i, ((v, p), s) in enumerate(out, 1):
        w.writerow([i, v, p, pairs[(v, p)], "", "", s])
print(len(out), "pairs; pool sizes", len(keys), len(vend), len(both))
