"""Exact-match check: Project 2's copied scorer vs Project 1's own ciso_tool.py, on the cached NVD day 2026-09-08.

Runs Project 1 UNCHANGED from p1_source/ in a separate process, with three guards:
  * `dotenv` is replaced by a stub that raises if called -> no .env can be read;
  * PYTHONDONTWRITEBYTECODE=1 -> nothing is written into the read-only clone;
  * shap.PermutationExplainer gets seed=0 (Project 1 left it unseeded, so its reasons were random run to run).
Then scores the same snapshot with p1_model/p1_scoring/scorer.py and compares every output column for every CVE:
floats with == (bit-identical), text with ==. Writes p1_model/equivalence_report.json.

Run:  .venv/bin/python p1_model/verify_equivalence.py [--explain-top 20]
"""
from __future__ import annotations

import argparse
import gzip
import json
import os
import pickle
import subprocess
import sys
import tempfile
from pathlib import Path

import pandas as pd

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
P1 = ROOT / "p1_source"
DAY = "2026-09-08"
SNAPSHOT = P1 / "data" / "nvd_tool_cache" / "day_20260908.json.gz"

P1_RUNNER = r'''
import sys, types, functools, pickle
blocked = types.ModuleType("dotenv")
def _blocked(*a, **k):
    raise RuntimeError("blocked: Project 2 never reads .env")
blocked.load_dotenv = _blocked
sys.modules["dotenv"] = blocked
import shap
shap.PermutationExplainer.__init__ = functools.partialmethod(shap.PermutationExplainer.__init__, seed=0)
sys.path.insert(0, sys.argv[1])
import ciso_tool
tool = ciso_tool.Tool()
df = ciso_tool.fetch_day(sys.argv[2])            # reads the cache; no network when the file exists
res = tool.score(df, explain_top=int(sys.argv[3]))
pickle.dump({"res": res, "kev": tool.kev_path.name, "n": len(df)}, open(sys.argv[4], "wb"))
'''


def run_p1(explain_top: int, out: Path) -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        runner = Path(tmp) / "run_p1.py"
        runner.write_text(P1_RUNNER)
        env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
        subprocess.run([sys.executable, "-I", "-B", str(runner), str(P1), DAY, str(explain_top), str(out)],
                       check=True, cwd=tmp, env=env)
    return pickle.loads(out.read_bytes())


def run_p2(explain_top: int) -> pd.DataFrame:
    sys.path.insert(0, str(HERE / "p1_scoring"))
    import scorer
    snap = json.loads(gzip.decompress(SNAPSHOT.read_bytes()))
    df = scorer.records_to_df(snap["records"], snap["fetched_at"])
    return scorer.Tool().score(df, explain_top=explain_top)


def compare(a: pd.DataFrame, b: pd.DataFrame) -> dict:
    report = {"rows_p1": len(a), "rows_p2": len(b), "columns": {}}
    same_cols = list(a.columns) == list(b.columns)
    report["same_columns"] = same_cols
    for c in a.columns:
        x, y = a[c], b[c]
        if pd.api.types.is_float_dtype(x):
            eq = ((x == y) | (x.isna() & y.isna()))
            maxdiff = float((x - y).abs().max()) if len(x) else 0.0
            report["columns"][c] = {"identical_rows": int(eq.sum()), "max_abs_diff": maxdiff}
        else:
            eq = (x.astype(str) == y.astype(str))
            report["columns"][c] = {"identical_rows": int(eq.sum())}
    report["all_identical"] = same_cols and len(a) == len(b) and all(
        v["identical_rows"] == len(a) for v in report["columns"].values())
    return report


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--explain-top", type=int, default=20)
    ap.add_argument("--report", default=str(HERE / "equivalence_report.json"))
    args = ap.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        p1 = run_p1(args.explain_top, Path(tmp) / "p1.pkl")
    p2 = run_p2(args.explain_top)
    rep = compare(p1["res"], p2)
    rep.update(day=DAY, snapshot=str(SNAPSHOT.relative_to(ROOT)), p1_kev_file=p1["kev"], explain_top=args.explain_top,
               decisions=p2["decision"].value_counts().to_dict(),
               top5=p2.head(5)[["cve_id", "vendor", "product", "percentile", "decision"]].to_dict("records"))
    Path(args.report).write_text(json.dumps(rep, indent=2, default=str))
    print(json.dumps({k: rep[k] for k in ("rows_p1", "rows_p2", "same_columns", "all_identical", "decisions")}, indent=2))
    bad = {c: v for c, v in rep["columns"].items() if v["identical_rows"] != rep["rows_p1"]}
    print("columns with differences:", bad or "none")
    sys.exit(0 if rep["all_identical"] else 1)


if __name__ == "__main__":
    main()
