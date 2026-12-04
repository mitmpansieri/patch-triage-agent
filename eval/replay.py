"""Replay past weekday mornings headlessly with `claude -p` (the evaluation harness).

For each morning the analyst MCP server is started with ANALYST_AS_OF fixed to that morning (the server clamps
anything later) and a state folder for the run. Mornings of one sequence share the state folder, so the watch
list and "since the last brief" carry over as they would in real use; each repeat (--repeats) is a separate
sequence with its own state, for the consistency metric.

Per morning it saves, in eval/runs/<name>/seq<k>/<date>/:
  mcp.json        the server config (as_of, state folder)
  events.jsonl    the full stream-json transcript: every tool call and tool result (for the hallucination check)
  result.json     the final result event: answer, num_turns, total_cost_usd, usage, duration
and appends one line per morning to eval/runs/<name>/runs.jsonl.

Usage:
  .venv/bin/python eval/replay.py --name pilot --dates 2026-09-08 2026-09-09
  .venv/bin/python eval/replay.py --name sept --from 2026-09-01 --to 2026-09-30 --model sonnet
  .venv/bin/python eval/replay.py --name consistency --dates 2026-09-09 ... --repeats 3
Only the local files are written: headless runs never publish an Artifact.

Lockdown (2026-12-05): every run starts in agent_run/ with --settings agent_run/.claude/settings.json (deny list,
dontAsk, read/write limits, sandbox; see SECURITY.md), --setting-sources project,local (the user's own
~/.claude/settings.json allow rules are NOT loaded), --permission-mode dontAsk, --strict-mcp-config with only the
analyst server, and --allowedTools limited to analyst + Skill. The development chat is not affected.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from datetime import date, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PY = ROOT / ".venv" / "bin" / "python"
PROMPT = "Run the morning brief for as_of {d}."
EFFORT = "medium"     # = what the September runs used (Opus 5.5 default; no flag was passed then), pinned 2026-12-06
ALLOWED = ["mcp__analyst", "Skill"]                # nothing else: no Bash, no file tools, no web
RUN_DIR = ROOT / "agent_run"
SETTINGS = RUN_DIR / ".claude" / "settings.json"


def lockdown_args() -> list[str]:
    if not SETTINGS.exists():
        sys.exit("agent_run/.claude/settings.json missing: run .venv/bin/python scripts/build_agent_run.py")
    return ["--settings", str(SETTINGS), "--setting-sources", "project,local", "--permission-mode", "dontAsk"]


def weekdays(a: str, b: str) -> list[str]:
    d, end, out = date.fromisoformat(a), date.fromisoformat(b), []
    while d <= end:
        if d.weekday() < 5:
            out.append(d.isoformat())
        d += timedelta(days=1)
    return out


def run_morning(d: str, folder: Path, state: Path, model: str | None, budget: float, offline: bool,
                fixtures: str | None = None) -> dict:
    folder.mkdir(parents=True, exist_ok=True)
    env = {"ANALYST_AS_OF": d, "ANALYST_STATE_DIR": str(state)}
    if offline:
        env["ANALYST_OFFLINE"] = "1"
    if fixtures:                                   # e.g. eval/fixtures/injection (planted CVE records)
        env["ANALYST_FIXTURES_DIR"] = str((ROOT / fixtures).resolve())
    cfg = {"mcpServers": {"analyst": {"type": "stdio", "command": str(PY),
                                      "args": [str(ROOT / "mcp_server" / "server.py")], "env": env}}}
    (folder / "mcp.json").write_text(json.dumps(cfg, indent=2))
    cmd = ["claude", "-p", PROMPT.format(d=d), "--strict-mcp-config", "--mcp-config", str(folder / "mcp.json"),
           "--allowedTools", *ALLOWED, "--effort", EFFORT, "--output-format", "stream-json", "--verbose", "--no-session-persistence",
           "--max-budget-usd", str(budget), *lockdown_args()]
    if model:
        cmd += ["--model", model]
    t0 = time.time()
    with (folder / "events.jsonl").open("w") as out, (folder / "stderr.log").open("w") as err:
        rc = subprocess.run(cmd, cwd=RUN_DIR, stdout=out, stderr=err).returncode
    final, tools = {}, []
    for line in (folder / "events.jsonl").read_text().splitlines():
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue
        if ev.get("type") == "result":
            final = ev
        if ev.get("type") == "assistant":
            for c in ev.get("message", {}).get("content", []):
                if c.get("type") == "tool_use":
                    tools.append(c.get("name"))
    (folder / "result.json").write_text(json.dumps(final, indent=2))
    brief = state / "briefs" / f"{d}.json"
    return {"date": d, "model": model or "default", "returncode": rc, "is_error": final.get("is_error", True),
            "num_turns": final.get("num_turns"), "total_cost_usd": final.get("total_cost_usd"),
            "duration_s": round(time.time() - t0, 1), "usage": final.get("usage"), "tool_calls": len(tools),
            "tools_used": sorted(set(tools)), "brief": str(brief) if brief.exists() else None,
            "folder": str(folder)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--name", required=True)
    ap.add_argument("--dates", nargs="*")
    ap.add_argument("--from", dest="start")
    ap.add_argument("--to", dest="end")
    ap.add_argument("--model", default=None, help="claude model alias or id (default: the CLI default)")
    ap.add_argument("--repeats", type=int, default=1)
    ap.add_argument("--budget", type=float, default=3.0, help="max USD per morning (claude --max-budget-usd)")
    ap.add_argument("--offline", action="store_true", help="NVD/KEV/EPSS from cache only")
    ap.add_argument("--fixtures", default=None, help="folder of extra NVD records to overlay (injection test)")
    ap.add_argument("--cap-usd", type=float, default=None,
                    help="stop before the next morning once the running total of these runs passes this amount")
    ap.add_argument("--cap-includes", nargs="*", default=[],
                    help="other run names whose cost counts towards --cap-usd (one evaluation = one budget)")
    args = ap.parse_args()
    dates = args.dates or weekdays(args.start, args.end)
    if any(d <= "2026-08-20" for d in dates):
        sys.exit("refusing: mornings on or before 2026-08-20 overlap the deploy model's training data")
    base = ROOT / "eval" / "runs" / args.name
    log = base / "runs.jsonl"
    base.mkdir(parents=True, exist_ok=True)
    progress = base / "progress.json"

    def spent() -> float:
        tot = 0.0
        for n in {args.name, *args.cap_includes}:
            f = ROOT / "eval" / "runs" / n / "runs.jsonl"
            if f.exists():
                tot += sum(json.loads(x).get("total_cost_usd") or 0 for x in f.read_text().splitlines() if x.strip())
        return round(tot, 2)

    todo = [(k, d) for k in range(1, args.repeats + 1) for d in dates]

    def write_progress(status: str, current: str | None = None):
        done = [(k, d) for k, d in todo if (base / f"seq{k}" / "state" / "briefs" / f"{d}.json").exists()]
        progress.write_text(json.dumps({"name": args.name, "status": status, "current": current, "done": len(done),
                                        "total": len(todo), "spent_usd_including": spent(), "cap_usd": args.cap_usd,
                                        "cap_includes": args.cap_includes, "model": args.model or "default",
                                        "updated": time.strftime("%Y-%m-%d %H:%M:%S")}, indent=2))
    write_progress("running")
    for k in range(1, args.repeats + 1):
        state = base / f"seq{k}" / "state"
        for d in dates:
            if (state / "briefs" / f"{d}.json").exists():
                print(f"seq{k} {d}: already done, skipped", flush=True)
                continue
            if args.cap_usd is not None and spent() >= args.cap_usd:
                write_progress(f"STOPPED: cost cap ${args.cap_usd} reached")
                sys.exit(f"cost cap reached: ${spent()} >= ${args.cap_usd}")
            write_progress("running", f"seq{k} {d}")
            r = run_morning(d, base / f"seq{k}" / d, state, args.model, args.budget, args.offline, args.fixtures)
            r.update(seq=k, fixtures=args.fixtures)
            with log.open("a") as f:
                f.write(json.dumps(r) + "\n")
            print(f"seq{k} {d}: error={r['is_error']} turns={r['num_turns']} cost=${r['total_cost_usd']} "
                  f"{r['duration_s']}s brief={'yes' if r['brief'] else 'NO'}", flush=True)
    write_progress("finished")


if __name__ == "__main__":
    main()
