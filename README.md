# Overnight Vulnerability Analyst (MIT 15.071 Project 2)

A weekday 08:00 vulnerability brief for the CISO of a **fictional** demo hospital. Claude Code is the agent; this
repo supplies the tools (plain Python, exposed over MCP) and the procedure (a Claude Code skill).
Design and decisions: `PLAN.md`, `CLAUDE.md`.

## Setup
```bash
python3.13 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python scripts/build_cpe_index.py        # once, ~45 min (NVD CPE names for asset matching layer 3)
.venv/bin/python -m pytest                          # 62 tests, ~25 s (offline)
```

## Use
- **Interactive:** open Claude Code in this folder, approve the `analyst` MCP server, then
  "run the morning brief for 2026-09-15" (skill `morning-brief`) or ask questions (skill `ciso-questions`).
- **Headless replay of a past morning** (no leakage: the server's clock is fixed):
  ```bash
  claude -p "Run the morning brief for as_of 2026-09-15." \
    --strict-mcp-config --mcp-config eval/runs/<run>/mcp_replay.json \
    --allowedTools "mcp__analyst" "Skill" --output-format json
  ```
  where `mcp_replay.json` starts `mcp_server/server.py` with `ANALYST_AS_OF` and `ANALYST_STATE_DIR` set.
- Outputs: `state/briefs/<date>.{json,md}`, draft tickets in `state/tickets/` (never acted on).

## Pieces
| Folder | What |
|---|---|
| `analyst/` | the tools: NVD window, KEV, EPSS, signals, asset matching, scoring, capacity, watch list, briefs |
| `mcp_server/server.py` | 13 MCP tools wrapping `analyst/` |
| `p1_model/` | Project 1's model + scoring code (copied; `PROVENANCE.md`; exact-match check `verify_equivalence.py`) |
| `company/` | the demo company's declared assets, aliases and settings (the only files the CISO edits) |
| `eval/` | ground truth (KEV 2026-12-04) and replay runs |

## Limitations (so far)
No version-level matching; CNA-supplied day-0 data only (later CNA edits and rejected CVEs can't be replayed
exactly); NVD reference tags withheld in replays; US holidays not counted; no web search (future extension).
