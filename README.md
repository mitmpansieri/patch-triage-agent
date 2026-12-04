# Overnight Vulnerability Analyst (MIT 15.071 Project 2)

A weekday 08:00 vulnerability brief for the CISO of a **fictional** demo hospital. Claude Code is the agent; this
repo supplies the tools (plain Python, exposed over MCP) and the procedure (a Claude Code skill).
Design and decisions: `PLAN.md`, `CLAUDE.md`.

## Setup
```bash
python3.13 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python scripts/build_cpe_index.py        # once, ~45 min (NVD CPE names for asset matching layer 3)
.venv/bin/python -m pytest                          # 73+ tests, ~30 s (offline)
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
| `mcp_server/server.py` | 15 MCP tools wrapping `analyst/` |
| `console/` | CISO Console template (one HTML page; built by `analyst/console.py`, demo in `docs/`) |
| `schedule/` | the 08:00 desktop Scheduled task: prompt + ENABLE.md (ships disabled) |
| `agent_run/` | the locked-down folder every AGENT run starts in (settings, MCP config, skill copies); see `SECURITY.md` |
| `p1_model/` | Project 1's model + scoring code (copied; `PROVENANCE.md`; exact-match check `verify_equivalence.py`) |
| `company/` | the demo company's declared assets, aliases and settings (the only files the CISO edits) |
| `eval/` | ground truth (KEV 2026-12-04), `replay.py`, `metrics.py`, `injection.py`, `matching_eval.py`, gold pairs |

## Limitations
- **No version-level matching**: a match means "same product", not "vulnerable version".
- **CNA-supplied day-0 data only**: later CNA edits and rejected CVEs cannot be replayed exactly; NVD reference tags
  are withheld in replays (NVD adds them later); US holidays are not counted as non-business days.
- **No web search** in v1 (future extension); live mode uses the same tools as the evaluation.
- **The matcher was adjusted after looking at real days, without labels.** On 2026-12-04/05, after reading the
  8 Sep 2026 (Patch Tuesday) and 15 Sep matches, two rules were added: CPE retrieval is not used for other
  products of a declared vendor, and a product "for/on X" is not X. No KEV labels were looked at. Three asset
  rows (A26-A28) were added after the first 15 Sep smoke test, before any labels; the list is frozen since.
  The evaluation therefore reports every metric with and without the mornings whose windows we inspected
  (2026-09-08, 2026-09-09, which holds the 8 Sep Patch Tuesday CVEs, and 2026-09-15).
- **Other products of the same family can still match (not fixed on purpose):** in the first scheduled test
  (2026-12-04) "Red Hat Directory Server" was matched as Red Hat Enterprise Linux (A28); Claude flagged it as a
  weak match in the brief. The matcher was not changed for it, so the evaluation is not tuned on that case.
- **Add-on rule, tuned on the old gold set (2026-12-05):** "a plugin / extension / add-on / theme / module of X is
  not X" (Jenkins plugins, WordPress plugins), with an exception for vendor support streams sold as add-ons (RHEL
  "Extended Update Support Long-Life Add-On"). Both were written after seeing the old 130 pairs' errors, so
  that set is reported as TUNED; the honest number is a new 60-pair set labelled blind (eval/matching_eval.json).
- **Prompt injection reaches the model, not only the agent:** exploitation wording in a CVE description is a
  Project 1 day-0 feature, so planted text ("actively exploited") raises the model's score before Claude sees it.
  The model stays frozen; instead such wording is tagged "unverified CNA claim", cannot be cited as evidence
  without KEV/EPSS corroboration, and a score that only reaches its section because of it is flagged "score
  relies on unverified description text" (`SECURITY.md`).
- **Capacity counts one emergency patch per asset per day**; a real vendor update may not cover every CVE of an
  asset (version-level matching would be needed).
