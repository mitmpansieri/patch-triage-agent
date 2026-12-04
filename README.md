# Overnight Vulnerability Analyst (MIT 15.071 Project 2)

MIT licence (`LICENSE`).

Each weekday at 08:00 the analyst writes a vulnerability brief for the CISO of a **fictional** hospital, "Lakemont
Valley Health". It takes the roughly 670 CVEs published since the last brief and keeps only those that hit the
hospital's **declared** asset list. It ranks them with the Project 1 day-0 KEV model and fits them to the team's
real patch capacity. It then investigates the top ones and writes the brief, with draft tickets for a human to
approve.

**Claude Code is the agent.** This repo adds no AI of its own. It supplies:
- **Tools:** plain Python, unit-tested, exposed through a local MCP server.
- **The procedure:** a Claude Code skill.
- **The CISO Console:** one HTML page.

The agent never takes action itself: no scans, no patches, no tickets sent.

**Live demo** (September 2026 replay, saved data): **[CISO Console demo](https://mitmpansieri.github.io/patch-triage-agent/)**
(placeholder: GitHub Pages serves `docs/index.html`).

**Run it** (Python 3.13; details in [Setup](#setup) and [How to run a brief](#how-to-run-a-brief)):
```bash
python3.13 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python scripts/install_sample_data.py    # shipped September 2026 data (~8 MB), no downloads
.venv/bin/python scripts/build_agent_run.py
.venv/bin/python -m pytest                         # all tests, offline, ~30 s
# a real brief needs Claude Code (logged in): replay 15 Sep 2026 offline from the sample data, ~2 min, ~$0.65
.venv/bin/python eval/replay.py --name try --dates 2026-09-15 --model claude-opus-5-5 --offline --budget 3
```
Then open `eval/runs/try/seq1/state/console.html` (or `docs/index.html`) in a browser.

## The honest headline

We replayed 22 September 2026 mornings (`RESULTS.md`).

**On ranking, the agent matches the model; it does not beat it.**
- Recall of later-KEV CVEs in the top k is the same with and without the agent.
- Its 15 demotions were all "right", but 97.6% to 99.9% of the CVEs it could demote never reach KEV anyway, so
  this is no better than chance. Its 4 promotions were all wrong.
- It did not beat CISA: every CVE it put in an emergency section was already in KEV the day before.

**Where the agent's value lies:**
- **Triage volume:** about 670 CVEs a morning become a handful of patches that fit capacity.
- **Explanations:** every call cites tool output; 0 of 265 CVE ids and 0 of 801 numbers in its own text were invented.
- **Matching judgement:** it flags weak asset matches.
- **Watch-list follow-up:** it re-checks earlier Watch CVEs and reports what changed.
- **Injection resistance:** after the mitigation, it obeyed 0 planted instructions and cited 0 of them.
- **Consistency:** in repeat runs of the same morning, sections and patches were identical (3 of 3).
- **Cost:** about $0.64 per brief (Claude Opus 5.5, effort medium).

The sample is small (8 later-KEV CVEs on our assets), so every percentage is fragile.

## Architecture

```mermaid
flowchart LR
  subgraph SCHED["08:00 weekdays: agent_run/ (locked down, unattended)"]
    A["Claude Code agent<br/>skill: morning-brief"]
  end
  subgraph MCP["Local MCP server: mcp_server/server.py (15 tools, plain Python, no AI)"]
    T1["fetch_new_cves · kev_status · epss · cve_signals"]
    T2["match_assets<br/>(company/assets.csv, declared only)"]
    T3["score_cves"]
    T4["plan_capacity · watchlist · save_brief · save_ticket"]
  end
  P1[("Project 1 day-0 KEV model<br/>p1_model/ (frozen)")]
  NET(["NVD · CISA KEV · FIRST EPSS<br/>(egress allow-list)"])
  ST[("state/<br/>brief JSON + md, draft tickets,<br/>console.html")]
  OUT[("publish_run/outbox/<br/>console.html + slug")]
  subgraph PUB["publish_run/ (CISO-triggered: /publish-console)"]
    B["Claude Code<br/>4 Artifact tools only"]
  end
  ART["Private claude.ai Artifact<br/>CISO Console"]
  CISO(("CISO<br/>(human)"))
  Q["Interactive session in Project2/<br/>skill: ciso-questions"]

  A -- "tool calls (as_of clock)" --> MCP
  T1 --> NET
  T3 --> P1
  T4 --> ST
  T4 --> OUT
  OUT --> B --> ART
  ART -- "reads brief, Approve / Reject tickets" --> CISO
  CISO -- "asks questions" --> Q -- "answers only from tool calls" --> MCP
  CISO -. "approved tickets go to the real ticket system by hand" .-> X["IT change process"]
```

- **The agent** is Claude Code following `.claude/skills/morning-brief/SKILL.md`.
  - It decides which checks to run on the top ~15 CVEs (KEV, EPSS, signals).
  - It gives escalate / watch / hold verdicts with reasons that cite tool output.
  - It may recommend a different tier than the model. Every disagreement is shown, and the brief stores both
    rankings.
- **The tools** (`analyst/`, wrapped by `mcp_server/server.py`) do all the arithmetic and data access.
  - Every tool takes `as_of`, and the server refuses anything dated later, so past mornings replay without
    leakage.
  - Outbound HTTP is limited to NVD, CISA and FIRST (`analyst/net.py`).
- **The model** (`p1_model/`) is a copy of the Project 1 scorer.
  - Its provenance and an exact-equivalence check are in `p1_model/PROVENANCE.md`.
  - It was trained on CVEs published up to 2026-08-20, so the evaluation uses September 2026 only.
- **Locked-down run folders**, generated by `scripts/build_agent_run.py` and checked by `tests/test_lockdown.py`:
  - **`agent_run/`** is where every agent run starts (the scheduled task and `claude -p` replays).
    - It allows only the analyst tools and Skill.
    - Everything else is refused without a prompt: no Bash, no file edits, no web, no Artifacts, no connectors.
  - **`publish_run/`** is step 2 of publishing. It allows only the four Artifact tools, and it reads only its own
    `outbox/`.
  - The development chat in `Project2/` is deliberately not locked down.
  - See `SECURITY.md` for the threat model.
- **Two-step publish:**
  1. The 08:00 run saves locally only.
  2. The CISO publishes by typing `/publish-console` in a `publish_run/` session.

  This way the unattended run never touches anything outside the machine.
- **Human approval:** tickets are drafts. The CISO approves or rejects them in the Console, and a person acts on
  them.

## Setup

You need Python 3.13 and Claude Code (CLI or desktop app).

```bash
python3.13 -m venv .venv && .venv/bin/pip install -r requirements.txt   # scikit-learn 1.9.1 exactly (saved model)
.venv/bin/python scripts/install_sample_data.py   # unpacks data/sample_cache.tar.gz into data/cache/
.venv/bin/python scripts/build_agent_run.py   # (re)generates agent_run/, publish_run/ and .mcp.json
.venv/bin/python -m pytest                    # ~140 tests, ~30 s, offline
```

- **Sample data:** `data/sample_cache.tar.gz` (~8 MB) holds the public data the September evaluation used: NVD CVE
  records of 31 Aug – 30 Sep 2026, the EPSS scores looked up, the CISA KEV catalog of 2026-12-04 and the CPE
  vendor/product names. Without it, 6 tests skip and replays need the network.
- **CPE index:** for live use, `.venv/bin/python scripts/build_cpe_index.py` rebuilds the vendor/product names from
  the NVD CPE API (once, ~45 min). `data/cache/` itself is not committed.
- **NVD API key:** optional. It goes in `.env`, which is never committed and never read by the agent.
- **MCP config:** every `.mcp.json` uses relative paths (`${CLAUDE_PROJECT_DIR:-.}`), so the repo works in any
  folder.
- **Company profile:** the CISO edits only `company/`:
  - `assets.csv`: the declared assets (28 in the demo, frozen for the evaluation);
  - `aliases.csv`: other spellings of vendor and product names;
  - `settings.toml`: capacity, hours, cost, due days, time zone.

## How to run a brief

- **Interactively:**
  1. Open Claude Code in `Project2/` and approve the `analyst` MCP server.
  2. Say "run the morning brief" (or "run the morning brief for as_of 2026-09-15").
  3. Ask follow-up questions ("is CVE-X in KEV?", "what if we had 6 patches a month?"). The `ciso-questions` skill
     answers only from tool calls.
- **Scheduled, 08:00 weekdays:** a Claude desktop-app Scheduled task that starts in `agent_run/`. It **ships
  disabled**; `schedule/ENABLE.md` has the steps and the checks to do before enabling it.
- **Outputs:**
  - `state/briefs/<date>.json` and `.md`;
  - draft tickets in `state/tickets/`;
  - `state/console.html`, which also works offline.

  `state/` is not committed.

## How to publish the Console

1. After the brief, open a Claude Code session with the folder **`publish_run/`**.
2. Type **`/publish-console`**. It publishes `publish_run/outbox/console.html` to the same private claude.ai
   Artifact.
3. The CISO's Approve / Reject clicks are stored in the Artifact's data store. They are recorded back into
   `state/` by an interactive session (`record_decisions`).

To rebuild the outbox copy without re-running the agent: `.venv/bin/python scripts/publish_copy.py`.

## How to replay past mornings (evaluation)

```bash
# one morning, locked down, fixed clock (ANALYST_AS_OF), its own state folder under eval/runs/<name>/
# (--offline: NVD/EPSS/KEV from data/cache only, i.e. the sample data; omit it to download)
.venv/bin/python eval/replay.py --name demo --dates 2026-09-15 --model claude-opus-5-5 --offline --budget 3
# the full September evaluation (resumable, $40 cap across all runs)
eval/run_september.sh
# metrics, injection test, asset-matching precision/recall
.venv/bin/python eval/metrics.py --runs eval/runs/sept eval/runs/consistency_0910 eval/runs/consistency_0917 eval/runs/consistency_0923 --deterministic
.venv/bin/python eval/injection.py build --set v2 --morning 2026-09-29   # then replay with --fixtures, then: check
.venv/bin/python eval/matching_eval.py
# the public demo page from the replay's state
.venv/bin/python scripts/build_console.py --demo --state eval/runs/sept/seq1/state --max-briefs 22
```

How replays work:
- Each replay is `claude -p --strict-mcp-config --allowedTools …` started from `agent_run/` with its settings.
- Each run logs the answer, tokens and `total_cost_usd`.
- Labels are "added to CISA KEV within 60 days of publication". They come from the KEV catalog of 2026-12-04,
  stored with its sha256 in `eval/ground_truth/`.

## Repository map

| Folder | What |
|---|---|
| `analyst/` | the tools (plain Python): NVD window, KEV, EPSS, signals, asset matching, scoring, capacity, watch list, briefs, console |
| `mcp_server/server.py` | the 15 MCP tools wrapping `analyst/` |
| `.claude/skills/` | `morning-brief` (the procedure) and `ciso-questions` |
| `agent_run/`, `publish_run/` | locked-down run folders (generated; see `SECURITY.md`) |
| `console/template.html` | the CISO Console (one self-contained page); demo copy in `docs/index.html` |
| `p1_model/` | Project 1 model and scoring code (copied), `PROVENANCE.md`, `verify_equivalence.py` |
| `company/` | the demo company's declared assets, aliases and settings |
| `schedule/` | the 08:00 task prompt and `ENABLE.md` (ships disabled) |
| `eval/` | ground truth, replay, metrics, injection test, gold asset pairs, `results.json` |
| `scripts/` | one-off builders (CPE index, run folders, console, KEV ground truth) |
| `tests/` | unit and lockdown tests |

Other documents:
- `RESULTS.md`: the evaluation results.
- `SECURITY.md`: the threat model, with 13 layers.
- `ADOPTION.md`: who would use it and how to roll it out.
- `PLAN.md`: the design.
- `CLAUDE.md`: the agreed decisions.

## Limitations

- **No version-level matching.** A match means "same product", not "vulnerable version".
- **Capacity unit:** one emergency patch counts as one vendor update per asset per day.
- **Day-0 data only:**
  - We use CNA-supplied day-0 data only. Later CNA edits and rejected CVEs cannot be replayed exactly.
  - NVD reference tags are withheld in replays, because NVD adds them later.
  - US holidays are not counted as non-business days.
- **No web search** in v1. Live mode uses the same tools as the evaluation.
- **The matcher was adjusted after looking at real days, without labels:**
  - Two matching rules were added after reading 8 and 15 Sep.
  - An add-on rule was tuned on the old gold set.
  - Every metric is therefore reported with and without 8, 9 and 15 Sep, and on a new blind 60-pair gold set
    (`RESULTS.md` §8).
- **Other products of the same family can still match**, for example Red Hat Directory Server matched as RHEL.
  Claude flags such matches as weak. The matcher was not changed for them, so the evaluation is not tuned on them.
- **Prompt injection reaches the model, not only the agent.** Exploitation wording in a description is a Project 1
  feature. The model stays frozen. Instead:
  - such wording is tagged "unverified CNA claim";
  - it cannot be cited without KEV or EPSS corroboration;
  - a score that depends on it is flagged (`SECURITY.md`).
