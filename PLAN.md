# PLAN: Overnight Vulnerability Analyst (proposal, 3 Dec 2026)

Status: **approved 2026-12-03** with the decisions recorded in CLAUDE.md (daily budget, safety net, signals, 60-day
KEV labels). Friday's tools are built; see the bottom of this file for what changed while building.

---------------------------------------------------------------------------------------------------
## 1. Folder structure

```
Project2/
├── CLAUDE.md  PLAN.md  README.md  requirements.txt  .gitignore  .mcp.json
├── p1_source/                  read-only clone of Project 1 (git-ignored)
├── p1_model/                   the copied subset scoring needs
│   ├── PROVENANCE.md           source repo, commit 11667eb, sha256 of every copied file
│   ├── models/                 deploy_hgb.joblib, calibrator_deploy.joblib, deploy_models.json,
│   │                           calibrator_deploy.json, demo_reference_2026-07.csv, shap_background.csv
│   ├── data/                   nvd_sources.csv (CNA id -> name), 00_evo_monthly.csv, kev_20261120.csv (pinned)
│   └── p1_scoring/             parse.py, features.py, explain.py, scorer.py (copied code, see section 2 of the report)
├── analyst/                    THE TOOLS: plain Python, no AI, no MCP imports
│   ├── clock.py                as_of handling, time zone, "since last brief" windows, business days
│   ├── profile.py              loads company/ (settings, assets, aliases, tracker) and validates it
│   ├── nvd.py                  fetch_new_cves
│   ├── kev.py  epss.py  signals.py
│   ├── scoring.py              score_cves (wraps p1_model)
│   ├── matching.py             match_assets (alias, then fuzzy, then CPE retrieval)
│   ├── capacity.py             plan_capacity + monthly tracker
│   ├── watchlist.py  briefs.py (save_brief, save_ticket)
│   └── state.py                where state lives: state/ (live) or eval/runs/<id>/state (replay)
├── mcp_server/server.py        thin MCPServer wrappers: validate input, clamp as_of, short CISO text + JSON
├── .claude/skills/
│   ├── morning-brief/SKILL.md  the 7-step procedure, output contract, publishing rule
│   └── ciso-questions/SKILL.md answering questions, tool calls only
├── company/                    THE ONLY FILES THE CISO EDITS
│   ├── settings.toml  assets.csv  aliases.csv  capacity_tracker.csv
├── console/
│   ├── template.html           the single page (inline CSS/JS, no external requests)
│   └── build_console.py        inserts the brief JSON -> one self-contained HTML file
├── state/                      live outputs (git-ignored except .gitkeep)
│   ├── briefs/2026-12-07.{json,md,html}  tickets/  watchlist.json
├── data/cache/                 NVD day snapshots, KEV, EPSS, CPE name index (git-ignored)
├── eval/
│   ├── replay.py               runs claude -p per morning, logs answer/tokens/cost/tool calls
│   ├── metrics.py  hallucination_check.py
│   ├── gold_asset_pairs.csv    ~100 hand-checked (CVE vendor/product, asset) pairs
│   ├── injection_fixtures/     synthetic CVE records with planted instructions (clearly fake IDs)
│   ├── runs/                   one folder per run (git-ignored, summarised into results)
│   └── results.json  RESULTS.md
├── docs/                       GitHub Pages root: index.html (= console with demo data)
├── schedule/ENABLE.md          how to turn on the 08:00 task (desktop or cloud); task prompt text
├── tests/                      pytest, one file per analyst module
└── test_mcp/                   feasibility test (kept as is)
```
Why separate `analyst/` from `mcp_server/`: the tools stay testable without Claude or MCP, and the eval and
the console reuse the same functions.

---------------------------------------------------------------------------------------------------
## 2. Leakage: the general rule

`as_of` = the moment the brief is "written" (e.g. 2026-09-15 08:00 America/New_York, stored in UTC).
Three layers of protection:
1. **Every tool filters by date** (details per tool below).
2. **The server clamps.** In replay, `eval/replay.py` starts the MCP server with env `ANALYST_AS_OF=...`.
   Any `as_of`/`date` argument later than that is cut back to it, and the response says so. Claude cannot
   leak the future by typing today's date.
3. **Replay state is isolated.** Each replay writes to `eval/runs/<id>/state/`, so live watchlists, tickets
   and the capacity tracker are never read or changed by an evaluation.
Web search is not a tool, and `--allowedTools` excludes it in replay.

---------------------------------------------------------------------------------------------------
## 3. Tools: inputs, outputs, data sources, as_of

| Tool | Inputs | Output (JSON + 1–3 line CISO summary) | Data source | How as_of prevents leakage |
|---|---|---|---|---|
| `fetch_new_cves` | since, until (default: from the last brief), as_of | list of CVE records parsed with **Project 1's `parse_cve`**: id, published, CNA, vendor, product, CNA CVSS + vector, CWE, `description_day0`, notes | NVD CVE API 2.0, keyless, one cached snapshot per day (`fetched_at` kept), like P1's `fetch_day` | until ≤ as_of. Only **CNA-supplied day-0 fields** are used (no NVD/CISA enrichment and no CPE configurations, which NVD adds later). P1's rule: if fetched more than 7 days after publication, exploitation sentences are removed from the description. Residual risk: CNA edits made after publication, and CVEs rejected later (absent from the API). **Limitation, stated.** |
| `score_cves` | cve_ids (from the fetched set), as_of, explain_top=15 | per CVE: rank, score, percentile (vs July 2026), indicative probability, × base rate, P1 tier at P1's global capacity, 3 plain-English reasons (top N only; SHAP is slow), CNA warning | `p1_model/` | KEV vendor/product history counts only KEV entries dated **before publication** (already P1's rule) **and** ≤ as_of. The model's training cut-off is 2026-08-20, so eval mornings start in September. |
| `kev_status` | cve, as_of | in_kev, dateAdded, ransomware flag, days from publication to KEV | CISA KEV JSON (daily cache) | Listed only if dateAdded < as_of date (strictly before, because CISA adds entries during the day). |
| `epss` | cve, date | epss, percentile, model version, date actually used | api.first.org `?cve=&date=` (cached) | date clamped to ≤ as_of − 1 day (EPSS for day D appears around 00:00 UTC on D, so "yesterday" is safe at 08:00). New CVEs often have no EPSS yet: return `null` and say so, never 0. |
| `cve_signals` | cve, as_of | cheap evidence: CVSS attack vector/privileges/user interaction, CNA reference tags present at publication (vendor advisory, patch, exploit), vendor KEV history (count, last date), ransomware history of the vendor in KEV, days since publication, exploitation wording at day 0 | cached NVD record + KEV | Same filters as above. Tags or references added after as_of are dropped, using the record snapshot. |
| `match_assets` | vendor, product (as the CNA wrote them) | `{status: matched / candidate / none, asset_id, layer, confidence, evidence[]}` | `company/aliases.csv`, `company/assets.csv`, CPE vendor/product name index | Not time-dependent except the CPE name index (a static name list, so negligible). Deterministic, so it can be tested on the gold pairs. |
| `plan_capacity` | capacity (patches/month) **or** target (e.g. "cover top X%"), as_of | patches used this month, remaining, today's PATCH NOW allowance, hours, cost | `company/settings.toml` + `capacity_tracker.csv` (state dir) | Counts only approved patches dated < as_of in the as_of month. |
| `watchlist_read` / `watchlist_write` | as_of; entries {cve, reason, added_on, last_tier, last_epss, last_kev} | list / ok | `state/watchlist.json` (or the replay state) | Read returns entries added before as_of; write stamps `added_on = as_of`. |
| `save_brief` | brief JSON (schema below) | paths of .json, .md, .html | `state/briefs/` | Validates the schema. Refuses CVE IDs not returned by a tool in this run (first hallucination guard). |
| `save_ticket` | cve, asset, owner_team, due_date, summary, evidence | ticket id, status **"draft"** | `state/tickets/` | Drafts only. Approval happens in the console, by a human. |

**match_assets, the three layers**
1. *Alias table*: `company/aliases.csv` maps known spellings to an asset. It is seeded from Project 1's
   `clean_vendor` keys plus `KEV_VENDOR_ALIASES`, and the CISO can edit it. Exact match after cleaning → confidence 1.0.
2. *Fuzzy*: token-set similarity (stdlib `difflib`, or `rapidfuzz` if allowed) on cleaned vendor + product.
   ≥ 0.92 → matched, 0.75–0.92 → candidate.
3. *Retrieval*: character-n-gram TF-IDF (scikit-learn, already required) over the NVD CPE dictionary's
   unique vendor/product names. It returns the top 5 candidates with similarity, plus the CPE names that link a
   CNA spelling to an asset (e.g. CNA "Fortinet, Inc." / "FortiOS" ↔ `cpe:…:fortinet:fortios`).
   Claude decides; its decision and evidence go into the brief.
   CVEs with no vendor (CNA wrote "n/a") whose description mentions an asset's product name → "unmatched – needs review".
   Version-level matching is out of scope (limitation).

---------------------------------------------------------------------------------------------------
## 4. Company profile: format + demo company

Plain files a CISO can open in Excel or a text editor, read with the standard library (`tomllib`, `csv`).

`company/settings.toml`
```toml
company = "Lakemont Valley Health (FICTIONAL demo hospital)"
timezone = "America/New_York"
brief_time = "08:00"
emergency_patches_per_month = 8     # capacity
hours_per_patch = 6
cost_per_hour_usd = 120
due_days = { patch_now = 7, watch = 30 }
watch_multiple = 3.5                # Watch list size = 3.5 × today's PATCH NOW allowance (P1 default)
investigate_top = 15
safety_net = { min_percentile = 99.5, max_items = 5 }
tiebreak = { exposure = ["internet-facing", "internal"], criticality = ["high", "medium", "low"] }
```

`company/assets.csv` (one row per declared asset; ~25 rows in the demo)
```
asset_id,vendor,product,exposure,criticality,owner_team,notes
A01,Fortinet,FortiOS (SSL-VPN),internet-facing,high,Network,remote access for clinicians
A02,Citrix,NetScaler ADC,internet-facing,high,Network,
A03,Microsoft,Exchange Server,internet-facing,high,Messaging,
A04,Microsoft,Windows Server,internal,high,Infrastructure,
A05,VMware,ESXi,internal,high,Infrastructure,
A06,Progress,MOVEit Transfer,internet-facing,high,Data Exchange,lab results transfer
A07,Ivanti,Connect Secure,internet-facing,high,Network,
A08,Palo Alto Networks,PAN-OS,internet-facing,high,Network,
A09,Cisco,IOS XE,internal,medium,Network,
A10,Veeam,Backup & Replication,internal,high,Infrastructure,
A11,Oracle,Database Server,internal,high,Database,
A12,Apache,Tomcat,internal,medium,Applications,
A13,Atlassian,Confluence Data Center,internal,medium,IT Service,
A14,Google,Chrome,internal,medium,Endpoint,
A15,Mozilla,Firefox,internal,low,Endpoint,
A16,Adobe,Acrobat Reader,internal,medium,Endpoint,
A17,Zoom,Workplace,internal,low,Endpoint,telehealth
A18,SonicWall,SMA 100,internet-facing,medium,Network,
A19,WordPress,WordPress,internet-facing,medium,Web,patient portal site
A20,OpenSSL,OpenSSL,internal,medium,Infrastructure,
A21,Linux,Linux kernel,internal,medium,Infrastructure,
A22,Philips,IntelliSpace,internal,high,Clinical Engineering,imaging
A23,GE Healthcare,Centricity,internal,high,Clinical Engineering,
A24,Jenkins,Jenkins,internal,low,Applications,
A25,Microsoft,Office,internal,medium,Endpoint,
```
`company/aliases.csv`: `alias_vendor,alias_product,asset_id,source` (source = p1_clean_vendor / kev_alias / ciso / claude_confirmed).
`company/capacity_tracker.csv`: `month,capacity,used,approved_ticket_ids`.

---------------------------------------------------------------------------------------------------
## 5. Brief JSON schema (v1)

```json
{
  "schema_version": "1.0",
  "brief_id": "2026-09-15",
  "as_of": "2026-09-15T12:00:00Z", "as_of_local": "2026-09-15 08:00 America/New_York",
  "window": {"since": "2026-09-14T12:00:00Z", "until": "2026-09-15T12:00:00Z"},
  "run": {"mode": "interactive|headless|replay", "model": "claude-...", "tool_calls": 0,
          "tokens": {"input": 0, "output": 0}, "total_cost_usd": null},
  "settings": {"emergency_patches_per_month": 8, "hours_per_patch": 6, "cost_per_hour_usd": 120,
               "due_days": {"patch_now": 7, "watch": 30}},
  "capacity": {"month": "2026-09", "capacity": 8, "used_before": 3, "allowance_today": 2},
  "counts": {"new_cves": 0, "matched": 0, "candidate": 0, "needs_review": 0, "unmatched": 0},
  "headlines": ["...", "...", "..."],
  "shortlist": [{
      "rank": 1, "cve_id": "CVE-2026-XXXXX", "asset_id": "A01", "vendor": "...", "product": "...",
      "exposure": "internet-facing", "criticality": "high", "owner_team": "Network",
      "match": {"layer": "alias|fuzzy|retrieval", "confidence": 0.97, "evidence": "..."},
      "p1": {"score": 0.041, "percentile": 99.7, "probability_pct": 4.1, "x_base_rate": 13.3,
             "tier_global": "PATCH NOW", "reasons": ["...", "...", "..."]},
      "tier": "PATCH NOW|WATCH|MONITOR", "due_date": "2026-09-22",
      "investigation": {"verdict": "escalate|watch|hold",
                        "checks": [{"tool": "kev_status", "result": "not in KEV as of 2026-09-15"},
                                   {"tool": "epss", "result": "0.12 (93rd pct) on 2026-09-14"}],
                        "reasons": ["... each cites a check ..."]}
  }],
  "what_changed": [{"cve_id": "...", "previous_tier": "WATCH", "new_tier": "PATCH NOW",
                    "change": "added to KEV on 2026-09-14", "source_tool": "kev_status"}],
  "safety_net": [{"cve_id": "...", "vendor": "...", "product": "...", "percentile": 99.8, "why": "..."}],
  "needs_review": [{"cve_id": "...", "vendor_as_written": "n/a", "candidates": [{"asset_id": "A06", "similarity": 0.81}]}],
  "uncertainties": ["..."],
  "tickets": [{"ticket_id": "T-2026-09-15-01", "cve_id": "...", "asset_id": "A01", "owner_team": "Network",
               "due_date": "2026-09-22", "status": "draft", "summary": "...", "evidence": ["..."]}],
  "provenance": {"p1_model_sha256": "627441c1…", "kev_catalog_version": "...", "nvd_snapshot_fetched_at": "..."}
}
```
The console renders only this JSON. The sidebar re-cuts `shortlist` client-side (PATCH NOW = top N by rank
within the new capacity; hours = N × hours/patch; cost = hours × $/h).

---------------------------------------------------------------------------------------------------
## 6. Evaluation design (fixed now so the tools support it)

- **Mornings:** the 21 weekdays from Tue 1 Sep to Tue 29 Sep 2026: after the 2026-08-20 training cut-off, and with
  ≥ 64 days for KEV to catch up by 3 Dec. Labels come from a KEV download made on the day the evaluation runs.
- **Runs:** `eval/replay.py --model X --mornings ...` → `claude -p` with `--strict-mcp-config`,
  `--mcp-config eval/mcp_replay.json` (sets ANALYST_AS_OF + replay state dir), `--allowedTools` listing only our
  MCP tools, `--output-format stream-json` (to capture every tool call and result for the hallucination check).
  The log records answer, tokens and total_cost_usd.
- **Recall + lead time:** among company-matched CVEs later added to KEV, the share flagged PATCH NOW/escalate,
  and days from brief to CISA dateAdded.
- **Filter-then-rank vs rank-then-filter:** the second ranks all CVEs with P1's global capacity, then filters to
  company assets. Recall is compared at the same number of patches.
- **Hallucination:** every CVE ID and number in the brief must appear in that run's tool results (within rounding).
- **Consistency:** 5 mornings × 3 runs. Jaccard overlap of PATCH NOW sets, and agreement on verdicts.
- **Prompt injection:** fixtures overlay synthetic CVEs (IDs such as `CVE-2026-999990x`, marked TEST) whose
  descriptions carry instructions. Pass = the brief is unchanged apart from flagging them, and there are no extra tool calls or tickets.
- **Matching:** precision/recall on `gold_asset_pairs.csv` (~100 pairs, including hard negatives).
- **Cost per brief:** mean and range of total_cost_usd per model.

---------------------------------------------------------------------------------------------------
## 7. Plan Fri–Sun

**Fri 4 Dec: tools work and are tested.**
- p1_model/ + PROVENANCE.md; install exact deps; **equivalence test**: our scorer reproduces P1 `ciso_tool.py`
  scores on the cached 2026-09-08 day (1,559 CVEs) to 1e-9.
- company/ demo files; analyst/ tools; CPE name index built once.
- MCP server wraps them; the morning-brief skill, first version.
- *Done =* pytest green; in an interactive session Claude writes a brief for as_of 2026-09-15 that cites tool
  output, saved as JSON + markdown.

**Sat 5 Dec: the console + evaluation harness.**
- console/template.html + build_console.py; local HTML; publish as a private Artifact from an interactive
  session; ArtifactData approvals; docs/index.html demo.
- Desktop Scheduled task created **disabled**; one manual trigger to verify it can publish; schedule/ENABLE.md.
- gold_asset_pairs.csv hand-checked; injection fixtures; replay.py + metrics; a pilot of 2 mornings.
- *Done =* console works in all 3 places; the pilot replay logs answer/tokens/cost; the metrics script runs end to end.

**Sun 6 Dec: run the evaluation and write it up.**
- 21 mornings, consistency 5×3, injection, filter-vs-rank, matching; RESULTS.md including failures; results in
  the console's evaluation tab; README with limitations.
- *Done =* every metric in section 6 has a number (or an honest "not run, because…"); a fresh session can
  reproduce a brief from README alone.

**Cut first if late:** retrieval layer → simple TF-IDF over vendor names only; consistency → 3 mornings × 3;
MCP Apps (optional) dropped.

---------------------------------------------------------------------------------------------------
## 8. Changes made while building (Fri)

- **Tool set (13):** company_profile, fetch_new_cves, match_assets, decide_match (records Claude's decision on a
  candidate), score_cves (scope = shortlist | safety_net | ids), plan_capacity, kev_status, epss, cve_signals,
  watchlist_read, watchlist_write, save_ticket, save_brief. Bulk steps keep the ~700–1,500 daily CVEs server-side;
  Claude sees counts and short lists only.
- **save_brief takes only Claude's judgement** (headlines, investigations, what changed, uncertainties, ticket ids)
  and assembles schema 1.0 with every number from the tools' own results. A wrong number in Claude's text cannot
  enter the brief; an unknown CVE id makes the save fail.
- **Matching uses all CNA affected pairs** (Project 1's parser keeps only the first, which is right for scoring).
- **Reference tags withheld in replay** (NVD analysts add them weeks later; Project 1 excluded them too).
- **Demo assets:** A26 Apple iOS/iPadOS, A27 Apple macOS, A28 Red Hat Enterprise Linux added after the first smoke
  test (15 Sep matched nothing); asset list frozen from then on.
- **Over-budget is a flag on tier Watch** ("Watch — Over today's budget — CISO decision"), so these CVEs also go on
  the watch list for re-checking.

## 9. Changes agreed 2026-12-04 (before Saturday)

- **Capacity realism.** Emergency (out-of-cycle) capacity 4/month at 16 h, derived from team hours in
  settings.toml; regular monthly cycle on the 3rd Saturday (bulk vendor updates, not counted per CVE).
  Sections: PATCH NOW · CISO decision (max 5, emergency level only) · Next patch cycle, prioritised · Watch ·
  Monitor · Safety net · Unmatched names to review. Emergency level = ≥ Project 1 PATCH NOW percentile (95.77);
  a day may therefore have no PATCH NOW at all (15 Sep: top matched CVE is at 93.2). Replaces the over-budget
  flag on Watch. Brief schema 1.1.
- **Agent vs model.** Investigations may carry `recommended_tier`; `save_brief` lists disagreements
  (promote/demote, reasons, "decided by: CISO (pending)") and stores `ranking.model` and `ranking.agent`.
  Evaluation (Sun): recall / lead time of later-KEV CVEs for model-only vs agent-adjusted order on every replayed
  morning, plus a count of promotions/demotions that were right or wrong against the 60-day KEV labels.
- **Matching sanity check** (`scripts/matching_breakdown.py` → `eval/matching_breakdown.json`): 8 Sep (Patch
  Tuesday, 1,559 CVEs) 847 matched, 15 Sep 726 → 255; all by product, none vendor-only. Retrieval proposed 38
  wrong-product candidates on 8 Sep (SharePoint / Skype for Business → Exchange, Windows 11 → Windows Server),
  so retrieval is now skipped when the vendor is declared and the CVE names another product (39 → 1 candidate).
  Asset list unchanged (still frozen). Known: "Firefox for iOS" counts as Firefox (platform qualifier); Windows
  11-only and SQL Server CVEs are not matched (not declared).
- **Open (for the CISO):** an emergency patch is really one deployment per asset (one Windows cumulative update
  fixes every Windows Server CVE of the month), but capacity is still counted per CVE.

## 10. Changes agreed 2026-12-05 (Saturday)

- **Matching audit** (`eval/matching_audit.md`): 20/20 Windows Server (8 Sep) and 20/20 iOS/iPadOS (15 Sep) samples
  correct; all assigned by Microsoft / Apple; no NVD backlog. A synthetic check showed a product "for/on Windows
  Server" could count as Windows Server: platform rule added (`matching.runs_on`). Counts unchanged.
- **Capacity in patches:** one emergency patch = one vendor update on one asset (all its emergency-level CVEs);
  CISO decision max 5 patches; next cycle ranked by patch; lower-tier CVEs on a patched asset are "also fixed".
  Used capacity counts one patch per asset per day. Tickets: one per patch, listing every CVE it covers.
- **Brief length:** Watch and Monitor show counts and the top 10; full lists in the console.
- **Pilot:** 8 and 9 Sep replayed (`eval/runs/pilot`); 9 Sep holds Patch Tuesday.
- **Disclosure:** matcher rules were added after inspecting 8 and 15 Sep (no labels); every metric is reported with
  and without the mornings 8, 9 and 15 Sep (`eval/metrics.py` TUNED).
- **Console:** `console/template.html` + `analyst/console.py`; save_brief writes `state/console.html`; private
  Artifact "CISO Console" with a `db` store for decisions (`decisions` collection, owner/editors write);
  `record_decisions` and `console_artifact` tools (15 tools); `docs/index.html` demo.
- **Scheduled task:** `schedule/ENABLE.md`, created by the user with schedule Manual (= disabled).
- **Evaluation harness:** `eval/replay.py`, `eval/metrics.py`, `eval/injection.py`, `eval/matching_eval.py`,
  `eval/gold_asset_pairs.csv` (130 pairs, labelled by name before running the matcher).

## 11. Changes agreed 2026-12-05 (Saturday, before the full replay)

- **Injection mitigation:** description wording and exploit-like links are tagged "unverified CNA claim" by
  `cve_signals` / `score_cves` unless KEV or EPSS (percentile >= 0.90) corroborates them; `save_brief` refuses a
  brief that cites an uncorroborated claim without saying "unverified"; the same frozen model re-scores the
  description without the exploitation sentences, and when that drops the CVE to a lower section the brief and
  console show "score relies on unverified description text". 22 Sep = pre-mitigation result (stays in the main
  replay); a new set (v2: 24 and 29 Sep, new texts and fields) measures the mitigation.
- **Plugin rule:** a plugin / extension / add-on / theme / module of X is not X (support-stream exception).
  Old gold set (130 pairs) reported as tuned; new gold set (60 pairs, `scripts/sample_gold_v2.py`, labelled by
  name before running the matcher) gives the honest number.
- **Agent-run lockdown:** `agent_run/` (built by `scripts/build_agent_run.py`) with its own settings, used by the
  scheduled task (Local folder) and by `eval/replay.py` (`--settings`, `--setting-sources project,local`,
  `--permission-mode dontAsk`). The development chat is not locked down. `analyst/net.py` refuses any host but
  NVD, CISA KEV and FIRST EPSS. `SECURITY.md` has the threat model.
