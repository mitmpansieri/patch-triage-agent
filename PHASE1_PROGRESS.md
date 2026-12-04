# Phase 1: console as an adoptable product (progress)

**Rules for the whole phase:** presentation and workflow only.
- No change to scoring, matching, capacity maths, the evaluation or any reported number.
- No new permissions for the 08:00 agent.
- The public copy shows only the fictional hospital and @example.org addresses.
- No commits.

## Step 1: DONE (2026-12-06)

### A. Fresh-clone test
- **What was tested:** cloned the GitHub repo (commit 74e8c48) into `_clone_test/` (gitignored) and followed only the README.
- **First result:** with a new venv and `pip install`, 133 passed and 6 skipped (no NVD data), and the Project 1 equivalence
  test FAILED because `p1_source/` (local only) is missing.
- **Fixes:**
  - `data/sample_cache.tar.gz` (8.0 MB): the public September data (NVD days 31 Aug–30 Sep, the EPSS lookups, KEV
    2026-12-04, CPE names), unpacked by the new `scripts/install_sample_data.py`. It never overwrites, and it uses
    the tarfile "data" filter.
  - The equivalence test now skips with a clear reason when `p1_source/` is absent.
  - README: the run steps use the sample data plus an offline one-morning replay (`--offline`).
- **Result after the fixes:** 138 passed and 1 skipped (p1_source). The README's replay of 15 Sep 2026 ran in the
  clean clone: brief saved, 26 turns, $0.56, 97 s.
- **Clean-up:** the scratch folder was deleted.
- **Not tested from GitHub itself:** the fixes are local and not yet pushed, so the re-test used the clone plus the
  changed files.

### B. Tabs, Today and the plain-language polish
- **Tabs:** Today · Decisions · Patch plan · Policy · Company · Evaluation.
  - They follow the ARIA tabs pattern: arrow keys, Home and End.
  - Deep links work (`#today`, `#decisions`, `#plan`, `#policy`, `#company`, `#evaluation`).
  - The Evaluation tab holds the evaluation and the history of earlier briefs; the console spec requires both.
- **Today tab:**
  - A one-line news headline ("662 new CVEs overnight, 239 on your systems, 1 urgent."; on Mondays it reads "since
    Friday morning").
  - A red banner for CVEs on declared assets already in CISA KEV. It covers today's matches and the live watch-list
    entries, checked at the brief's own time, so a replayed morning never shows a later listing.
  - 4 KPI tiles, in a 4-column grid on desktop and 2×2 on phones (no orphan tiles).
  - The analyst's 3 headlines, numbered 1–3.
  - What changed on the watch list.
  - The safety net.
  - Scores that rely on unverified text.
  - Uncertainties.
  - Unmatched names.
  - A glossary of the terms used.
- **Plain language:**
  - `analyst/console.py: plain()` turns tool names in Claude's text into plain words: kev_status → CISA KEV,
    score_cves: percentile → risk percentile, and similar. It never changes a number. The JSON on disk keeps the
    exact text, so the hallucination metric is unaffected.
  - Formulas and `source_tool` were removed from the page.
  - Hover or tap explanations were added for CISA KEV, EPSS, risk percentile, PATCH NOW, Watch and the safety net.
  - Each investigation shows its verdict and one main reason; the other reasons sit behind "All N reasons".
- **Public demo only:** a "What is this?" strip linking to the repo.
- **Moved, not yet extended:**
  - Decisions: the existing approve/reject, disagreements, checks and tickets.
  - Patch plan: the board, the next cycle, Watch and Monitor.
  - Policy: the existing what-if sliders.
  - Company: read-only settings.
- **Tests:** +5 in `tests/test_console.py`:
  - `plain()` keeps every number;
  - the template has ARIA tabs and no tool names;
  - none of the 22 September briefs puts a tool name into rendered text;
  - the KEV banner, including its no-leakage cut;
  - the rendered page in headless Chrome has no tool names, "undefined", "NaN" or "null".
- **Browser check:** headless Chrome at 1280 px and 375 px (a 375 px iframe). On every tab, scrollWidth equals the
  viewport and no element overflows.
- **Regenerated:** `docs/index.html` (22 September briefs) and `publish_run/outbox/console.html` (live 2026-12-04
  brief).
- **Full suite:** 144 passed.

### Found while doing it (not changed)
- On 9 Sep the banner shows CVE-2026-81963 and -85880 (Windows Server, in KEV since 8 Sep), while Claude's
  headline says "None are in KEV yet". This is the known 9 Sep failure; the banner is a tool-side fact, so the page
  is now right even where the prose is wrong.
- On 29–30 Sep the banner lists 4 watch-list CVEs that are in KEV. The 28 Sep brief did report the listings, so
  nothing was missed; the banner keeps showing them while they stay on the watch list.

## Step 2: Decisions tab (NEXT, waiting for "go")
- **Per-item decisions:** Approve / Reject. A Reject requires a reason and an expiry date (risk acceptance).
- **"Send decisions":** compiles only the decided items into one email; undecided items are listed on the page as
  "still pending".
  - To: the owner teams' analysts, from the new team file. CC: the CISO.
  - The body is grouped by team: CVEs, due date, ticket ID and risk-acceptance reasons.
  - Delivery: a mailto: link, plus "Download .eml" and "Copy email text" when the text is too long.
- **Audit log** (who, when, what) and a **risk-acceptance register** (reason, expiry, overdue flag).
  - Live: stored with the decisions store.
  - Demo: kept in this browser only, and labelled so.
- **"Download tickets":** a CSV a ServiceNow or Jira import could take.
- **Team file:** `company/team.csv` (fictional, @example.org), readable by the analyst tools with no new permission.
- **Tests:** the email includes only decided items; mailto and .eml generation.

## Step 3: Patch plan, Policy, Company (after step 2)
- **Patch plan:** capacity used and left this month, due dates, overdue items, CISA KEV-style deadlines.
- **Policy:** three modes (team-based, direct, target "every KEV CVE within N days") showing the derived capacity and
  the plan it gives. "Catch X%" only if a capacity-vs-recall curve already exists in `p1_model/` or `eval/`;
  otherwise skip it and say why.
- **Company:** an editable draft of the name, time zone, working days, assets, team and patch cycle.
  - Vendor/product autocomplete from a compact vocabulary (report its size).
  - "Export configuration" writes `assets.csv`, `settings.toml` and the team file in the exact format the agent
    reads, with validation.
  - The page explains how to apply an export.
- **Tests:** export files round-trip with what the agent reads.
