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

## Step 2: DONE (2026-12-06)

### Decisions tab
- **What is listed:** in page order:
  1. exploited (KEV rule) items;
  2. emergency patches;
  3. patches for your decision;
  4. disagreements between the AI analyst and the model.
- **Approve / Reject:** a Reject opens a risk-acceptance form. The reason and an expiry date after the brief date
  are required; an empty reason is refused with a message. Changing a decision is allowed and is logged.
- **"Decisions signed as":** defaults to the CISO from `company/team.csv` and is remembered in the browser.
- **Send decisions** (`compileEmail`):
  - **Contents:** ONLY the decided items. Pending ones are listed on the page as "Still pending (not in the
    email)".
  - **Recipients:** To = the human analysts of the owner teams concerned (team file); Cc = the CISO.
  - **Body:** grouped by team, with each item's CVEs, due date, ticket ID and risk-acceptance reason and expiry.
  - **Delivery:**
    - a mailto: link (`mailtoHref`, at most 1,800 characters). It falls back to a version without the CVE lists,
      then to a short note.
    - "Download .eml" (`emlText`: CRLF, base64 UTF-8 body, `X-Unsent: 1`).
    - "Copy email text".
  - The page states that nothing is sent by the page or the AI analyst.
- **Risk-acceptance register:** every rejection in any brief, with its reason, who accepted it and until when.
  The status is Active (N days left), Expires today or Expired: decide again.
- **Audit log:** who, when and what (approved, rejected with reason, sided, "Changed to …"). Entries are stored as
  `kind: audit` documents in the same decisions store (live Artifact collection `decisions`, so no new
  declaration; demo: this browser only, with a Demo label and a "Clear" button).
- **Download tickets (CSV)** (`ticketsCsv`):
  - **Columns:** Number, Short description, Description, Priority, Assignment group, Assigned to, Configuration
    item, Due date, CVE IDs, State, Risk acceptance reason, Risk acceptance expiry, Source brief.
  - **Safety:** formula injection is blocked (a leading `= + - @` gets a `'`).
  - **Rows:** KEV items without a ticket get a `NEW-…` number.
- **Team file:** `company/team.csv` (11 fictional people, @example.org; every owner team has an analyst, plus
  1 CISO).
  - The profile validates it (columns, email format, role).
  - The existing `company_profile` tool returns owner names (not addresses): no new tool, no new permission.

### KEV rule (post-evaluation, labelled on the page and in RESULTS.md)
- **The rule:** a CVE on a declared asset that is in KEV at the brief time, and not approved or risk-accepted
  (unexpired) in an EARLIER brief, becomes "Exploited, patch by <CISA due date>". There is one item per asset.
- **Placement:**
  - covered: already in today's PATCH NOW plan;
  - within: takes a free emergency slot, earliest CISA due date first;
  - over: "over capacity, needs your decision".
- **Merging:** a CISO-decision or next-cycle patch for the same asset is merged into the exploited item (the same
  vendor update), so it is not shown twice.
- **Headline:** "N urgent" = today's PATCH NOW patches + exploited items. "M more for your decision" counts the
  CISO-decision patches left.
- **No change to the model's plan:** the model's tiers and capacity maths are unchanged. KEV items only fill
  slots that are left; otherwise they are flagged.
- **RESULTS.md note** (from the saved briefs, no agent run): 6 KEV-listed CVEs on 4 assets, on 3 mornings (9, 28
  and 30 Sep). None enters earlier than the original brief.
  - 9 Sep: Windows P2 becomes "Exploited, patch by 2026-09-22, over capacity".
  - 2 of the 6 no longer depend on the AI analyst's promotion.

### Naming
- In the page, the AI is always "the AI analyst"; "analyst" alone means the human analysts.
- `plain()` also rewrites "agent" and "Claude" in Claude's text and in the evaluation labels.
- The rendered-page test fails if "agent" or a bare "analyst" appears.

### Server side
- `decisions.record` accepts `kind: kev`. A rejection of a patch or kev item must carry a reason and an expiry
  after the brief date. `decided_by` is sanitised, and audit documents are counted and skipped.
- SECURITY.md layer 13 describes all of this.

### Checks
- **New tests:** `tests/test_decisions_tab.py` (10):
  - the email has only decided items and is grouped by team;
  - nothing decided, and a team with no contact;
  - mailto round-trip and the fallbacks;
  - a valid .eml, parsed with Python's email package;
  - the CSV parses and blocks formulas;
  - kevPlan's covered / within / over / merged / decided-before cases;
  - 9 Sep Windows over capacity;
  - server-side kev, risk acceptance and audit skip;
  - the team file;
  - company_profile owner names.
- **Click-through in headless Chrome** (9 Sep): approve; reject with no reason (refused); reject properly; side
  with the AI analyst. Results: the badge went from 7 to 5 pending; the email has 2 items and lists 5 as pending;
  the register and audit log are filled.
- **Layout:** no horizontal overflow at 375 px on any tab.
- **Public page:** contains only @example.org addresses.
- **Full suite:** 154 passed.
- **Regenerated:** `docs/index.html` and `publish_run/outbox/console.html`.

### Not verified
- **Inside the claude.ai Artifact:** whether its sandbox allows mailto: links, downloads and the clipboard. If
  not, the email preview can be copied by hand.
- **Records from a live store:** recording audit and kev documents from the live Artifact has not been tried
  (that needs an interactive session with `record_decisions`).

## Step 3: Patch plan, Policy, Company (NEXT, waiting for "go")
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
