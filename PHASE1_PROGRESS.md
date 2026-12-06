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

## Fixes after the live Artifact test (2026-12-06)
1. **Email inside the Artifact.** The sandbox blocks `mailto:`.
   - Copy is now the main path: separate copy buttons for To, Cc, Subject and Body, a visible preview, and "Copy the
     whole email". If the clipboard is blocked, the text is selected for Ctrl/Cmd+C.
   - The mail link is hidden inside the Artifact and kept on GitHub Pages and local files.
   - Downloads in the Artifact go through the `downloads` capability. `/publish-console` now declares
     `{db: decisions rules, user, downloads: true}` before publishing (declare first, then publish, as the runtime
     requires). Its allowlist has .txt, .csv and .zip but **not .eml**, so inside the Artifact the email is
     "Download email (.txt)". Tickets stay .csv.
   - If the capability is missing, the download buttons are hidden and the page says so.
2. **One state per item.** Pure `transition()` / `itemUi()` functions: undecided → approved or risk-accepted
   (patches), undecided → AI analyst or model (disagreements).
   - A decided item shows its status and a "Change decision" button. Approve and Reject only appear from
     undecided or while changing. The reject form opens only from those states.
   - Every click goes through `transition()`; a click that is not allowed does nothing.
   - The audit log records "Changed decision (was: Approved). …".
3. **Glossary.** Explanations are no longer in the text. A term carries `aria-describedby` pointing at a hidden
   definition and shows one shared popover on hover, focus or tap (Escape closes it; not selectable). The glossary
   section at the bottom of Today still lists them.

| Method | GitHub Pages / local file | claude.ai Artifact |
|---|---|---|
| Copy buttons (To, Cc, Subject, Body, whole email) | works | works (your live test: "Copy email text" worked) |
| Open in your mail app (mailto) | works | hidden (the sandbox blocks it) |
| Download .eml | works | not offered (.eml is not on the Artifact's allowlist) |
| Download email (.txt) | not needed | works once `downloads` is declared (needs `/publish-console` with the new skill) |
| Download tickets (.csv) | works | same as .txt |
| Export configuration (.zip) | works | same as .txt |

## Step 3: Patch plan, Policy, Company: DONE (2026-12-06)

### Patch plan
- **Emergency capacity this month:** a bar of used before today, planned today (the model's emergency patches +
  exploited items in a slot) and left after today, with the rule for today's limit.
- **Deadlines** (`deadlineRows`): today's items with their due date (CISA's date for exploited items; brief + 7
  days for emergency patches); earlier **approved** items, flagged "Due date passed: confirm with the owner team
  that it was patched" (the page cannot see whether a patch was applied); risk acceptances that end or have ended.
  Decisions now store their due date.
- **How due dates are set:** a small table (CISA KEV date, 7 days, the next regular cycle, Watch re-check, risk
  acceptance).

### Policy
- **Three modes** (`policyCapacity`), each showing its arithmetic:
  - team: engineers × hours (a day or a month) × % for patching × % held for emergencies ÷ hours per patch, rounded
    down. The defaults reproduce settings.toml's 4 a month.
  - direct: N a month, or N a working day (= used + N × working days left, so today's limit is N).
  - target: "every exploited CVE on my assets within N days": the smallest capacity whose daily limits (the brief's
    own rounding) fit today's exploited items in the window, never below the current capacity. It turns Exploited
    first on.
- **Exploited first** (`policyPlan`, default off): exploited items take today's slots first, earliest CISA date
  first; the model's patches fill what is left, then go to your decision or the next cycle. Off = the step-2 rule,
  unchanged. Stored as `[console] exploited_first` in settings.toml, read only by the page.
- **"Catch X%": skipped.** No capacity-vs-recall curve exists for CVEs on the declared assets in `p1_model/` or
  `eval/` (Project 1's curve covers all CVEs, and September had only 8 later-KEV CVEs on our assets). The page
  says so.
- **No change to the brief:** every number above is a what-if in the page. The banner on Decisions and Patch plan
  says when one is active.

### Company
- **Editable draft** (kept in this browser): company name, time zone (IANA list), working days shown as fixed
  Monday to Friday (the agent's clock and capacity maths count weekdays), patch cycle, assets (ID, vendor,
  product, exposure, criticality, owner team, notes), team (name, team, email, role).
- **Autocomplete:** vendor and product suggestions from the cached CISA KEV catalog plus the current assets:
  **307 vendors, 773 vendor/product pairs** (about 24 KB). Products follow the row's vendor.
- **Validation** mirrors `analyst/profile.py` (IDs, exposure, criticality, required fields, email, role, time
  zone, patch cycle), plus a refusal of fields starting with `= + @`. Warnings for an owner team without an
  analyst, no CISO, and aliases dropped with a removed asset.
- **Export configuration (.zip):** `assets.csv`, `settings.toml`, `team.csv`, `aliases.csv` and HOW-TO-APPLY.txt.
  settings.toml keeps every comment (only the changed values are rewritten). Optionally writes the Policy tab's
  values. A .zip because the Artifact's allowlist has no .toml.
- **On the page:** the asset list is a reviewed, versioned file; how to apply an export (unzip into `company/`,
  `git diff`, tests, commit); the date of any change must be recorded with results.

### Checks
- **New tests:** `tests/test_policy_company.py` (12) and 3 more in `tests/test_decisions_tab.py`:
  - the three policy modes and the working-day counts; target mode matches `recut`'s limit;
  - Exploited first: slot order, demotion of the model's pick, merged and covered cases, no mutation;
  - deadlines: overdue, expired, missing due date;
  - **export round-trip:** unchanged export → `profile.load()` gives identical settings, assets, aliases and
    team, settings.toml byte for byte; an edited export (quotes, commas, `#` in the name, removed asset with an
    alias, new asset, new email, policy values) reads back exactly through the agent's loader;
  - validation mirrors the loader; the agent's loader ignores `[console]`;
  - vocabulary size; the public page has only @example.org people;
  - decision state transitions, the email paths per environment and the declared downloads; the rendered page
    has no inline glossary text.
- **Click-through in headless Chrome:** approve → Change decision → reject → confirm on one item (one state at a
  time, audit "Changed decision"); in a simulated Artifact the mail link is gone and the .txt goes through
  `downloads.save`; Policy modes on 9 Sep (Exploited first moves Windows into the slot and FortiOS to your
  decision); Company add asset → errors → fill → valid → export (.zip, 8.6 KB) → discard.
- **Layout:** no horizontal overflow on any tab at 1280 px or 375 px.
- **Full suite:** 169 passed.
- **Regenerated:** `docs/index.html` (22 September briefs) and `publish_run/outbox/console.html` (2026-12-04),
  and `publish_run/.claude/skills/publish-console/SKILL.md`.

### Not verified
- The Artifact itself, with `downloads` declared: it needs your `/publish-console` run with the new skill.
- Whether the viewer's browser allows the clipboard in every case (the page falls back to selecting the text).

# Phase 2: presentation and evaluation from saved data (2026-12-04)

Rules: saved data only; the agent was not re-run; no change to scoring, matching or capacity logic; no commits.

## 0. Policy defaults
- **Exploited first is ON by default in the page**, with the line "The AI analyst's written brief follows the
  evaluated model-first plan." `[console] exploited_first = false` in settings.toml turns it off. The agent
  stays model-first; no evaluated number changes.
- **Replay label:** on replayed briefs, Patch plan says "Replay: no approvals were recorded, so capacity used
  shows 0."

## 1. Impact tab
- **Pre-registered before computing** (2026-12-04 18:05 EST): `eval/impact_baselines.json` and RESULTS.md §10.
  `eval/impact.py` (written afterwards) stores the definitions' sha256 in `eval/impact_results.json`.
  `tests/test_impact.py` fails if the definitions change afterwards, or if the numbers stop reproducing from the
  saved briefs.
- **Five approaches:** model plan, AI-analyst-adjusted, model + KEV rule (Exploited first), Rule A (CNA CVSS ≥ 9),
  Rule B (≥ 7). Three measures: (a) same workload, (b) natural workload, (c) time to flag. Every number is given
  with and without the tuned mornings.
- **Result, stated plainly on the tab:**
  - With 4 patches a month, Rule A catches 2 of 8, the model plan 0.
  - Uncapped, Rule A matches the model (4 of 8) with fewer patches (10 vs 13).
  - Without the tuned mornings, every approach catches 0 of 5 with 4 patches a month.
  - No approach flagged anything before CISA.
- **Estimated part:** editable assumptions (CVEs per brief, minutes per CVE, review minutes, $/hour, AI cost per
  brief = $0.638 measured, briefs per month) giving hours and $ per month and year. Labelled "Estimate".

## 2. Model explorer tab
- GitHub Pages and local files: the Project 1 app in a frame (`?embed=true`), plus a link. The app sends no
  X-Frame-Options or frame-ancestors header, so framing is allowed. If it is asleep, its own wake-up button
  shows in the frame.
- Artifact: a link only. The Artifact's sandbox refuses frames of other sites (the Artifact page rules).

## 3. Evidence & trust tab (was Evaluation)
- What did not work (first), headline results, injection v1/v2, the 13 lockdown layers (titles read from
  SECURITY.md), links to RESULTS.md / SECURITY.md / ADOPTION.md on GitHub, earlier briefs.
- **Trust markers in Decisions:**
  - Exploited: "a lookup, not a prediction".
  - Emergency patches: "3 of 8 in emergency sections, none before CISA; a CVSS ≥ 9 rule did as well or better".
  - Disagreements: "promotions 0 of 4 right; demotions 15 of 15 but that is the base rate (99.87%)".

## 4. "Ask" buttons
- One per CVE on KEV cards, patch cards (lead CVE), disagreements, the investigations table, Watch/Monitor rows
  and the safety net. Each copies a tool-grounded question and says where to paste it: Claude Code in the project
  folder, where the ciso-questions skill answers. If the clipboard is refused, the question is shown to copy by
  hand.

## 5. Monthly board report (Patch plan tab)
- One page: key figures, month trend, patches approved (completion is not tracked, as stated), risks accepted with
  expiry, exploited CVEs with CISA due dates and decisions, cost.
- Show (preview, styles scoped to the report), Download (.html, on the Artifact allowlist), and Print (Pages and
  local only; the Artifact refuses window.print).

## Checks
- **Tests:** +9 in `tests/test_impact.py`:
  - the definitions were fixed before the results;
  - the numbers reproduce from the saved briefs;
  - capacity and rule thresholds are respected;
  - the verdict wording;
  - the estimate arithmetic;
  - the ask text;
  - the board report (escaped, month-scoped, no tool names);
  - defaults and labels;
  - the evidence data.
  The existing rendered-page test (no tool names, no "agent") covers the new tabs, and the public-page test checks
  that people have only @example.org addresses.
- **Full suite:** 178 passed.
- **Browser** (headless Chrome, local and a simulated Artifact): EF on by default with no what-if banner; the
  verdict box; the explorer frame (local) or link (Artifact); the evidence lists; the report preview leaves page
  styles untouched; the report download goes through `downloads.save` as .html in the Artifact; the Ask fallback.
- **Layout:** no page overflow on any of the 8 tabs at 1280 px or 375 px. The report preview's table scrolls
  inside its own box on a phone.
- **Found and fixed:** closing tags inside JS strings (`</body>`) broke tools that insert before `</body>`; they
  are now escaped, and a test checks it.
- **Regenerated:** `docs/index.html`, `publish_run/outbox/console.html`.

# Phase 3a (2026-12-04): the console speaks to a CISO
Presentation and workflow only; saved data only; the agent was not run; the pre-registered comparison
(`eval/impact_baselines.json`, `eval/impact_results.json`) is unchanged and still reproduces.
- **Language:** "Project 1" → "our predictive AI" everywhere shown (template + `console.plain()` for brief text);
  tiers Patch now / Needs your decision / Next patch cycle / Watch / Monitor; "escalate/watch/hold" → plain verbs;
  glossary popovers for CVE, CISA KEV, EPSS, CVSS; Rule A/B shown as the critical-only / high-and-critical rule.
- **Your capacity** (was Policy): routine cycle hours + emergency slots (team mode by default: 280 h, 75/25, 4 slots);
  one setting for every tab, kept in this browser across briefs; "Copy settings line" for settings.toml;
  "Notes written at 08:00 for N patches/month" next to the AI analyst's notes.
- **Per-CVE table:** `eval/impact.py --detail` → `eval/impact_detail.json` (descriptive; also the capped run for
  capacities 0–30) and RESULTS.md §10 "Per-CVE table". `simulate()` gained optional `capacity` / `kev_items`
  arguments; the defaults are the pre-registered run.
- **Impact tab:** headline (13 vs 39 patches, hours and $ from Your capacity), our plan (predictive AI + KEV check)
  by name, Measured cards (security, cost of patching, reputation proxies), Estimated cards (triage, avoided
  incident cost with the IBM 2025 healthcare figure and an empty chance field), one honest sentence, everything else
  in "Full methodology (for your analysts)".
- **Evidence & trust:** right / wrong / protected blocks; tuned mornings, metrics, attack tests and the 13 layers
  collapsed.
- **Decisions:** "Side with the AI analyst" moves the CVE before the plan is cut (`withOverrides`, `placeForced`),
  outcome written on the card with Undo; "Ask" → inline Evidence card with "Ask the AI analyst (advanced)".
- **Tests:** `tests/test_phase3a.py` (14); `tests/test_impact.py` label check updated. Full suite: 192 passed.
- **Regenerated:** `docs/index.html`, `publish_run/outbox/console.html`. Browser checks at 1280 and 375 px: no page
  overflow, no page errors (local and simulated Artifact).

# Phase 3b (2026-12-04): honesty addendum, native Predictive AI tab, small fixes
Saved data only; the agent was not run; Project 1 read-only; the pre-registered comparison is unchanged and still
reproduces (`eval/impact.py --check`).
- **KEV check only** (descriptive, computed AFTER pre-registration): `eval/impact.py` approach `kev_only`, only in
  `eval/impact_detail.json` (per-CVE capped/uncapped, capacities 0–30). September: 6 of 8 caught (4 of 5 without the
  tuned mornings) with 4 patches, 0 before CISA, capped and uncapped alike; our plan catches the same 6 with 15.
  Impact tab says plainly that September cannot show early-warning value; RESULTS.md §10 column + section.
- **Proven on history:** `scripts/extract_p1_history.py` → `eval/p1_history.json` (each figure with its source file and
  sha256; past-CVE part needs pyarrow, run from a scratch venv, not a project dependency). RESULTS.md §11 cites the
  files. Impact headline in two lines; "Proven on history" card first among the Measured cards.
- **Predictive AI tab** (replaces the Model explorer iframe): subtabs This morning's ranking / One vulnerability /
  Track record on your vendors / Proven on history + freshness badge; uses Your capacity; "Full research app" link.
  Live scoring of a new CVE skipped (needs the model in the browser).
- **Fixes:** capacity storage validated key by key with silent fallback to the 08:00 settings; phone width: checkbox
  no longer stretched by the search-box width rule, long words in stacked cells wrap; history text written by the
  page (the snapshot's internal note is not shipped).
- **Tests:** `tests/test_phase3b.py` (7), `tests/test_browser.py` (headless Chrome: promotion into Patch now + Undo;
  storage blocked). Full suite: 201 passed.
- **Regenerated:** `docs/index.html`, `publish_run/outbox/console.html`. Browser checks at 1280 and 375 px, local and
  simulated Artifact: no page overflow, no page errors.

# Phase 3c + 3d (2026-12-04): CISO framing, counterbalanced Impact, exploited never waits
Saved data only; the agent was not run; Project 1 read-only (no git commands there); the pre-registered comparison
still reproduces (`eval/impact.py --check`).
- **No "emergency" framing:** Your capacity = Your team (engineers, patching hours, routine cycle hours), Patch-now
  limit (from the team's hours or a number), Target for exploited vulnerabilities (days), hours per Patch-now patch.
  "Shares", "emergency slots" and "Exploited first" removed from pages, board report and the AI analyst's shown text
  (`console.plain()`, wording only). settings.toml has one hours-per-patch figure (Patch now) and none for a routine
  patch, so the routine cycle stays in hours. Copy settings line / export write `[console] exploited_target_days`.
- **Names:** CVSS 9+ rule, CVSS 7+ rule (pages only). Disagreements show both views; buttons name the destination.
- **Exploited never waits (design change after the evaluation):** `policyPlan()` puts every exploited item in Patch
  now outside the limit; the limit applies to predicted picks. Replay `eval/impact.py` approaches `kev_first` and
  `kev_first_recheck` (descriptive, `eval/impact_detail.json`): limit 4 = 6 of 8 with 8 patches; no limit = 6 of 8
  with 15 (4 exploited + 11 predicted, none of the 11 reached KEV within 60 days); wider KEV re-check = 8 of 8 (+2
  patches, not built). RESULTS.md §10 section added.
- **Impact:** two layers (September KEV check; held-out history) each with context and counterweights; cost card with
  catches; "see why" for the 2 Chrome CVEs from the saved briefs (new per-CVE fields); Security card says what raising
  the limit would change. **Evidence & trust:** "Limits we found, and what we did about them".
- **Capacity:** Strategic options + pace line from the replay ("guidance, not a guarantee"). **UI:** evidence card at
  full table width, Show/Hide the report, "Ask Claude for more" with a tooltip, retraining note (`#retrain`).
- **Tests:** `tests/test_phase3cd.py` (11), browser test for 28 Sep; old wording tests updated. Full suite: 211 passed.
- **Regenerated:** `docs/index.html`, `publish_run/outbox/console.html`; 1280 and 375 px, local and simulated
  Artifact: no page errors, no sideways scroll.

## Phase 3e (2026-12-05): 90-day CISA KEV re-check (bug fix; design change after the September evaluation)
- New `analyst/kevcheck.py`: every morning, every CVE matched to a declared asset in the saved briefs of the last 90
  days is looked up again in CISA KEV (strict as-of cut, earlier briefs only, one catalog download a day reused).
- Live agent: `watchlist_read` returns `kev_recheck` and names newly listed ones in `changes`; `save_brief` stores
  `kev_recheck` and writes a markdown section; morning-brief skill step 6 updated; `agent_run/` regenerated
  (no new tool, no permission or network change).
- Replay (`eval/impact.py`, `kev_first_recheck`): 8 of 8 at every limit; 10 patches / $19,200 at a limit of 4,
  17 / $32,640 with no limit; 0 before CISA. Pre-registered files unchanged (`--check`: reproduced).
- Console: Impact, Strategic options, Capacity, Evidence & trust (KEV gap now "Fixed") and the KEV card note, all
  labelled as a design change after the September evaluation. RESULTS.md has the per-CVE table.
- Tests: `tests/test_kevcheck.py` (6), updated `test_browser.py` (28 Sep: 3 exploited patches incl. Chrome) and
  `test_phase3cd.py` labels. 217 passed.

## Phase 4a (2026-12-05): CISO-grade UX, one queue
Presentation only: the plan's mechanics (recut, policyPlan, kevPlan, capacity maths) and the brief JSON are unchanged;
the agent was not run; Project 1 read-only.
- **Your capacity rebuilt:** A) Strategy: lens (Lower cost / Lower risk / Hit a target) → ONE recommendation with a "Use N"
  button and 5 comparison tiles; B) Your team: 4 editable tiles (Team, Planned maintenance, Interruptions your team can
  absorb, Exploited deadline); This month bars (interruptions used vs budget, exploited approved vs open, pace); the
  September table + today's plan collapsed at the bottom. Old explanatory paragraphs removed (content kept in ⓘ / details).
- **strategyModel()** (pure, recut-js block): company numbers only from the September replay (`kev_first_recheck` rows);
  the worldwide history curve is quoted as worldwide/relative only. Defaults: Cost → 0 interruptions, same 8 of 8 (5 of 5
  untuned), save $7,680; Risk → 8 (4 more predictions fixed early, +$7,680; above 8 nothing until 19); Target (7 days,
  50%) → find 90 h a month (September needed 160 h; 70 h free after planned maintenance). Worldwide 50% = top 325 a month.
- **Whole page:** full width (1600px), Today tiles on one row, vocabulary (Urgent, Planned maintenance, Interruptions your
  team can absorb, Exploited: fix within N days, Patch dashboard, Proof, Ready-to-paste tickets), ⓘ info icons; long notes
  on Today, Decisions, Patch dashboard, Company, Predictive AI and the Impact plan card moved behind ⓘ.
  `console.plain()` maps the AI analyst's words to the same vocabulary (brief JSON on disk unchanged).
- **Tests:** `tests/test_phase4a.py` (6), browser test for lenses + "Use N"; wording tests updated. 224 passed.
- **Regenerated:** `docs/index.html`, `publish_run/outbox/console.html`; every tab at 375 px: no sideways scroll; no page errors.

## Phase 4a fixes + Phase 4b (2026-12-05): Today, Decisions, Patch dashboard, Company
Presentation and workflow only; plan mechanics and the brief JSON unchanged; the agent was not run; Project 1 read-only.
- **4a fixes:** "Minimum interruptions to keep early warning on" (default 2, More settings > Policy choice, page setting
  saved in this browser): the Cost lens never goes below it (now "Lower to 2 … save $3,840 a month, early warning stays
  on"; below it, it recommends raising to it). Tile renamed "High-risk patches done ahead of maintenance".
- **Today:** 5-tile status row (Exploited · Urgent today · Needs your decision · Planned maintenance next · Watching),
  "What to do today" = one plain line per action built by the page from tool data (`actionLine()`), CVE IDs / CVSS /
  percentiles / counts in a click-open detail; the AI analyst's 08:00 headlines under More details; top-10 ranking
  (shared `paTable()` with Predictive AI). Vendor ransomware clause from `console._vendor_kev` = `kev.vendor_history`
  (CISA catalog strictly before the brief time), never from AI text. KEV banner reduced to one line + "Which ones".
- **Decisions:** trust lines moved to Proof ("Track record behind each recommendation"); disagreement card = CVE,
  system, owner team, "AI analyst suggests: Patch now" (action words), reasons in a detail, two destination buttons,
  outcome, Undo. One email per owner team (`teamEmails()`, CISO in Cc, Copy / mail link / download per team).
  Ready-to-paste tickets line; audit one line + More details; "What the AI analyst checked" lists every matched CVE with
  an "In depth" badge, filter, "only in depth", and a tooltip quoting skill step 5.
- **Patch dashboard:** Work in progress Kanban (To send · Sent to team · In progress · Done · Blocked; Urgent lane for
  exploited items and re-check hits), cards = approved patches, moved by the CISO, saved as kind "workflow" in the same
  store (localStorage fallback), each move in the audit log; `decisions.record` skips "workflow". One "Triage board"
  group (board, Planned maintenance, Watch, Monitor). Board report: print button and "cannot print" text removed.
- **Company:** one line + More details. **Tests:** `tests/test_phase4b.py` (7), 2 browser tests; 231 passed.
- **Regenerated:** `docs/index.html`, `publish_run/outbox/console.html`; 375 px every tab: no sideways scroll.

## Phase 4b fix + Phase 4c (2026-12-05): Impact dashboard, Predictive AI picker, one-screen Proof
- **4b fix:** Today's "Needs your decision" tile = the Decisions badge (`nDec`, every pending item incl. disagreements),
  links to #decisions. The tier of patches past today's share is renamed "Beyond today's interruptions" everywhere
  (T label, Decisions section, settings label, brief wording via `plain()`), so the two numbers never share a name.
- **Impact:** 5 tiles (exploited caught 8 of 8 at your capacity; median 1 day CISA listing → fix order; $42,240 / 22
  patches avoided vs the CVSS 7+ rule, no limit, 17 vs 39; analyst hours saved, an estimate editable in the tile's ⓘ;
  early warning 2.1× EPSS on not-yet-exploited, held-out history). One bar chart (patches / caught: our plan, CVSS 9+,
  CVSS 7+, KEV only; No limit or At your limit) and one timeline (8 CVEs, published / CISA listed / our fix order).
  Layers, every caveat, the cards and the full methodology moved under More details and into a downloadable report.
  Pure `impactModel()`, `median()`, `crossover()` in recut-js.
- **Predictive AI:** One vulnerability = This morning / This week / This month over saved briefs (`paScopeRows`, never
  after the shown brief) or a typed CVE ID (`paFind`); not found → "not in recent briefs" + Ask Claude (copies a
  question). "Measured" tags → ⓘ. Top-list explanation line. Crossover with EPSS from the held-out curve
  (p1_source/outputs/tables/06_recall_vs_k.csv, read only): EPSS leads at 50/month (22.4 vs 21.1%), ours from 60
  (23.8 vs 23.5%) to 1,000; about 58/month by interpolation. Plain framing on screen, numbers in More details.
- **Proof:** tiles (0 invented facts in 22 briefs; 0 of 10 planted attacks obeyed; 8 of 8 exploited caught; automated
  tests from the last full pytest run, written by `tests/conftest.py` to `state/test_summary.json`, else a static
  count labelled "test functions"), security checklist with icons; track record, limits and what it gets right under
  More details (wording unchanged); Earlier briefs collapsed.
- Tests: new `tests/test_phase4c.py`; updated test_browser, test_phase3a, test_phase4b for the rename.
- **4c fixes (2026-12-05):** (1) Impact "At your limit" is like for like: our plan used 10 patches at a limit of 4
  (6 exploited + 4 predicted); each rule is the replay with a limit of 10 (`by_capacity["10"]`): CVSS 9+ 8 patches /
  4 caught, CVSS 7+ 10 / 2, KEV only 4 / 6 (nothing more to patch); ours 8 of 8. The "29 fewer ($55,680)" figure
  is removed; the uncapped headline (17 vs 39, $42,240) is unchanged. (2) EPSS lookahead confirmed in Project 1's
  docs/decision_log.md (EPSS rule: first score on or after publication, up to 7 days; "the lookahead favours EPSS"),
  cited on the page; my "exploitation already under way" guess removed. (3) Pages build: state/ is gitignored, so
  `scripts/build_console.py --demo` asks pytest for the suite's count (collect only) and shows "passed" only when the
  last full run covered that exact suite; otherwise "N tests" without a claim. The conftest hook skips collect-only runs.
- **Final 4c fix (2026-12-05):** in the Impact "At your limit" view the KEV row is now "KEV check + re-check (no
  predictions)" = the limit-0 run of our plan (`by_capacity["0"].kev_first_recheck`): 6 patches, 8 of 8, 5 of 5
  without the tuned mornings. Added the line "The predictions' value is early warning before CISA lists a
  vulnerability; see Early warning, on history." The old KEV-only figure (4 patches, 6 caught) stays in More details.
- **No limit view too (2026-12-05):** the KEV row is "KEV check + re-check (no predictions)" in both views (limit-0 run:
  6 patches, 8 of 8, 5 of 5 untuned). The old KEV-only figure (4 patches, 6 caught) appears only under More details.

## Phase 4d/4e: CISO walk-through polish (2026-12-05)
- **Today:** one count everywhere ("6 exploited flaws, fixed by 4 updates") in the headline, banner, tile and Decisions
  header. Calm exploited banner. "Overdue N days" in action lines and cards, with one replay ⓘ ("No decisions were recorded
  in the replay, so earlier items stay open."). "Patch by 7 Oct" (never "today" plus "due"). Ranking: one "vs average"
  column, probability in the row's ⓘ. "Needs a human check (N)", closed by default; engineering lines in More details.
  Safety-net "why" in plain words, raw factors in an ⓘ.
- **Decisions:** plain ticket text (plainTicket), "AI analyst suggests: Patch now", "What the AI analyst saw:" line,
  Copy email per team plus "Copy all" (no mail link and no per-email download). "Ticket included in the CSV."
- **Global:** evidence opens inline under its row, keeps the tab and the scroll position. "Planned maintenance" is now
  "Monthly patch cycle" (with an ⓘ; also in console.plain()). "Agrees".
- **Company:** name, contacts, owner teams and the patch cycle apply page-wide at once (header, emails, tickets, board report,
  footer); assets apply from the next brief.
- **Capacity:** green only if the plan fits the free hours, orange otherwise, for every lens. "Ways to find N hours"
  (hire, more hours, take from the patch cycle, automation) with editable estimate assumptions. The worldwide catch is
  information only. Cost tile shows the formula; Hours tile shows yours → recommended.
- **Patch dashboard:** drag and drop between columns (same saving and audit as "Move to"); today's share agrees with "left";
  duplicated names removed (undup).
- **Predictive AI:** "Feed" subtab (Day/Week/Month from saved briefs, never later briefs, CSV, inline evidence). It replaces
  "This morning's ranking", which stays on Today. Plain names for every % in Proven on history. "What the AI analyst adds".
- **Impact:** money tile "$42,240 saved in patching", early-warning tile "Spotted 2× more ... (30.4% vs 14.6%, on 20 months
  of history)", one labelled dot chart (patches vs caught, top left is best) in both views, one condensed row. More details
  recomputed for the current design and capacity: median and longest days instead of a sum; stale figures removed.
- **Tests:** tests/test_phase4de.py (13 tests, including the company name in header, email and board report, and More details
  vs headline); wording assertions updated in 9 files. 254 passed. Browser: no sideways scroll at 375px, tile rows on one
  line at 1440px, on 2026-09-30 and 2026-09-09.

## Phase 4f: small cleanup (2026-12-05)
- Deleted the unused email code (mailtoHref, emlText, b64utf8, the compact email body) and its 2 tests; SECURITY.md updated.
- CLAUDE.md vocabulary: "Monthly patch cycle" plus the 4d/4e renames.
- Phones: ranking "vs average" + ⓘ (and the tier swatch + name) stay together in stacked cells; browser test added.
- Ways to find hours: salary labelled "salary estimate before overhead" with its hourly equivalent (salary ÷ 2,080 h,
  $72/h at $150,000) next to the $120/h loaded rate. 253 tests pass.

## Phase 4g: UX fixes from the review (2026-12-05)
- Today tiles go to their own place (open, smooth scroll, brief highlight): Exploited → Decisions exploited list; Urgent today →
  Decisions Urgent list; Needs your decision → first card still waiting; Monthly patch cycle next → Patch dashboard "Monthly
  patch cycle, prioritised"; Watching → Patch dashboard Watch list.
- Emails: one card per team with To / Cc / Subject / Body and a Copy button for each field (addresses only); "Copy all" kept.
- Email body: past-due items read "Overdue since 18 Sep, patch now". Every patch item has a ticket number: items the AI analyst
  gave none get the brief's next free number (T-<brief>-NN), shown on the card and used in the email and the CSV.
- Impact: Triage cell money first ("$7,505 saved a month"); one counterbalancing line (ⓘ for more) wherever "KEV check +
  re-check" sits next to our plan: chart (both views), condensed row, More details cost card, KEV layer and KEV-only card.
- Company: Role column wide enough for "Security analyst"; long emails truncate with the full address on hover.
- Proven on history: two compact tables plus the 30.4% vs 14.6% tile (185 count and intervals in its ⓘ).
- 259 tests pass (6 new for 4g).
