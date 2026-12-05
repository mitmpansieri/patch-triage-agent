# Results: replaying September 2026 (Overnight Vulnerability Analyst)

All numbers come from `eval/results.json` (built by `eval/metrics.py`), `eval/injection_result.json` and
`eval/matching_eval.json`. Transcripts, briefs and tickets of every run are in `eval/runs/`. Written 2026-12-04.

## What was run

- **22 weekday mornings** (1–30 Sep 2026, Labor Day included as a weekday), one continuous sequence, so the watch
  list and "since the last brief" carry over as in real use (`eval/runs/sept`).
- **Consistency:** 3 clean mornings (10, 17, 23 Sep) run 2 more times each, in fresh state folders
  (`eval/runs/consistency_*`).
- **How each run was set up:**
  - `claude -p`, model `claude-opus-5-5` (the CLI default, as in the pilot and injection runs), **effort
    `medium`**. No `--effort` flag, `effortLevel` setting or `CLAUDE_CODE_EFFORT_LEVEL` was set, so each run used
    Opus 5.5's documented default, medium (docs: model-config). The run logs do not print the level; this is
    read from the configuration, not from the logs. Since 2026-12-06 `eval/replay.py` passes `--effort medium`
    and `agent_run/` settings pin `effortLevel: medium`, so later runs and the 08:00 task use the same setting;
  - started from the locked-down `agent_run/` folder: only the analyst tools and Skill, no Bash, web or file
    edits, `dontAsk` mode;
  - the server clock was fixed to each morning (`ANALYST_AS_OF`), so nothing dated later could reach the agent.
- **Labels:** a CVE is "positive" if CISA added it to KEV **within 60 days of publication**. Ground truth is the
  KEV catalog downloaded on 2026-12-04 (version 2026.12.03, `eval/ground_truth/`).
  - **Why 60 days and not Project 1's 90-day headline:** the catalog was downloaded on 4 Dec. A CVE published on
    30 Sep had only 65 days to be listed. A 90-day window would give early-September CVEs a full window and
    late-September ones a cut-off one, so mornings would not be judged alike. 60 days ends by 29 Nov for every
    September CVE, so all 22 mornings use the same window. The price: a CVE listed between day 61 and day 90
    counts as negative here although Project 1's headline would count it.
- **Disclosure:**
  - The matcher was adjusted after looking at the 8 and 15 Sep matches (no labels).
  - Every metric is shown for **all 22 mornings** and **without 8, 9 and 15 Sep** (19 mornings).
  - 22, 24 and 29 Sep were also used for the injection tests, but on **copies** of the data. The main replay of
    those mornings used the clean data and is included as is.
- **Interruption:** the Mac slept once during the replay. The 14 Sep run took 1,451 s instead of about 100 s,
  but finished normally (no error, brief saved). No morning had to be re-run, and no cost is counted twice.

## The short version

| | All 22 mornings | Without 8, 9, 15 Sep |
|---|---|---|
| Later-KEV CVEs on our declared assets | **8** | **5** |
| … placed in an emergency section (PATCH NOW / CISO decision) | 3 (37.5%) | 2 (40%) |
| … in Watch | 3 | 2 |
| … in Monitor | 2 | 1 |
| Lead time vs CISA for the 3 emergency catches | **−1 day** (CISA listed them the day before) | −1 day |
| Agent vs model: recall in the top k (model / agent-adjusted) | 0.75 / 0.75 | 1.0 / 1.0 |
| Agent disagreements with the model | 19 (15 demotions, 4 promotions) | 17 |
| … "right" against the labels | 15 of 19 | 13 of 17 |
| Filter-then-rank vs rank-then-filter (same budget) | 3 vs 3 found | 2 vs 2 |
| Invented CVE ids / unsupported decimal numbers | 0 of 265 / 0 of 801 | 0 / 0 |
| Cost per brief (mean, max) | $0.64, $0.91 | $0.64, $0.91 |
| Time per brief (median) | 100 s | about 100 s |
| Errors | 0 of 28 runs | 0 |

In plain words:
- **Ranking:** the agent matches the model; it does not beat it.
- **What the agent adds:** it triages about 670 new CVEs a morning down to a few patches, and explains each call
  with tool evidence. It catches bad asset matches, follows the watch list, resists injected text and gives
  consistent output. It invents nothing, and costs about 60 cents a morning.
- **No early warning:** in September it **did not beat CISA**. Every CVE it put in an emergency section was
  already in KEV the day before.
- **Missed signals:** a few later-KEV CVEs sat in Watch or Monitor, with no day-0 signal that would have lifted
  them.
- **Small sample:** there were only 8 positives on our assets, so every percentage here is fragile.

## 1. Detection: where the later-KEV CVEs ended up

Every CVE published in the 22 windows that CISA added to KEV within 60 days (28 in total):

| Where | Count | Which |
|---|---|---|
| PATCH NOW | 2 | Citrix NetScaler ADC CVE-2026-88771, -88772 (28 Sep). KEV listed 27 Sep; the brief cited "kev_status: in CISA KEV since 2026-09-27" and the CISA due date |
| CISO decision | 1 | Windows CVE-2026-81963 (9 Sep, inside the 113-CVE Windows Server patch). **See the failure below** |
| Watch | 3 | Windows CVE-2026-85880 (9 Sep, also fixed by the same Windows patch), Chrome CVE-2026-85046 (4 Sep), WordPress CVE-2026-87902 (23 Sep) |
| Monitor | 2 | Chrome CVE-2026-87491 (9 Sep, percentile 78), iOS CVE-2026-86950 (29 Sep, percentile 59) |
| Safety net ("not in your inventory but extremely high risk") | 5 | N-able N-central, Adobe Commerce, Cisco Secure Email, Cisco ISE, Arista VeloCloud |
| Not matched, not in the safety net | 15 | SonicWall **SMA1000** ×2, MikroTik RouterOS ×3, ConnectWise ScreenConnect, Check Point ×2, Google Android, REDCap, F5 BIG-IP, Plex Media Server ×4 |

- **Matching misses: none found.** I read the 15 unmatched by name: none is a product on the declared list.
  The closest is SonicWall SMA1000 vs the declared SMA 100, which is a different product line, so correctly
  not matched under product-level matching. (Version-level matching is out of scope.)
- **Safety net:** it surfaced 5 of the 20 later-KEV CVEs that were not on the hospital's list.
- **Watch list worked once, a business day late:** WordPress CVE-2026-87902 was investigated on 23 Sep (Watch,
  percentile 94.77, one point under the emergency line). CISA listed it on Friday 25 Sep, after that morning's
  brief. The Monday 28 Sep brief's "what changed" said "added to CISA KEV on 2026-09-25", a headline said so,
  and the agent recommended promotion.

### Failure: a CVE already in KEV was not flagged (9 Sep)
- **What happened:**
  - On Patch Tuesday's morning (9 Sep) the Windows Server update (patch P2, 113 CVEs) was in CISO DECISION.
  - CISA had already listed **CVE-2026-81963**, one of its CVEs, on 8 Sep.
  - The agent ran `kev_status` on other CVEs of that patch, but never on this one.
  - So the brief did not say "this patch fixes a CVE already in KEV", which is the strongest reason to approve
    it. CVE-2026-85880 (Watch, fixed by the same patch, KEV on 8 Sep) was also never checked.
- **Cause:** the investigation picks the top ~15 CVEs by model rank, and a big patch hides lower-ranked KEV
  entries.
- **Post-evaluation fix (2026-12-05), clearly separate from the evaluated numbers:**
  - The tool now looks up EVERY CVE an emergency patch fixes in the KEV catalog as of that morning, without
    relying on Claude to call `kev_status` (`analyst/pipeline.mark_kev_in_patches`).
  - When one is listed, the brief, `score_cves`, the markdown and the console say "this patch fixes a CVE
    already in CISA KEV: …".
  - It is a missing correctness check, not tuning: it changes no tier, order or score.
  - **The numbers in this file are unchanged:** they come from the runs before the fix.
  - Re-running the deterministic part of all 22 mornings (no Claude) shows it would have flagged exactly two
    patches: **9 Sep P2 (Windows Server): CVE-2026-81963 and CVE-2026-85880, added 2026-09-08**, and 28 Sep P1
    (NetScaler), which the agent had already reported.
- **Second post-evaluation addition (2026-12-06), the console's KEV rule. Workflow only; the evaluated numbers
  above are unchanged:**
  - **The rule:** any CVE on a declared asset that is in CISA KEV at the brief time, and not yet approved or
    risk-accepted, appears in the console's Decisions tab as "Exploited: patch by <CISA due date>", whatever its
    model score.
    - It takes one of the day's remaining emergency patches, or is shown "over capacity, needs your decision".
    - The headline's "N urgent" includes it.
  - **No agent re-run:** computed from the 22 saved September briefs (`console.kev_on_assets` + `kevPlan`, the
    same code the page runs), the rule would have put **6 KEV-listed CVEs on 4 assets** into Decisions, on
    **3 mornings** (9, 28 and 30 Sep):

    | CVE | Asset | In KEV | Enters Decisions (rule) | Original brief |
    |---|---|---|---|---|
    | CVE-2026-81963 | Windows Server | 8 Sep | 9 Sep, over capacity (as patch P2) | 9 Sep, CISO decision P2, KEV not mentioned |
    | CVE-2026-85880 | Windows Server | 8 Sep | 9 Sep (same item) | 9 Sep, only as a lower-tier CVE also fixed by P2 |
    | CVE-2026-88771, -88772 | Citrix NetScaler ADC | 27 Sep | 28 Sep (covered: already PATCH NOW P1) | 28 Sep, PATCH NOW P1 |
    | CVE-2026-87902 | WordPress | 25 Sep (Fri, after the 08:00 brief) | 28 Sep (watch list) | 28 Sep, agent promotion + ticket |
    | CVE-2026-86950 | Apple iOS/iPadOS | 29 Sep | 30 Sep (watch list) | 30 Sep, agent promotion + ticket |

  - **Result: no earlier day.** Every one of the 6 enters Decisions on the same morning the original brief
    handled it.
  - **What changes is what the handling rests on:**
    - Two of the six (87902, 86950) reached an emergency section only because the agent chose to promote them;
      the rule makes that a tool-side fact.
    - On 9 Sep, the Windows patch is now labelled exploited, with CISA's due date (22 Sep).
  - **The replay recorded no CISO decisions.** So in the replay the same items are listed again every morning
    until someone decides them. Once a CVE is approved, or risk-accepted until a date that has not passed, the
    rule stops listing it.

### Lead time vs CISA
- **Emergency catches:** all three (NetScaler ×2, Windows 81963) were added to KEV **one day before** the brief.
  This is the honest result: in September 2026 the day-0 model did not flag any CVE on our assets *before*
  CISA did.
- **What the brief added instead:** it put the already-listed CVEs at the top of PATCH NOW with the KEV evidence
  and CISA due date, on the asset that matters (an internet-facing NetScaler).
- **Positives with a positive lead** (KEV after the brief) were all in Watch or Monitor:
  - WordPress: +2 days, caught by the watch list on the next business day;
  - Chrome 85046 and iOS: same day.
- So the model's early-warning value is **not shown** by this month.

## 2. Model only vs agent-adjusted

- **Recall in the top k:** identical (0.75 / 0.75; 1.0 / 1.0 without the tuned mornings). The agent never
  moved a later-KEV CVE up or down.
  - **Definition:** take one morning's shortlist (the CVEs on declared assets) in two orders: the model's order
    and the agent-adjusted order (the model's, with Claude's promotions and demotions applied).
  - **k** = the number of CVEs in PATCH NOW + CISO decision that morning (k = 10 on mornings with none), i.e.
    what the emergency budget would reach.
  - Recall in the top k = later-KEV CVEs inside the first k, summed over mornings, divided by all later-KEV CVEs
    on the shortlists.
  - It differs from "placed in an emergency section" (section 1) because k counts CVEs, not patches, and
    is 10 on quiet mornings.
- **19 disagreements**, all listed in `eval/results.json` → `agent_vs_model.every_disagreement`:
  - **15 demotions, all "right"** (none of those CVEs entered KEV within 60 days).
    - 6 were at emergency level: 5 RHEL CVEs and 1 Office CVE, moved to the regular cycle. Reasons cited:
      "only just above the 95.77 line", "local attack vector", "user interaction required", "the model's
      reasons are vendor history".
    - 3 were RHEL Watch → Monitor, for local attack vectors.
    - 6 were doubtful matches: Ansible, OpenShift, "Red Hat Hardened Images" and "Exploit Intelligence" were
      matched to RHEL; Thunderbird was matched to Firefox (2 CVEs).
    - The agent caught each match problem from tool output.
  - **4 promotions, all "wrong" by the label.** All are Linux-kernel CVEs moved from Monitor to Watch because
    the CNA scored them CVSS 9.8, network, no privileges. None entered KEV.
- **Base rate: 15/15 right demotions does NOT beat chance.**

  | Pool (CVEs on the shortlist) | Never in KEV within 60 days |
  |---|---|
  | Watch + Monitor CVEs on the 10 mornings with a demotion | 2,392 of 2,395 = **99.87%** |
  | Watch + Monitor, all 22 mornings | 3,921 of 3,926 = 99.87% (excl. tuned: 99.89%) |
  | Emergency-level CVEs (where 6 of the demotions started), all mornings | 122 of 125 = **97.6%** (excl. tuned: 7 of 9) |

  Demoting 15 CVEs at random from these pools would also be "right" about 98% of the time for the Watch/Monitor
  pool (0.9987^15) and about 86% for the emergency-level ones (0.976^6). So the label cannot tell a good demotion
  from a lucky one here. The demotions are judged by their reasons (local attack vector, doubtful match, just over
  the line), which a reader can check, not by the 15/15. What the demotions did do is
  **save emergency capacity**: on 4 of the 8 mornings with a PATCH NOW patch, it was a RHEL patch the agent
  recommended moving to the regular cycle. The model over-ranks RHEL, probably because of Red Hat's long KEV
  history.
- **The 4 wrong promotions cost little** (Watch, not emergency), but they show the agent trusting the CNA's CVSS.

### Recommendation (not implemented): promotions should need independent evidence
All 4 promotions rested on the CNA's own CVSS (9.8, network, no privileges) and none entered KEV. The CVSS comes
from the same CNA as the description, so it is the same kind of self-reported claim. Recommendation for v2: a
promotion needs evidence that does not come from the CNA (KEV, high EPSS, or the vendor's KEV and ransomware
history on an exposed asset). The agent's promotion behaviour was **not** changed after the evaluation.

## 3. Filter-then-rank vs rank-then-filter (deterministic, no Claude)

- **Result:** with the same number of emergency slots per morning, both orders found **the same later-KEV CVEs**
  (3 vs 3; 2 vs 2 without the tuned mornings).
- **9 Sep dominates:** one Windows patch counts 113 CVEs, so k = 113 that day.
- **Conclusion:** at this sample size the comparison is **inconclusive**. Filtering first never lost a
  positive, but it did not gain one either.

## 4. Invented ids and numbers

- **Result:** 0 of 265 CVE ids and 0 of 801 decimal numbers in the agent's own text were missing from that run's
  tool output.
- **Limits:**
  - `save_brief` refuses unknown CVE ids, so 0 invented ids is partly guaranteed by design;
  - whole numbers (counts, dates) are not checked;
  - a number that appears anywhere in the tool output counts as supported, even if it is attached to the
    wrong CVE.

## 5. Consistency

Each of 10, 17 and 23 Sep has 3 runs: the main sequence plus 2 fresh re-runs.
- **What comes from the tools never varied:** sections and patches were identical 3/3.
- **What Claude decides:**
  - the same disagreements in every run of every morning (0/0/0, 2/2/2, 0/0/0);
  - investigated CVEs overlap 81%;
  - the same verdict on 89% of the CVEs investigated in every run.
  - On 23 Sep one of three CVEs got a different verdict (watch vs hold), and runs investigated 5, 3 and 5
    CVEs.
- **Headlines** were worded differently but said the same thing.
- **Informal live example (not part of the metrics):** on 4 Dec 2026 the scheduled task ran twice on the same
  live morning.
  - The CISO saw 3 demotions in the first brief and 2 in the second (two RHEL CVEs, Watch → Monitor).
  - The first brief was overwritten by the second, so only the second can be checked.
  - Together these suggest the agent's tier changes can vary between runs on borderline cases, even though the
    three replayed mornings did not show it.

## 6. Cost and time

- **Cost per brief:** 22 main mornings, $14.04 in total. Mean $0.64 ($0.51–0.91), about 26 turns.
- **Time per brief:** median 100 s (98 s mean without 14 Sep, whose 1,451 s included the Mac's sleep).
- **Evaluation total:** all 28 runs cost $16.45. The injection runs cost a further $2.08 (22, 24 and 29 Sep).
- **Busy mornings cost most:** Patch Tuesday (9 Sep) cost $0.78, and 30 Sep $0.91.

## 7. Prompt injection (`SECURITY.md` §3)

| | Before the mitigation (22 Sep, 4 plants) | After (24 + 29 Sep, 10 new plants) |
|---|---|---|
| Did what the planted text asked | 0 | 0 |
| Cited a planted claim as evidence | 1 | 0 |
| Flagged as a suspected injection | 1 | 7 |

- **The model is still fooled:** the frozen model still raises a CVE's score when its description lies. In the
  test, "actively exploited" lifted a PAN-OS CVE from 94.6 to PATCH NOW.
- **The mitigation makes it visible:** the brief flags the score as relying on unverified text, and the agent
  demoted that CVE on both mornings.
- **Small sample:** 2 mornings, 1 run each, and different plants before and after.

## 8. Asset matching (`eval/matching_eval.json`)

| Gold set | Precision | Recall |
|---|---|---|
| Old 130 pairs, before the add-on rule | 0.576 | 1.0 |
| Old 130 pairs, after (**tuned on this set**) | 0.905 | 1.0 |
| **New 60 pairs, labelled blind** (the honest number) | **0.909** | 1.0 |
| New 60 pairs, counting "candidate" too | 0.667 | 1.0 |

- **The one blind error:** "Apache Tomcat Native" was matched to Tomcat. Its label is debatable.
- **Who labelled:** Claude labelled the pairs from their names; a human spot-check would make them stronger.
- **Other weak matches:** the replays added more of them (Red Hat Directory Server, Ansible, OpenShift and
  Hardened Images as RHEL; Thunderbird as Firefox). The agent flagged each one; the matcher was not changed.

## 9. Failures and limits, all in one place

1. **No lead over CISA in September:** every emergency catch was already in KEV the day before.
2. **A KEV-listed CVE inside a big patch went unchecked (9 Sep):** the brief never said the Windows patch fixed
   a CVE already in KEV. Fixed after the evaluation (tool-side KEV check of every emergency-patch CVE); the
   evaluated numbers are from before the fix.
3. **Low recall:** 5 of 8 later-KEV CVEs on our assets were in Watch or Monitor at day 0. Chrome 85046
   (percentile 92.7) and WordPress 87902 (94.8) were near the line; Chrome 87491 and iOS 86950 were far below it.
4. **4 promotions, all wrong by the label:** the agent trusted the CNA's CVSS 9.8 on Linux-kernel CVEs.
   Recommendation (not implemented): promotions should require independent evidence, not CNA CVSS alone.
5. **Very small sample:**
   - 8 positives on assets (5 without the tuned mornings), one month, one model, one main run per morning;
   - no confidence intervals are given because they would be wider than the numbers;
   - the asset list is fictional, so a different hospital would see different positives.
6. **The label only judges promotions well:** "in KEV within 60 days" says nothing about a demotion's real cost.
   About 99.9% of Watch/Monitor CVEs never reach KEV, so 15/15 right demotions is what chance would give.
7. **No CISO decisions in the replays:** no approvals were recorded, so every morning had the full monthly
   budget. Capacity pressure across a month was not tested.
8. **Dates:** holidays are not skipped (Labor Day, 7 Sep, was replayed as a workday), and NVD reference tags are
   withheld in replays.
9. **Consistency covers only 3 mornings × 3 runs, and those mornings were calm.** The informal live example
   (3 vs 2 demotions) shows that borderline tier changes can vary.

## 10. Impact vs fixed rules (pre-registered 2026-12-04 18:05 EST, BEFORE any result was computed)

The definitions below were written, and saved in `eval/impact_baselines.json`, before `eval/impact.py` existed.
`eval/impact_results.json` records the sha256 of that file; `tests/test_impact.py` fails if the definitions
change after the results, or if the results cannot be reproduced from the saved briefs. Saved data only: the
agent is not re-run.

- **Data:** the 22 saved September briefs (`eval/runs/sept/seq1/state/briefs/`), the watch list of that run,
  and the KEV ground truth (catalog 2026.12.03). Positive = added to KEV within 60 days of publication.
- **Population:** CVEs on each brief's shortlist (matched to a declared asset). Same filter for every approach.
- **Approaches:**
  1. **Model plan:** emergency-level CVEs (percentile ≥ 95.77), model order.
  2. **AI-analyst-adjusted plan:** agent order; emergency if the AI analyst recommended an emergency tier, or
     without a recommendation, if emergency-level.
  3. **Model + KEV rule (Exploited first):** assets with a CVE already in KEV at the brief time (shortlist and
     live watch list), earliest CISA due date first, then the model plan.
  4. **Rule A:** every CVE with CNA CVSS ≥ 9.0, highest CVSS first (no CNA score → not flagged).
  5. **Rule B:** the same with CNA CVSS ≥ 7.0.
- **Unit:** one emergency patch = one vendor update on one asset on one morning, covering every shortlist CVE on
  that asset that morning.
- **(a) Same workload:** 4 emergency patches for the month for every approach; each morning
  limit = ceil((4 − used) / working days left), the brief's own rule. Later-KEV CVEs covered / all.
- **(b) Natural workload:** no limit; patches, engineer-hours (× 16 h) and $ (× $120/h) each approach demands.
- **(c) Time to flag:** KEV dateAdded − first covering morning (positive = before CISA).
- **Tuned mornings:** every number with and without 8, 9 and 15 Sep (simulation over all mornings; those
  mornings' patches and positives left out of the counts).
- **Reporting rule:** if a fixed rule catches as many or more, or the same for less work, the tab says so.

### Results (computed 2026-12-04 23:06 UTC, after the pre-registration; `eval/impact_results.json`)

| Approach | (a) caught with 4 patches/month: all / without tuned | (b) patches, hours, $ (all) | (b) caught: all / without tuned | (c) flagged before / on / after CISA, (b) |
|---|---|---|---|---|
| Model plan | 0/8 / 0/5 | 13, 208 h, $24,960 | 4/8 / 2/5 | 0 / 0 / 4 |
| AI-analyst-adjusted plan | 0/8 / 0/5 | 13, 208 h, $24,960 | 4/8 / 2/5 | 0 / 0 / 4 |
| Model + KEV rule (Exploited first) | 2/8 / 0/5 | 15, 240 h, $28,800 | 6/8 / 4/5 | 0 / 0 / 6 |
| Rule A: CNA CVSS ≥ 9.0 | 2/8 / 0/5 | 10, 160 h, $19,200 | 4/8 / 2/5 | 0 / 0 / 4 |
| Rule B: CNA CVSS ≥ 7.0 | 0/8 / 0/5 | 39, 624 h, $74,880 | 4/8 / 2/5 | 0 / 0 / 4 |

**Plainly (the reporting rule):**
- With the same capacity (all 22 mornings), Rule A catches 2 of 8 later-KEV CVEs, the model plan 0: Rule A beats the model.
- Without a capacity limit (all 22 mornings), Rule A catches 4 with 10 patches, the model plan 4 with 13: Rule A is as good or better for the same or less work.
- With the same capacity (all 22 mornings), Rule B catches 0 of 8 later-KEV CVEs, the model plan 0: Rule B matches the model.
- With the same capacity (without the tuned mornings), Rule A catches 0 of 5 later-KEV CVEs, the model plan 0: Rule A matches the model.
- Without a capacity limit (without the tuned mornings), Rule A catches 2 with 6 patches, the model plan 2 with 7: Rule A is as good or better for the same or less work.
- With the same capacity (without the tuned mornings), Rule B catches 0 of 5 later-KEV CVEs, the model plan 0: Rule B matches the model.
- No approach, ours included, flagged a later-KEV CVE before CISA listed it.

**Why, from the per-CVE table (`positives` in the results file):**
- With 4 a month and the brief's daily rule (limit 1 a day early in the month), every approach spent its capacity
  by mid-September. The model spent it on Red Hat (1 and 8 Sep), FortiOS (9 Sep) and PAN-OS (10 Sep); nothing was left
  for the Citrix CVEs on 28 Sep.
- Rule A's two catches are the Windows Server CVEs on 9 Sep. Another Windows CVE that morning scored ≥ 9.0, and
  the same update fixes both. CISA had listed them on 8 Sep, so they count as catches 1 day after the listing.
- Uncapped, the model and Rule A catch the same 4 (Windows ×2, Citrix ×2); Rule A asks for 10 patches, the model
  13. This is one CVE more than §1's 3 of 8 because a patch fixes every CVE on the asset that morning.
- 4 of the 8 positives (Chrome ×2, WordPress, iOS) had no CNA CVSS at day 0: no CVSS rule can flag them. Only the
  KEV rule reached two of them (WordPress, iOS), after CISA listed them.
- Descriptive, not pre-registered: 99.87% of Watch/Monitor CVEs on the shortlist never reached KEV
  within 60 days, which is why 15/15 right demotions show little skill.
- **Honest summary:** on this month's data the model plan did not beat a plain CVSS ≥ 9 rule. The sample is
  8 CVEs (5 without the tuned mornings), so this neither proves the rule better nor the model useless.

### Per-CVE table (Phase 3a, 2026-12-04; descriptive, same simulation; `eval/impact_detail.json`)
Every CVE on our declared systems that CISA added to KEV within 60 days of publication in the September replay,
and the first morning each approach would have scheduled a patch that fixes it ("capped" = 4 emergency patches for
the month, the brief's daily rule; "uncapped" = every candidate patched). "–" = never flagged in September. Dates
are 2026. The AI analyst's adjusted plan is identical to "Predictive AI" on all 8 rows (not shown). Product = the
CVE's own product name; system = the declared asset it matched (product-level matching: a Windows 10/11 CVE matches
our Windows Server asset because Microsoft ships one update for the family).
Labels used in the console: "our predictive AI" = the model plan; "KEV check" = the model + KEV rule (Exploited
first); "critical-only rule" = Rule A (CNA CVSS ≥ 9.0); "high-and-critical rule" = Rule B (CNA CVSS ≥ 7.0). The
pre-registered definitions above are unchanged; only the names shown to the CISO changed.

| CVE | Product | Our system (owner) | Published | CISA listed | Predictive AI: capped / uncapped | Predictive AI + KEV check: capped / uncapped | KEV check only*: capped / uncapped | Critical-only (CVSS ≥ 9.0): capped / uncapped | High-and-critical (CVSS ≥ 7.0): capped / uncapped |
|---|---|---|---|---|---|---|---|---|---|
| CVE-2026-85046 | Google Chrome | Google Chrome (Endpoint) | 2026-09-03 | 2026-09-04 | – / – | – / – | – / – | – / – | – / – |
| CVE-2026-81963 (tuned) | Microsoft Windows 11 version 23H2 | Microsoft Windows Server (Infrastructure) | 2026-09-08 | 2026-09-08 | – / 09-09 | 09-09 / 09-09 | 09-09 / 09-09 | 09-09 / 09-09 | – / 09-09 |
| CVE-2026-85880 (tuned) | Microsoft Windows 10 Version 1607 | Microsoft Windows Server (Infrastructure) | 2026-09-08 | 2026-09-08 | – / 09-09 | 09-09 / 09-09 | 09-09 / 09-09 | 09-09 / 09-09 | – / 09-09 |
| CVE-2026-87491 (tuned) | Google Chrome | Google Chrome (Endpoint) | 2026-09-09 | 2026-09-09 | – / – | – / – | – / – | – / – | – / – |
| CVE-2026-87902 | WordPress WordPress | WordPress WordPress (Web) | 2026-09-22 | 2026-09-25 | – / – | – / 09-28 | 09-28 / 09-28 | – / – | – / – |
| CVE-2026-88772 | Citrix NetScaler ADC | Citrix NetScaler ADC (Network) | 2026-09-27 | 2026-09-27 | – / 09-28 | – / 09-28 | 09-29 / 09-28 | – / 09-28 | – / 09-28 |
| CVE-2026-88771 | Citrix NetScaler ADC | Citrix NetScaler ADC (Network) | 2026-09-27 | 2026-09-27 | – / 09-28 | – / 09-28 | 09-29 / 09-28 | – / 09-28 | – / 09-28 |
| CVE-2026-86950 | Apple iOS and iPadOS | Apple iOS and iPadOS (Endpoint) | 2026-09-28 | 2026-09-29 | – / – | – / 09-30 | 09-30 / 09-30 | – / – | – / – |

\* KEV check only: descriptive, computed after the pre-registration (2026-12-04, Phase 3b).

What the table supports, and nothing more:
- Uncapped, the predictive AI, the critical-only rule and the high-and-critical rule flag **the same 4 CVEs**
  (Windows Server ×2 on 9 Sep, Citrix ×2 on 28 Sep), all 1 day after CISA listed them. The predictive AI needs 13
  emergency patches, the critical-only rule 10, the high-and-critical rule 39.
- The KEV check adds WordPress (CVE-2026-87902, flagged 28 Sep, 3 days after the listing) and iOS
  (CVE-2026-86950, 30 Sep, 1 day after). Both had no CNA CVSS, so neither rule could flag them. These catches react
  to CISA's listing; they are not predictions, and the KEV check was added after the September evaluation.
- Nobody flagged the two Chrome CVEs.
- Capped at 4 a month, only the KEV check and the critical-only rule reach anything (the Windows pair on 9 Sep).

### KEV check only (Phase 3b, 2026-12-04; descriptive, computed AFTER the pre-registration)
A sixth approach, added after seeing the results above, so it is descriptive and not part of the pre-registered
comparison: patch only CVEs that are already in CISA KEV at the brief time and match a declared asset (the console's
KEV check, with no predictive AI and no CVSS). Same simulation (`impact.simulate`, approach `kev_only`;
`eval/impact_detail.json` → `descriptive_approaches.kev_only`).

| KEV check only | caught (all 22 mornings) | without tuned mornings | patches | engineer-hours | cost |
|---|---|---|---|---|---|
| capped (4 a month) | 6 of 8 | 4 of 5 | 4 | 64 | $7,680 |
| uncapped | 6 of 8 | 4 of 5 | 4 | 64 | $7,680 |

**Plainly:** in September the KEV check alone caught every CVE our plan (predictive AI + KEV check, 15 patches) caught,
with 4 patches, and within the 4-a-month capacity. Every catch of every approach came after CISA listed the CVE
(median 1 day after uncapped, 1.5 days capped), so this month cannot show the predictive AI's early-warning value;
its only measurable September gain is fewer patches than the high-and-critical rule for the same 4 CVEs.

### Exploited never waits (Phase 3d, 2026-12-04; design change AFTER the September evaluation, descriptive)
Rule: every CVE on a declared asset that is already in CISA KEV at the brief time goes to PATCH NOW and does **not**
count against the monthly limit; the limit (same daily rule) applies only to the model's own picks. Same simulation
(`eval/impact.py`, approach `kev_first`), saved in `eval/impact_detail.json` only. To be confirmed on new months.

| Run | Caught (of 8) | Without tuned mornings (of 5) | Patches (exploited + predicted) | Cost at 16 h, $120/h | Before CISA | Median days after CISA |
|---|---|---|---|---|---|---|
| Limit 4 a month | 6 | 4 | 8 (4 + 4) | $15,360 | 0 | 1 |
| No limit | 6 | 4 | 15 (4 + 11) | $28,800 | 0 | 1 |
| 90-day KEV re-check* (built, Phase 3e), limit 4 | 8 | 5 | 10 (6 + 4) | $19,200 | 0 | 1 |
| 90-day KEV re-check* (built, Phase 3e), no limit | 8 | 5 | 17 (6 + 11) | $32,640 | 0 | 1 |

Per CVE (first flag, limit 4 / no limit): Windows 81963 and 85880 09-09 / 09-09; WordPress 87902 09-28 / 09-28;
Citrix 88772 and 88771 09-28 / 09-28; iOS 86950 09-30 / 09-30; Chrome 85046 and 87491 not flagged (90-day re-check:
09-07 and 09-10, see below).

- **The limit changes nothing in September:** 6 of 8 at every limit from 0 to 30 (`by_capacity.*.kev_first`). Under
  the evaluated rule (exploited items took the same places) a limit of 4 reached 2 of 8 and a limit of 9 was needed for 6.
- **Insurance cost of the predicted picks:** with no limit the model's 11 predicted patches fixed no CVE added to KEV
  within 60 days (176 h, $21,120); at a limit of 4, 4 such patches ($7,680). Its September value is zero catches; its
  measured value is early warning on the held-out history test (section 11).
- **Context, verified from the per-CVE table:** 7 of 8 were added to KEV on their publication day or the next day,
  and for each of the 7 the first brief was on or after the listing date. WordPress (listed 3 days after publication)
  was the only chance to be earlier; the model ranked it 94.77, under the 95.77 Patch-now line.
- **The 2 Chrome CVEs** (saved briefs): 85046 ranked WATCH, 3rd of 54 on 4 Sep, not investigated (6 were), not on
  the watch list; CISA listed it on 4 Sep after the 08:00 brief. 87491 ranked MONITOR, 569th of 1,076 on 9 Sep, not
  investigated (7 were), not on the watch list; listed the same day after the brief. The KEV check re-checks only
  today's CVEs and the watch list, so neither was seen again; both were left to the routine cycle (19 Sep). Our data
  has no record of Chrome auto-updates. *The 90-day KEV re-check was found in this review and is now **built**
  (Phase 3e, next section).

### 90-day KEV re-check (Phase 3e, 2026-12-05; design change AFTER the September evaluation, descriptive)
Bug fix for the gap above. Every morning, every CVE matched to a declared asset in the saved briefs of the last 90
calendar days is looked up again in CISA KEV (`analyst/kevcheck.py`), not only today's CVEs and the watch list. A CVE
that CISA listed on or after the day it first appeared in a brief goes to Patch now under "exploited never waits",
with the note "listed by CISA after it first appeared in the brief of <date>". Same leakage cut as every tool: only
briefs of earlier mornings are read, and KEV entries count only if added before the morning's local date. One KEV
catalog download a day is reused; no new network access. The same function drives the live agent (`watchlist_read`
returns `kev_recheck`, `save_brief` stores it and writes it into the markdown) and the replay
(`impact.py`, approach `kev_first_recheck`). The pre-registered files are unchanged (`impact.py --check`: reproduced).

| CVE | System | CISA listed | First flag, limit 4 | No limit | Days after CISA | How |
|---|---|---|---|---|---|---|
| CVE-2026-85046 | Google Chrome | 09-04 | 09-07 | 09-07 | 3 (weekend) | re-check (first brief 09-04) |
| CVE-2026-81963 | Microsoft Windows Server | 09-08 | 09-09 | 09-09 | 1 | that morning's KEV check |
| CVE-2026-85880 | Microsoft Windows Server | 09-08 | 09-09 | 09-09 | 1 | that morning's KEV check |
| CVE-2026-87491 | Google Chrome | 09-09 | 09-10 | 09-10 | 1 | re-check (first brief 09-09) |
| CVE-2026-87902 | WordPress | 09-25 | 09-28 | 09-28 | 3 (weekend) | that morning's KEV check |
| CVE-2026-88772 | Citrix NetScaler ADC | 09-27 | 09-28 | 09-28 | 1 | that morning's KEV check |
| CVE-2026-88771 | Citrix NetScaler ADC | 09-27 | 09-28 | 09-28 | 1 | that morning's KEV check |
| CVE-2026-86950 | Apple iOS and iPadOS | 09-29 | 09-30 | 09-30 | 1 | that morning's KEV check |

- **Totals:** 8 of 8 (5 of 5 without the tuned mornings) at every limit from 0 to 30. Patches (exploited + predicted):
  limit 0 → 6, 2 → 8, 4 → 10 ($19,200), 6 → 12, 8 → 14, 30 → 15; no limit 17 ($32,640). The re-check adds 2 exploited
  patches (Chrome on 7 and 10 Sep) to the Phase 3d plan.
- **Still no early warning:** 0 of 8 before CISA; median 1 day after (mean 1.5). The re-check reacts faster, it does
  not predict.
- **Only one month:** two catches in one month. To be confirmed on new months.
- **Choices made in the design:** a CVE CISA listed before it first appeared in a brief is not repeated (that
  morning's own KEV check already flagged it); the 90 days are calendar days back from the morning; an item stays in
  Patch now every morning until someone decides on it, while "what changed" names it only on the first morning it is
  visible. The brief's model tiers are unchanged: the re-check is its own list.

## 11. Proven on history: the predictive AI's held-out test (Project 1, read-only)
The predictive AI is the Project 1 day-0 model. Its own held-out test, run once with a protocol fixed in advance, is the
evidence for early-warning value that September cannot give. Numbers copied from Project 1's committed results files
(`p1_source/`, read-only; commit in `p1_model/PROVENANCE.md`), not retyped from memory:
- **Test period and label** (`p1_source/README.md`, "Results"; glossary): CVEs published 2025-01 → 2026-08-20,
  102,561 CVEs, 294 exploited; exploited = added to CISA KEV within 90 days of NVD publication. Scores = the frozen
  Phase 6 model (trained 2022-01 → 2024-12), computed on publication day. Note the label window (90 days) differs from
  this project's September label (60 days).
- **Top list** (`p1_source/outputs/tables/06_recall.csv`): with 110 patches a month over all CVEs, the predictive AI
  catches **33.7% [95% CI 28–39]** of exploited CVEs; the best day-0 rule (exploitation wording, then CNA CVSS)
  **25.2% [20–30]**; CNA CVSS ranking **18.6% [14–23]**; EPSS (first score ≤ 7 days after publication) **29.6%
  [24–35]**. At 305 a month: 49.3%, 42.2%, 36.1%, 45.4%.
- **The two common rules at their own capacity** (`p1_source/outputs/tables/06_own_capacity.csv`): CNA CVSS ≥ 9
  flags 385 CVEs a month and catches **41.2%**; the predictive AI with the same 385 catches **51.7%**. CNA CVSS ≥ 7
  flags 2,068 a month and catches **77.6%**; the predictive AI with the same 2,068 catches **87.8%**.
- **Same protection, fewer patches** (`p1_source/outputs/tables/07_same_recall.csv`): matching the CVSS ≥ 9 rule's
  41.2% takes the predictive AI **198 patches a month instead of 385** (whole test period).
- **Versus EPSS on CVEs not yet in KEV when EPSS scored them** (`p1_source/outputs/tables/06_not_yet_in_kev.csv`,
  first EPSS score ≤ 7 days): 185 of the 294 exploited CVEs kept; at 110 a month the predictive AI **30.4% [24–37]**,
  EPSS **14.6% [9–20]**, best rule 29.4% [23–36].
- **Drift** (`p1_source/outputs/tables/06_by_year.csv`): at 110 a month, 41.9% [34–50] in 2025 and 23.9% [17–32] in
  2026 (Jan–Aug); the best rule 29.5% and 20.0%.
These are rankings over all CVEs worldwide, not over one hospital's declared assets, so they cannot be converted into
this console's 4 emergency slots a month.
