# Results: replaying September 2026 (Overnight Vulnerability Analyst)

All numbers come from `eval/results.json` (built by `eval/metrics.py`), `eval/injection_result.json` and
`eval/matching_eval.json`. Transcripts, briefs and tickets of every run are in `eval/runs/`. Written 2026-12-04.

## What was run

- **22 weekday mornings** (1–30 Sep 2026, Labor Day included as a weekday), one continuous sequence, so the watch
  list and "since the last brief" carry over as in real use (`eval/runs/sept`).
- **Consistency:** 3 clean mornings (10, 17, 23 Sep) run 2 more times each, in fresh state folders
  (`eval/runs/consistency_*`).
- **How each run was set up:**
  - `claude -p`, model `claude-opus-5-5` (the CLI default, as in the pilot and injection runs);
  - started from the locked-down `agent_run/` folder: only the analyst tools and Skill, no Bash, web or file
    edits, `dontAsk` mode;
  - the server clock was fixed to each morning (`ANALYST_AS_OF`), so nothing dated later could reach the agent.
- **Labels:** a CVE is "positive" if CISA added it to KEV **within 60 days of publication**. Ground truth is the
  KEV catalog downloaded on 2026-12-04 (version 2026.12.03, `eval/ground_truth/`).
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
- **What works:** the system finds the CVEs that matter on the hospital's declared assets, and it puts the ones
  already known to be exploited at the top. It invents nothing. It is cheap (about 60 cents a morning).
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
- **Obvious fix, not made:** check KEV for every CVE in every emergency patch inside the tool, without Claude.
  Making it now would tune the system on its own evaluation. It belongs in the next version. (9 Sep is also
  one of the excluded "tuned" mornings, but the failure is not about matching.)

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
  moved a later-KEV CVE up or down. k = CVEs in PATCH NOW + CISO decision that morning, or 10 if none.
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
- **Caveat:** fewer than 1 CVE in 100 here ends up in KEV. A demotion is therefore almost always "right" by
  the label, so 15/15 demotions says more about the base rate than about skill. What the demotions did do is
  **save emergency capacity**: on 4 of the 8 mornings with a PATCH NOW patch, it was a RHEL patch the agent
  recommended moving to the regular cycle. The model over-ranks RHEL, probably because of Red Hat's long KEV
  history.
- **The 4 wrong promotions cost little** (Watch, not emergency), but they show the agent trusting the CNA's CVSS.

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
   a CVE already in KEV. Fix for v2: a tool-side KEV check of every emergency-patch CVE.
3. **Low recall:** 5 of 8 later-KEV CVEs on our assets were in Watch or Monitor at day 0. Chrome 85046
   (percentile 92.7) and WordPress 87902 (94.8) were near the line; Chrome 87491 and iOS 86950 were far below it.
4. **4 promotions, all wrong by the label:** the agent trusted the CNA's CVSS 9.8 on Linux-kernel CVEs.
5. **Very small sample:**
   - 8 positives on assets (5 without the tuned mornings), one month, one model, one main run per morning;
   - no confidence intervals are given because they would be wider than the numbers;
   - the asset list is fictional, so a different hospital would see different positives.
6. **The label only judges promotions well:** "in KEV within 60 days" says nothing about a demotion's real cost,
   and almost every demotion is "right" by base rate.
7. **No CISO decisions in the replays:** no approvals were recorded, so every morning had the full monthly
   budget. Capacity pressure across a month was not tested.
8. **Dates:** holidays are not skipped (Labor Day, 7 Sep, was replayed as a workday), and NVD reference tags are
   withheld in replays.
9. **Consistency covers only 3 mornings × 3 runs, and those mornings were calm.** The informal live example
   (3 vs 2 demotions) shows that borderline tier changes can vary.
