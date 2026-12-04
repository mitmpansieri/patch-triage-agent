# Adoption: who uses the Overnight Vulnerability Analyst, and how to roll it out

This is written for a real organisation that resembles the fictional demo hospital: a ~300-bed hospital with a
small IT team (4 engineers who patch) and a CISO who reads the brief at 08:00. The numbers come from `RESULTS.md`
(September 2026 replay) and `company/settings.toml`.

## What it is, and is not

**What it is:** an analyst that reads every new CVE overnight. It keeps the ones that hit the assets you
**declared**, ranks them with a frozen KEV-prediction model and fits them to your patch capacity. It explains each
call and drafts tickets.

**What it is not:**
- **Not a scanner:** it never scans a computer or a network.
- **Not a patch tool:** it never takes action. Tickets are drafts for a human.
- **Not a better predictor than the model:** on ranking, the agent matched the model in our replay; it did not
  beat it.

**Its value:**
- triage volume: about 670 CVEs a morning become a handful of patches;
- explanations that cite evidence;
- judgement on weak asset matches;
- follow-up on the watch list;
- resistance to text planted in CVE descriptions;
- consistent output.

## Who uses it

| Role | Uses it for | Time |
|---|---|---|
| **CISO** (decision owner) | Reads the brief and approves or rejects the PATCH NOW and CISO-decision tickets in the Console. Asks follow-up questions in Claude. | 10–15 min each weekday |
| **Security analyst** (operator) | Checks the brief before the CISO reads it at first. Reviews "unmatched – needs review" names and keeps `company/assets.csv` and `aliases.csv` current. Triggers `/publish-console`. | ~20 min/day at first, then ~5 |
| **Owner teams** (Infrastructure, Network, Endpoint) | Receive approved tickets through the normal change process (CAB), with a due date and the evidence. | as today |
| **IT asset owner / CMDB owner** | Confirms the declared asset list is complete; the analyst only sees what is declared. | monthly review |
| **Internal audit / risk** | Reads the stored briefs: both rankings (model and agent-adjusted), every disagreement, and every decision with who made it and when. | quarterly |

## What a CISO must trust, and what to verify

| Part | Trust it because | Verify by |
|---|---|---|
| **The CVE list** (NVD, since the last brief) | Plain code, unit-tested; weekend windows handled | Spot-check a morning's count against NVD once a week during the pilot |
| **Asset matching** | Product-level rules, alias table, fuzzy match, then candidates with evidence; precision 1.0 on a blind 60-pair set | Read "unmatched – needs review" every day; a missing asset in `assets.csv` is invisible to the agent |
| **The ranking** | The Project 1 model, frozen, with an exact-equivalence check (`p1_model/PROVENANCE.md`) | Know its limit: in September it found 3 of 8 later-KEV CVEs on our assets in the emergency sections, and none earlier than CISA |
| **The agent's tier changes** | Every change cites tool output, and the brief shows both rankings | Treat a **promotion** with care: its 4 promotions were wrong, all based on CNA CVSS alone. Ask "what independent evidence?" |
| **"Already in CISA KEV" on a patch** | Checked by a tool on every CVE in an emergency patch (added after the evaluation) | It is a lookup, not a judgement: if it says KEV, patch |
| **Numbers and CVE ids in the text** | 0 invented in 265 ids and 801 numbers; answers come from tool calls | Check one number per brief against the Console during the pilot |
| **Injection resistance** | Description text is data; uncorroborated claims cannot be cited; scores that depend on such text are flagged | Read every "score relies on unverified description text" warning |
| **The lockdown** | The 08:00 run allows only the analyst tools; `tests/test_lockdown.py` fails if the rules are loosened | After every Claude Code update: `/status` in a test run (see `schedule/ENABLE.md`) |

**The model of trust:** trust the tools for facts and the model for ordering. Treat the agent's prose as a
well-sourced first draft. Make every action a human decision.

## Rollout plan

| Phase | Length | What happens | Go / no-go |
|---|---|---|---|
| **0. Prepare** | 1 week | The CMDB owner fills `assets.csv` (vendor, product, exposure, criticality, owner team). Set capacity and costs in `settings.toml`. Run the tests and one replay of a past morning. | Asset list signed off; tests pass |
| **1. Shadow** | 4 weeks | The brief runs every weekday; nobody acts on it. The analyst compares it with the current process and logs every miss and every false alarm. | No CVE id or number invented; misses explained; matching errors fixed through `aliases.csv` |
| **2. Assisted** | 4–8 weeks | The CISO reads the brief and approves tickets in the Console; tickets go through the normal CAB. The current process still runs in parallel. | The CISO finds the brief faster than the old triage; no approved ticket was wrong because of the tool |
| **3. Primary** | ongoing | The brief becomes the morning triage. The old process becomes a weekly spot-check. Quarterly review of results (recall vs KEV, disagreements, cost). | Re-evaluate if the model's recall drops or the asset list changes a lot |

**Exit criteria at any phase:**
- an invented fact in a brief;
- an action taken without a human;
- the lockdown failing its check.

## Change management

- **Who owns the configuration:**
  - The CISO owns `settings.toml` (capacity, hours, cost) and the decisions.
  - The analyst owns the asset and alias files.
  - Changes to the skill, tools or model go through code review. Run the tests and a replay of 3–5 past mornings
    before they go live.
- **Freeze before evaluation:** change the asset list or the matcher, then re-run the evaluation; never tune on its
  labels. Every such change is written down, as in `RESULTS.md`.
- **Model updates:** the Project 1 model is frozen. A retrained model is a new version. It gets a new
  `PROVENANCE.md` and its own replay, and it is never compared on mornings it was trained on.
- **Claude Code updates:** settings or tool names can change. After every update:
  1. Run `tests/test_lockdown.py`.
  2. Do one manual "Run now" of the scheduled task with `/status`.
- **People:**
  - Explain the brief as "a triage assistant that shows its work", not as an oracle.
  - Teach the CISO three habits:
    1. read the "unsure" section;
    2. question promotions;
    3. check the unmatched names.
  - Keep the old process during the pilot, so the team does not lose its own skill.
- **Communication:** owner teams see the same ticket fields as today (asset, patch, due date, evidence), so their
  work does not change.

## Cost

| Item | Amount | Source |
|---|---|---|
| Claude usage per brief | **about $0.64** (range $0.51–0.91; busiest morning, Patch Tuesday, $0.78) | `RESULTS.md` §6 |
| Per year (≈ 250 weekday briefs) | about **$160**, plus follow-up questions | estimate |
| Publish step | a few cents per publish | not measured separately |
| Operator time | ~20 min/day in the pilot, ~5 min/day after | estimate |
| One emergency patch | 16 engineer-hours × $120 = **$1,920** | `settings.toml` |
| Emergency capacity | 4 patches/month = **$7,680/month** of engineer time | `settings.toml` |

The tool costs far less than the patching it guides. Its cost-relevant job is to spend the 4 emergency patches a
month on the right CVEs, and to explain why the others can wait for the regular cycle. Hours and dollars are
fictional, sized for the demo hospital. A real organisation should replace them in `settings.toml`; the Console
sidebar re-cuts the list for any value.

## Known limits a buyer should hear first

- **Small sample:** there were only 8 later-KEV CVEs on our assets in September, so every percentage is fragile.
- **No early warning:** it did not beat CISA in September.
- **Coverage:**
  - It cannot see assets that are not declared.
  - It does not check versions: a match means "same product", not "vulnerable version".
- **Data:** it uses day-0 data only. There is no web search in v1.
