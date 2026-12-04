# p1_model/: provenance

Project 1's day-0 KEV model, copied (read-only use) for Project 2's `score_cves` tool.

| | |
|---|---|
| Source repo | `/Users/michaelpansieri/Documents/AI Edge/Project1/release/kev-day0-predictor` (cloned to `p1_source/`, committed files only) |
| Source commit | `11667eb43dc16fe4a2721aba8219911d8b4cf35f` ("Create keep-awake.yml") |
| Model | `deploy_hgb.joblib`: HistGradientBoosting, one-hot, fit on 196,403 CVEs published 2022-01-01 → **2026-08-20** (613 positives) |
| Model sha256 | `627441c1e8435f731eb99c2d02d78be078ca7ec89de2d3ddfa211de35428a312` (matches `deploy_models.json`; checked at every load) |
| Copied on | 2026-12-03 |
| Libraries | scikit-learn **1.9.1** (required by the saved model), pandas 3.1.1, numpy 2.5.5, joblib 1.6.0, shap 0.54.1 |

## Exact-match check
`.venv/bin/python p1_model/verify_equivalence.py` runs Project 1's own `ciso_tool.py` unchanged and this copy on the
cached NVD day 2026-09-08 (1,559 CVEs) and compares every output column for every CVE.
**Result (2026-12-03): all 1,559 rows bit-identical in all 19 columns** (score, percentile, probability, × base rate,
tier, notes, reasons for the top 20). Details: `equivalence_report.json`.

## What was changed (and why)
1. Paths point to `p1_model/`.
2. KEV table is passed in, so Project 2 can cut it at `as_of`. Default = the pinned snapshot `kev_20261120.csv`.
3. SHAP explanations use `seed=0`. Project 1 passed `seed=None`, so its three reasons could vary between runs;
   the exact-match check seeds Project 1 the same way. Scores/percentiles/probabilities/tiers involve no randomness.
4. No network or `.env` code: `build_cve_dataset._api_key()` (python-dotenv) and the downloaders were not copied.

## Training cut-off: leakage rule for evaluation
The model saw CVEs published up to 2026-08-20. Replayed mornings must be after that date (Project 2 uses September 2026).

## Files (sha256)
| Copied file | From (in p1_source/) | sha256 of copy | identical to source file? |
|---|---|---|---|
| `models/deploy_hgb.joblib` | `outputs/models/deploy_hgb.joblib` | `627441c1e8435f731eb99c2d02d78be078ca7ec89de2d3ddfa211de35428a312` | yes |
| `models/calibrator_deploy.joblib` | `outputs/models/calibrator_deploy.joblib` | `7331d0cdc64289756c5401a13ca5ae61a729ff0cb94d85177af139e46912a8bf` | yes |
| `models/deploy_models.json` | `outputs/models/deploy_models.json` | `c352c5620db139c35060e65626ee61af0a9ee271096830b2f47c76de9520a5fa` | yes |
| `models/calibrator_deploy.json` | `outputs/models/calibrator_deploy.json` | `5e5c6c775fe3b9296969bc03233dadaf4a404fe2860c8dc375ab14be967a2ee2` | yes |
| `models/demo_reference_2026-07.csv` | `outputs/models/demo_reference_2026-07.csv` | `be7096d11591aebd36c90b014c1d44563d9c7eb11bf94544d5b7ef865457ecb9` | yes |
| `models/shap_background.csv` | `outputs/models/shap_background.csv` | `c1cf3e4d99c7c4fe5f90916868badeaaee573c92b996ac6a86fbad8a84d4273d` | yes |
| `data/kev_20261120.csv` | `data/raw/kev_20261120.csv` | `a666c08bac370bbff8022b8a2b167706d140f604a2443f3fb7e59faf561576cf` | yes |
| `data/nvd_sources.csv` | `data/nvd_sources.csv` | `74728ded6134f9c37c02dc010de0e313f5eb9a253bd22aaace743b4926dd89c1` | yes |
| `data/00_evo_monthly.csv` | `outputs/tables/00_evo_monthly.csv` | `b6aa2273c9dc7edc9f65ec37cc52b6c7a75fa6edcc1ab152ad5961efe8d06a0e` | yes |
| `data/03_train_label_rate_by_vendor.csv` | `outputs/tables/03_train_label_rate_by_vendor.csv` | `c18a5b106e1b1b3923a8f40636b811cc1bcd7fada3257f325b9a2e17bb461e9d` | yes |
| `p1_scoring/features.py` | `src/features.py` (verbatim + 1-line header) | `ac6fb4a1acd8235429842a6302d108d89365837050cecf6fef52f3cc2970258d` | no (excerpt/adapted) |
| `p1_scoring/parse.py` | `src/build_cve_dataset.py` (lines 30, 33-34, 140-262) | `059c8b363666089a4c0da8e5072ad02931c182266d8ffe7d48604616f73c892c` | no (excerpt/adapted) |
| `p1_scoring/description_leak.py` | `src/description_leak.py` (lines 1-58) | `46853ec478e2a64d0ef306eb2b365d80fd157d22ef1e8c12ce03114a2bbc79c4` | no (excerpt/adapted) |
| `p1_scoring/tabular.py` | `src/tabular_models.py` (lines 28, 31-46 (build_X)) | `2ffe029438b4187ec6d269408d8668b6b9bbbfd4230910cf45b13d14741ed4d1` | no (excerpt/adapted) |
| `p1_scoring/scorer.py` | `ciso_tool.py` (Tool, reason_text, records_to_df, labels; changes 1-4 above) | `9ee98945195a9c2db1ff833cd39c5e4238fe97580a8f99bd7ffb12c13a357946` | no (excerpt/adapted) |

`03_train_label_rate_by_vendor.csv` is not used for scoring: it seeds the asset-matching alias vocabulary
(7,074 cleaned vendor keys from Project 1's training split).
