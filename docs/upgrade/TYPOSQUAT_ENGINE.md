# SupplyGuard — Engine 3: AI Typosquatting Detection Improvements (Phase 5)

Phase 5 extends the existing hybrid `TyposquatDetector` (sentence-transformer similarity plus lexical rules); it does not rebuild it. The changes:
- an explicit attack-type taxonomy with edit-operation evidence;
- new pathways for look-alike characters, combosquats, scope confusion and non-ASCII names;
- popularity and age context;
- a v2 false-positive filter for naming families;
- package-level signals and Findings;
- PyPI support with PEP 503 semantics.

**`/api/v1/scan` is byte-identical:**
- `backend/test_api_v2_typosquat.py` compares the full v1 responses for `dependency_test` and for a crafted typo lockfile with golden files captured before any change.
- The pinned model (`MODEL_REVISION`), `reference_names.json` and `embeddings.npy` are unchanged. No rebuild was needed, and everything is still loaded with `allow_pickle=False`.

---

## 1. Components

| Module | Responsibility |
|---|---|
| `detector.py` | the detector (extended; the original pathway logic is unchanged and runs in `_legacy_detections`) |
| `confusion_patterns.py` | taxonomy, optimal-string-alignment (restricted Damerau-Levenshtein) with backtrace, confusable tables, combosquat and scope rules, confidence formulas of the new pathways |
| `keyboard_layout.py` | static QWERTY adjacency |
| `typosquat_context.py` | popularity / age context (`adjust`, `apply_context`) |
| `typosquat_signal.py` | package-level signal and `Finding`s (Phase 7 input) |
| `npm_families.json`, `pypi_families.json` | reviewable naming-convention families |
| `backend/services/typosquat_engine_stage.py` | v2 stage and the registry context provider |

---

## 2. Reference data (verified)

- **Contents:** `reference_names.json` holds 10,000 names: 5,000 npm and 5,000 PyPI, built at the pinned revision. Its order equals `top5000_npm.txt` / `top5000_pypi.txt` exactly.
- **Ecosystem filtering:** each detector instance compares only against its own ecosystem's rows. That filtering is unchanged.
- **Rank = popularity:**
  - The npm list comes from wooorm/npm-high-impact; the PyPI list from hugovk's top-pypi-packages, which is sorted by 30-day downloads.
  - A live check on 2026-10-28 confirmed the order follows download counts at scale:

    | npm rank | Package | Weekly downloads |
    |---|---|---|
    | 1 | semver | 941M |
    | 100 | form-data | 188M |
    | 1000 | @emnapi/core | 75M |
    | 5000 | editions | 4.2M |

    | PyPI rank | Package | Weekly downloads |
    |---|---|---|
    | 1 | boto3 | 586M |
    | 100 | soupsieve | 78M |
    | 1000 | userpath | 1.8M |
    | 5000 | pymavlink | 0.2M |

  - The lists are snapshots from build time, so present-day counts drift.
  - `target_rank` is the 1-based file position.
- **One model load:** the PyPI detector is `npm_detector.sibling("pypi")`. It reuses the loaded model and the shared embeddings matrix, with per-ecosystem index filtering (sibling creation took 0.06 s, against 0.8 s for the first load).

---

## 3. Attack-type taxonomy (`classify_edit`)

The alignment explains how the reference was turned into the candidate.
- Each operation is reported as `{op: insert | delete | substitute | transpose, position, from, to}`; `position` is the index in the candidate.
- Names are capped at 214 characters, and the alignment runs in O(n·m).

| Type | Rule | Example |
|---|---|---|
| `transposition` | adjacent swap | `lodahs`, `axois`, `reqeust`, `pandsa` |
| `insertion` / `omission` / `substitution` | single-character edits | `expressx` / `expres` / `axiom` |
| `repetition` | an inserted character doubles its neighbor | `expresss`, `numpyy` |
| `delimiter_confusion` | only `-`, `_`, `.` differ (**npm only**) | `crossenv` vs `cross-env` |
| `ascii_lookalike` | confusable pairs `l↔1↔i, o↔0, s↔5, e↔3, a↔4, g↔9, b↔6`; multi-character `rn↔m, vv↔w, cl↔d, nn↔m`, checked on the original strings **before** the edit distance | `rnoment`, `djang0`, `l0dash` |
| `keyboard_adjacent` | substitution between neighboring QWERTY keys | `axioa` |
| `combosquat` | a popular name as whole contiguous tokens plus affix tokens only | `lodash-utils`, `python-requests-utils` |
| `scope_confusion` | a scope one edit (or look-alike) away from a popular scope with the same base, or an unscoped name spelling out scope + base. Never for same-scope members | `@typess/node`, `types-node`, `babel-core-x` |
| `non_ascii_name` | characters outside ASCII | `lodаsh` (Cyrillic а) |

**Unicode homoglyphs** are out of scope as an npm attack, because npm rejects new names with upper-case or non-URL-safe characters. Non-ASCII names that appear in a lockfile (legacy or corrupted entries) are flagged as `non_ascii_name`. The ASCII-folded name (NFKD) is then matched against the reference list.

**Affixes:**
- npm: `js, node, cli, utils, util, lib, sdk, api, core, dev, plugin, helper, tool, official, secure, update`.
- PyPI: `python, py, sdk, client, api, lib, utils, tools, dev`, plus numeric suffixes (`requests3`).

---

## 4. Detection pathways

`detect_batch(names, top_k=5, context_provider=None, extended_patterns=False)`

- **Defaults (the v1 path).**
  - The original pathway runs, with unchanged candidates, thresholds (`SIMILARITY_THRESHOLD = 0.85`, `HIGH_SIMILARITY_THRESHOLD = 0.90`), `_is_likely_typo`, `_calculate_confidence`, ranking and `top_k`.
  - It returns the original `{package, suspicious, detections}` list with a **single batched encode**.
  - Each detection keeps the ten v1 keys in order and gains `attack_types`, `edit_operations`, `evidence` (short explanations), `target_rank` and `pathway`. The v1 path strips these (`scan_pipeline.v1_typosquat_view`).
- **`extended_patterns=True` (v2).** These pathways are added for names that are not themselves reference names:
  - **Look-alike:** multi-character pairs and digit-for-letter variants of the candidate that equal a reference name.
  - **Non-ASCII:** the ASCII-folded name equals a reference name.
  - **Combosquat:** the target must be in the top N = 1,000 (`COMBOSQUAT_TOP_N`). These are excluded:
    - names following a family convention in `npm_families.json` / `pypi_families.json`;
    - `reference.` sub-packages (`lodash.merge`);
    - scoped names.

    The existing `_is_legitimate_package_family_match` treats every `reference-…` hyphen extension as a family. That would suppress every combosquat, so on this pathway the curated affix list and the top-N limit replace its hyphen rule; its dot and scope rules still apply.
  - **Scope confusion (npm):** indices built once at start-up: scope → bases, plus unscoped mirrors of scoped names in the top 1,000.
  - **Result shape:** each v2 result has `detections` (merged, sorted), `dismissed_detections`, `legacy` (the unchanged v1 result), `status` (`suspicious | clean | dismissed | contextually_dismissed`), `ecosystem`, `known_reference`, `flags` and `context_status`.
- **v2 family-member filter (false-positive reduction).**
  - Two different members of the same naming family (a family prefix, or the same scope) whose own names differ by **2 or more** edits are not typos of each other. Examples: `eslint-plugin-foo` vs `eslint-plugin-es`, `vite-plugin-ssr` vs `vite-plugin-svgr`, `django-solo` vs `django-silk`.
  - Such detections move to `dismissed_detections` with `dismissal.kind = "family_members"`.
  - A one-edit difference inside a family (`eslint-plugin-reacct`) is still reported.
  - The legacy (v1) view is never filtered.

**Confidence of the new pathways** (`confusion_patterns.pattern_confidence`). The original pathways keep `_calculate_confidence`. Here *lexical* is the existing normalized edit similarity and *ai* the cosine similarity.

| Pathway | Formula | Why |
|---|---|---|
| ascii_lookalike | 0.75 + 0.15·lexical + 0.10·ai | one visual confusion away from a popular name |
| scope_confusion | 0.65 + 0.20·lexical + 0.15·ai | |
| combosquat | min(0.85, 0.45 + 0.25·ai + 0.15·rank_factor) | legitimate add-ons look the same; rank_factor = 1 − (rank − 1)/N |
| non_ascii_name | 0.70 + 0.30·lexical of the folded name | |

**PyPI semantics:**
- Every comparison uses PEP 503 names, case-insensitive with `-_.` runs treated as one separator.
- `python_dateutil` and `Python.DateUtil` are the `python-dateutil` project: they are known references and are never flagged.
- Delimiter confusion is disabled for PyPI.
- Look-alike pairs still apply.
- `pypi_families.json` covers django-, flask-, pytest-, types-, sphinxcontrib-, jupyter-, apache-airflow-providers-, azure-, google-cloud-, opentelemetry- and more. A name is in a family only when it starts with the exact prefix, so `djang0-rest` is not in the django- family.

---

## 5. Context (v2 only)

`typosquat_context.adjust(detection, candidate_downloads, target_downloads, candidate_age_days)`:

| Decision | Condition | Effect |
|---|---|---|
| `dismissed` | candidate weekly downloads ≥ 10% of the target's, or ≥ 1,000,000 | not suspicious; kept with `contextually_dismissed: true` and the `popularity_ratio` |
| `boosted` | candidate < 90 days old, < 1,000 weekly downloads (or unknown), target in the top 1,000 | confidence + 0.05 at most |
| `unchanged` | otherwise | `status` is `unavailable` when there is no candidate context at all |

**Provider (`RegistryContextProvider`):**
- **Data:** Phase 2 cached weekly downloads and Phase 4 `get_package_age_days`.
- **Lazy:** only names with a detection, and their targets, are looked up.
- **Validated:** every name passes `validate_npm_name` / `validate_pypi_name` before any lookup.
- **Bounded:** 10 s and at most 200 names.
- **Offline:** cache only.
- **Failures:** any exception gives `context_status: unavailable`, never an error.

Downloads are present-day only, so context is not applied in v1 or in retrospective evaluation.

---

## 6. Package signal and Findings (`typosquat_signal.py`)

`to_package_signal(result)` returns `{signal, confidence, top_target, attack_types, status, context_status, dismissed}`.
- `signal` is the highest confidence after context; it is 0 when the package is clean or dismissed (status `not_observed` / `contextually_dismissed`).
- `confidence` = 0.5 + 0.25 × context factor + 0.25 × lexical factor.
  - Context factor: available 1.0, partial 0.6, otherwise 0.2.
  - Lexical factor: 1.0 for 1–2 edit operations or a delimiter / look-alike / scope pattern; 0.6 for 3–4 operations; 0.3 for more, typically combosquats.

`finding_for(result, version)` creates a `Finding` with `engine="typosquat"` and `category="typosquat"`.
- Severity: high when signal ≥ 0.9, medium when ≥ 0.8, else low.
- Evidence: the edit operations, AI and lexical similarity, target and rank, popularity ratio and context decision.
- Recommendation: *"Verify the intended package name in package.json; compare the publisher and repository with <target>; remove if unintended."*

---

## 7. Orchestrator and API

- The v2 `typosquat` stage (`run_typosquat`) analyzes **npm and PyPI**, with `extended_patterns=True` and the context provider.
  - Each ecosystem's v1 view feeds `legacy_scan`, `ecosystems.<eco>.typosquat` and risk aggregation, all unchanged.
  - The v2 results (after context) feed deep-scan selection, so `rnoment` is a `typosquat_suspicious` target and a contextually dismissed name is not.
- `engines.typosquat.coverage` holds:
  - per ecosystem: packages checked, suspicious (v2 and v1 view), contextually dismissed, dismissed detections, context status counts, context lookups, attack-type and pathway counts, findings;
  - the context budget;
  - non-zero `package_signals`;
  - the full `detections`, including dismissed ones.
- Typosquat Findings are in the top-level `findings`.
- `schema_version` is `2.0-phase5`. Models: `TyposquatCoverage`, `TyposquatEcosystemCoverage`, `TyposquatPackageSignal`, `TyposquatV2Result`.
- **Model unavailable:** v1 returns 503 as before. The v2 stage is `unavailable` with the original message when every ecosystem lacks a detector; otherwise it is per ecosystem.
- **Health:** `typosquat` (unchanged), plus additive `typosquat_npm` and `typosquat_pypi`.

---

## 8. Evaluation (honest before/after)

All runs are in `evaluation/results/`, timestamped. The committed `typosquat_metrics.json` and frozen holdout files were not overwritten. Tooling:
- `evaluate_holdout.py --output-dir` (output paths only).
- `evaluate_typosquat.py --dataset/--output-dir/--extended/--with-context/--seed-context/--phase4-semantics`, with per-category and per-ecosystem metrics.

**"Before" columns:**
- **dev and holdout:** the Step 1 runs of the unchanged Phase 4 detector, in `typosquat_before_phase5_20261028_202203.json`.
- **attack-type sets:** `--phase4-semantics` restores the three comparison functions Phase 5 changed (lower-case names, delimiter confusion for every ecosystem). On the dev set it reproduces the archived Phase 4 predictions **exactly** (20/20 rows identical).

**Datasets:**

| Dataset | Rows | Notes |
|---|---|---|
| `typosquat_dataset.csv` (dev) | 20 | 12 npm, 8 PyPI |
| `typosquat_holdout.csv` (frozen) | 60 | all npm; **never used for tuning or dataset construction** |
| `typosquat_attack_types.csv` (npm, dev-only, new) | 133 | 60 synthetic (10 each: repetition, delimiter, look-alike, keyboard, combosquat, scope) and 73 legitimate: 30 from `unfamiliar_registry_review.csv` (registry-verified 2026-09-19; **manual review is still "pending" for all 60 rows**, not "1 approved" as `PROJECT_STATUS.md` says) and 43 curated look-alikes verified in the live registry on 2026-10-28 and outside the reference list |
| `typosquat_attack_types_pypi.csv` (dev-only, new) | 102 | 50 synthetic (10 each: repetition, look-alike, keyboard, combosquat; 5 transposition, 5 omission) and 52 legitimate: 30 review rows, 17 verified curated look-alikes, 5 PEP 503 spellings of the same project |

- **Synthetic rows** are generated by `evaluation/build_attack_type_datasets.py` from fixed rules, in rank order, **without running the detector**.
- **Caveat:** some rule-generated names exist on the registry as real packages. For example `esbuild-linux-x64` is a real legacy esbuild platform package, and several look-alike typos are npm security-holding placeholders. Their label reflects how they were generated, not what the registry holds.

**Overall:**

| Run | n | Precision | Recall | F1 | FPR | TP / FP / TN / FN |
|---|---|---|---|---|---|---|
| dev, Phase 4 | 20 | 1.000 | 1.000 | 1.000 | 0.000 | 10 / 0 / 10 / 0 |
| dev, Phase 5 v1 path | 20 | 1.000 | 1.000 | 1.000 | 0.000 | 10 / 0 / 10 / 0 |
| dev, Phase 5 extended | 20 | 1.000 | 1.000 | 1.000 | 0.000 | 10 / 0 / 10 / 0 |
| dev, Phase 5 extended + context | 20 | 1.000 | 1.000 | 1.000 | 0.000 | 10 / 0 / 10 / 0 |
| holdout, Phase 4 | 60 | 1.000 | 1.000 | 1.000 | 0.000 | 30 / 0 / 30 / 0 |
| holdout, Phase 5 v1 path | 60 | 1.000 | 1.000 | 1.000 | 0.000 | 30 / 0 / 30 / 0 |
| holdout, Phase 5 extended | 60 | 1.000 | 1.000 | 1.000 | 0.000 | 30 / 0 / 30 / 0 |
| npm attack types, Phase 4 | 133 | 0.958 | 0.767 | 0.852 | 0.027 | 46 / 2 / 71 / 14 |
| npm attack types, Phase 5 v1 path | 133 | 0.958 | 0.767 | 0.852 | 0.027 | 46 / 2 / 71 / 14 |
| npm attack types, extended | 133 | 0.936 | 0.983 | 0.959 | 0.055 | 59 / 4 / 69 / 1 |
| npm attack types, extended + context | 133 | 0.952 | 0.983 | 0.967 | 0.041 | 59 / 3 / 70 / 1 |
| PyPI attack types, Phase 4 | 102 | 0.929 | 0.780 | 0.848 | 0.058 | 39 / 3 / 49 / 11 |
| PyPI attack types, Phase 5 v1 path | 102 | 0.929 | 0.780 | 0.848 | 0.058 | 39 / 3 / 49 / 11 |
| PyPI attack types, extended | 102 | 0.962 | 1.000 | 0.980 | 0.038 | 50 / 2 / 50 / 0 |
| PyPI attack types, extended + context | 102 | 0.962 | 1.000 | 0.980 | 0.038 | 50 / 2 / 50 / 0 |

**Per attack type** (recall on synthetic rows, FPR on legitimate rows), Phase 4 → extended → extended + context:

| npm category | Phase 4 | Extended | + Context |
|---|---|---|---|
| ascii_lookalike | R 0.70 | R 1.00 | R 1.00 |
| combosquat | R 0.00 | R 1.00 | R 1.00 |
| delimiter_confusion | R 1.00 | R 1.00 | R 1.00 |
| keyboard_adjacent | R 1.00 | R 1.00 | R 1.00 |
| repetition | R 0.90 | R 0.90 | R 0.90 |
| scope_confusion | R 1.00 | R 1.00 | R 1.00 |
| legitimate_unfamiliar (30) | FPR 0.03 | FPR 0.00 | FPR 0.00 |
| legitimate_lookalike (43) | FPR 0.02 | FPR 0.09 | FPR 0.07 |

| PyPI category | Phase 4 | Extended | + Context |
|---|---|---|---|
| ascii_lookalike | R 0.90 | R 1.00 | R 1.00 |
| combosquat | R 0.00 | R 1.00 | R 1.00 |
| keyboard_adjacent, repetition, transposition, omission | R 1.00 | R 1.00 | R 1.00 |
| legitimate_unfamiliar (30) | FPR 0.03 | FPR 0.00 | FPR 0.00 |
| legitimate_lookalike (17) | FPR 0.12 | FPR 0.12 | FPR 0.12 |
| legitimate_same_project_pep503 (5) | FPR 0.00 | FPR 0.00 | FPR 0.00 |

Dev, per ecosystem (all runs): npm and PyPI each have precision 1.0, recall 1.0 and FPR 0.

**Per-change deltas** (attributed from the per-row predictions):

| Change | npm effect | PyPI effect |
|---|---|---|
| PEP 503 + delimiter off for PyPI (v1 path) | none (npm unchanged by construction) | none on these sets. Phase 4 already cleared the same-project spellings through its token rule; the change matters for names whose tokens differ |
| Look-alike pathway | +3 TP: `sernver`, `clebug`, `cornmander` (rn→m, cl→d) | +1 TP: `pygrnents` |
| Combosquat pathway | +10 TP; **+3 FP**: `ts-node-dev`, `chokidar-cli`, `sharp-cli` (real wrapper packages) | +10 TP, 0 FP |
| Family-member filter | **−1 FP**: `vite-plugin-ssr` vs `vite-plugin-svgr` | **−1 FP**: `django-solo` vs `django-silk` |
| Context (cached downloads / age) | **−1 FP**: `ts-node-dev` dismissed (popular) | no change (the remaining FPs are not popular enough to dismiss) |

**Remaining errors:**
- **npm:**
  - `strip--ansi` (FN). It is a generator artifact: a doubled delimiter, unchanged since Phase 4.
  - `debug-log` vs `debuglog` (FP). It is a Phase 4 delimiter false positive, kept because the v1 path is frozen.
  - `chokidar-cli`, `sharp-cli` (FP). These come from combosquat affix bias.
- **PyPI:** `beautifulsoup` (an older real project) vs `beautifulsoup4`, and `httpx-oauth` vs `httpx-auth`, both from Phase 4.

**No regression:** dev and holdout are unchanged at 100%. No holdout row was used to build datasets or choose any value.

### Real scans

These are online `/api/v2` scans from 2026-10-29, Windows 11, with a fresh cache.

| Input | Names checked | Suspicious | Notes |
|---|---|---|---|
| `dependency_test` (benign) | 77 | **0** | v1 view 0 as well; no context lookup needed |
| `backend/fixtures/typosquat_lockfile.json` | 12 | 7 | v1 view 5; findings 7 |

**Typo lockfile detail:**
- Flagged: `expresss`, `lodahs`, `crossenv`, `axois` and `reqeust` (original pathway), plus `lodash-utils` (combosquat) and `rnoment` (look-alike).
- Live context: 12/13 names had downloads and age (6 results `available`, 1 `unavailable`). None was popular enough to dismiss.
- These names exist on npm as low-download placeholders or old packages. `crossenv` is the 2017 malicious typosquat, now a security placeholder.
- The legitimate `react`, `react-dom`, `lodash`, `lodash.merge` and `chalk` are clean.

---

## 9. Limitations

- **Reference coverage:** only the 5,000 most downloaded names per ecosystem. Typosquats of less popular packages, and combosquats of names outside the top 1,000, are not detected.
- **Present-day popularity:** context uses today's downloads. A typosquat that later became popular is dismissed, and none of this is usable for `as_of` evaluation.
- **Combosquat affix bias:** the affix list is a judgement call. Legitimate `<tool>-cli` and `<tool>-dev` wrappers are flagged unless they are popular or follow a listed family convention (§8: 3 npm false positives). Combosquats using other words (`lodash-merge2`, `express-auth`) are not caught.
- **Family conventions** are curated lists. An attacker can choose a family prefix (`vite-plugin-…`), which is why one-edit typos inside a family are still reported.
- **Holdout shortcut:** the holdout's 30 legitimate rows are reference names, cleared by the known-reference shortcut. The holdout is all npm and tests no new attack type, so its 100% says nothing about unseen legitimate names or the new pathways.
- **Small dev sets:** 133 and 102 rows. Per-category numbers rest on 5–43 rows each.
- **Synthetic labels:** rule-generated names may coincide with real packages (§8).
- **Homoglyphs:** Unicode homoglyphs are not an npm attack vector; IDN-style confusion on other registries is not covered.
