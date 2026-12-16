# Unified Risk Model (`unified-v3`, Phase 7)

Code: `ml_engines/risk_aggregation/unified_risk.py` (model), `unified_weights.json` (weights, versioned),
`unified_actions.json` (action table), `backend/services/unified_stage.py` (engine outputs → model inputs).
Tests: `ml_engines/risk_aggregation/test_unified_risk.py`, `backend/test_v2_contract.py`.

## What the score is and is not

The unified score is a **heuristic suspicion and prioritization score**. It answers "which package
versions should a reviewer look at first, and why?".

- It is **not CVSS** and not a vulnerability rating: it says nothing about exploitability or the
  impact of a known flaw.
- It is **not proof of maliciousness**. SupplyGuard distinguishes three statements:
  - **suspicious indicator**: one engine saw something that deserves review. Many legitimate packages
    show such indicators.
  - **corroborated suspicious change**: independent engines, or a documented corroboration rule, agree on a
    change in this version. This raises priority, but it is still not a verdict.
  - **confirmed malicious**: only when confirmed externally (registry takedown, advisory, maintainer
    statement). SupplyGuard never asserts this.
- The weights are **expert-set, not learned**. There is no labelled ground truth to calibrate them
  against (see Limitations).

Every surface (API result `unified.disclaimer`, JSON report, PDF title page and page footer) carries this
statement.

## Inputs per package

A package is keyed by `(ecosystem, normalized name, version)`, where PyPI names are PEP 503 normalized.
Every lockfile node with that key contributes to `node_ids`. The formulas are the same for npm and PyPI.
The differences between ecosystems come only through engine confidence and coverage. For example, PyPI
maintainer signals have lower confidence, and flat inputs have no exposure. There are no hidden
per-ecosystem multipliers.

| Engine | `s_e` (signal) | `c_e` (confidence) | "ran" when |
|---|---|---|---|
| behavioral | `package_signal`: a noisy-OR over **introduced or no-baseline** findings (pre-existing behavior is excluded) | engine confidence (parse errors, regex fallback, missing baseline lower it) | the package was a deep-scan target and was analyzed (with or without a baseline) |
| integrity | max `signal_strength` of integrity findings; 0 for a verified download | 1.0 for a verified digest | sources were downloaded (deep-scan targets) |
| maintainer | `maintainer_risk / 100` | maintainer confidence (lower on PyPI) | registry metadata was available (`status == analyzed`) |
| typosquat | top detection confidence (0 when not suspicious or dismissed by context) | typosquat signal confidence | the name was checked |

Engines that did not run are recorded with a status (`unavailable`, `not_run`, `error`, `not_applicable`)
and a reason. They are **never** treated as a zero signal with full confidence.

## Formulae

**Suspicion** (0–1), a noisy-OR over the engines that ran:

    base      = 1 − Π_e (1 − w_e · s_e · c_e)
    boost     = min(Σ boosts of matching corroboration rules, max_total_boost = 0.3)
    suspicion = 1 − (1 − base) · (1 − boost)

**Priority** (0–100). Exposure (Phase 6 `exposure_signal`) modulates priority only, never suspicion:

    priority = 100 · suspicion · (0.6 + 0.4 · exposure)

- Unknown exposure (no dependency graph, or the exposure stage failed) uses the conservative value 1.0, so
  an unknown is never treated as "not exposed". The package's confidence is lowered instead.
- In investigation mode exposure is `not_applicable` and the factor is 1.0.
- A package with several instances uses its most exposed node.

**Level**: thresholds on priority, the same as `RiskAggregator.get_risk_level` (LOW < 40,
MEDIUM 40–69.99, HIGH 70–89.99, CRITICAL ≥ 90), lower-cased. The escalation guard is then applied.

**Escalation guard.** `critical` requires either:

- (a) at least **2 independent engines** with raw signal `s_e ≥ 0.6`, or
- (b) an **active** (introduced or no-baseline) behavioral **combination pattern** with finding confidence
  ≥ 0.7.

Otherwise the level is capped at `high` (`level_before_guard` and `escalation.applied` record this). A
single engine can never produce `critical` alone. With the shipped weights a single engine can reach at
most `100 · w_e`, so typosquat alone reaches ≤ 80 and maintainer alone ≤ 60. The guard still applies if
weights are raised.

**Confidence** (0–1), coverage-weighted. Engines that did not run count in the denominator, so they
lower confidence:

    confidence = Σ_{ran} cw_e · c_e / Σ_{applicable} cw_e

The components are behavioral 0.35, maintainer 0.25, typosquat 0.15, integrity 0.15 and exposure 0.1.
Exposure contributes 1.0 when it is available. `not_applicable` components (exposure in investigation
mode) are left out of the denominator.

**Not analyzed.** If no suspicion engine ran for a package, its `status` and `level` are `not_analyzed`,
and its suspicion and priority are `null`. It is never reported as `low`. The same applies when the only
engine that ran is the name check (typosquat) and its signal is 0: no code, integrity or registry history
was examined, so there is no evidence either way. A typosquat signal > 0 is evidence and is scored as usual.
(Added on 2026-11-07 after an `xz-utils@5.6.1` investigation and the removed event-stream / node-ipc /
ultralytics versions were reported as LOW 0/100.)

**Version not served by the registry.** When the maintainer S12 finding says the installed version is
`installed_not_in_registry`, `unpublished` or `tombstoned`, the package carries an uncertainty note and the
project `statements` list those versions first ("Registries often remove malicious releases; review these
first"). It is still **not scored**: it is post-disclosure knowledge, and S12 is unavailable in `as_of` mode.

**Project score**:

    project_score = 0.6 · max(package priority) + 0.4 · mean(top 5 priorities)

- It is computed over the analyzed packages.
- Its level uses the same thresholds, but **never exceeds the highest package level**, so the escalation
  guard also holds at project level.
- The same summary is computed per ecosystem (`unified.ecosystems.{npm,pypi}`).

## Weights rationale (expert-set)

| Engine | `w_e` | Why |
|---|---|---|
| behavioral | 0.9 | Direct code evidence of what changed in this version, with baseline diffing and context filtering. It is the strongest available indicator, but static analysis still has false positives (telemetry, build tools), so the weight is not 1.0. |
| integrity | 0.9 | A digest mismatch is objective evidence that the artifact is not the one recorded. It is not 1.0 because mirrors and republished artifacts cause benign mismatches. |
| typosquat | 0.8 | Name similarity to a popular package is a strong prior for a typosquat, and the context filter already removed family members and established packages. It says nothing about code, hence below behavioral. |
| maintainer | 0.6 | Publisher and release-history changes are common in healthy projects (handovers, CI publishing). They are an important corroborating signal but weak on their own. PyPI signals carry lower confidence, and the weight is never raised to compensate (see `MAINTAINER_ENGINE.md`). |

The weights multiply signal and confidence, so a weak or uncertain engine output contributes little.
`ecosystem_overrides` in `unified_weights.json` can replace `engine_weights` / `confidence_weights` per
ecosystem. Each override needs a `reason`, which is reported in `unified.overrides_used`. **The shipped
configuration has no overrides.**

## Corroboration rules

Each rule is a documented, bounded boost (≤ 0.15 each, ≤ 0.3 in total). It is recorded in
`corroborations` with the facts and the finding ids that triggered it.

| id | Ecosystems | Condition | Boost |
|---|---|---|---|
| C1 | npm, PyPI | behavioral **combination pattern introduced** in this version **and** maintainer S1 (new publisher / Trusted Publisher identity change) | 0.15 |
| C2 | npm, PyPI | typosquat suspicious **and** maintainer S10 (young package) | 0.15 |
| C3 | npm | behavioral install-script behavior (active) **and** maintainer S8 (install script added) | 0.10 |
| P1 | PyPI | introduced `setup.py` cmdclass override **or** new `.pth` exec line, **and** S1 (Trusted Publisher identity changed) **or** S9 (provenance lost) | 0.15 |
| P2 | PyPI | introduced import-time network + bulk environment access in `__init__.py` (`combo.import_time_exfiltration`) | 0.10 |
| P3 | PyPI | sdist/wheel divergence (`release.artifact_divergence`) **and** S1 | 0.10 |

Facts are derived from active findings and observed maintainer signals:

- `behavioral:category:<c>:introduced|active`
- `behavioral:rule:<rule id>:introduced|active`
- `maintainer:<signal id>`
- `typosquat:observed`

Rules only add, so **suspicion is monotone**: raising any signal or confidence, or adding a fact, never
lowers it. A property test covers this over 200 random seeds.

## Recommended actions

`unified_actions.json` maps a finding's `(engine, category)` (with `*` wildcards) to action templates.
For each package, every action whose matcher hits an active finding is emitted once, with these fields:

- `action`
- `rationale`
- `finding_ids` (the findings it addresses)
- `effort`
- `priority` (the package priority)

Placeholders are `{package}`, `{version}`, `{baseline}`, `{files}` (introduced files) and `{target}`
(likely intended package). An action whose placeholder has no value is not emitted, so nothing is
invented. The project-level mitigation plan in the report deduplicates actions by text and orders them
by the highest priority they address.

## Worked example

Take `example-lib@3.3.6`, a direct production dependency of a project. The engine outputs are:

- **behavioral**: `s = 0.92`, `c = 0.85`, with an introduced `combo.decode_execute` combination
  (finding confidence 0.85).
- **maintainer**: risk 72 (`s = 0.72`), `c = 0.70`, S1 observed (new publisher).
- **typosquat**: `s = 0`, `c = 0.80`.
- **integrity**: verified (`s = 0`, `c = 1.0`).
- **exposure**: 0.35.

| Step | Value |
|---|---|
| behavioral term 0.9 · 0.92 · 0.85 | 0.7038 |
| maintainer term 0.6 · 0.72 · 0.70 | 0.3024 |
| base = 1 − (1 − 0.7038)(1 − 0.3024) | 0.793 |
| C1 fires (combination introduced + S1): 1 − (1 − 0.793)(1 − 0.15) | **suspicion 0.82** |
| exposure factor 0.6 + 0.4 · 0.35 | 0.74 |
| priority 100 · 0.8244 · 0.74 | **61.0 → medium** |
| guard: behavioral and maintainer ≥ 0.6 → critical would be allowed | not applied |
| confidence (0.35·0.85 + 0.25·0.70 + 0.15·0.80 + 0.15·1.0 + 0.1) / 1.0 | **0.84** |

- Actions emitted:
  - pin to 3.3.5 and regenerate the lockfile;
  - review the introduced code in `lib/payload.js`;
  - compare the tarball with the upstream tag;
  - check whether the publisher change is announced;
  - `npm install --ignore-scripts` until reviewed;
  - rotate CI credentials if this version ran in CI.
- If the same version were reachable from every entry point (exposure 1.0), priority would be 82.4
  (high): **same suspicion, higher priority**.

## Project output (`result.unified`)

`project_score`, `level`, `confidence`, `distribution` (counts per level including `not_analyzed`),
`counts` (findings by engine and by `engine:category`), `coverage` (packages total / analyzed /
not_analyzed, per-engine `ran / unavailable / not_run / not_applicable / error / percent`, exposure
availability), `statement` (headline), `statements` (coverage-aware: behavioral coverage below 100 %,
not-analyzed packages, "PyPI maintainer signals are limited by registry data availability." whenever PyPI
packages are present, unknown exposure), `disclaimer`, `interpretation`, `ecosystems` (per-ecosystem
sub-scores, distributions, coverage and statements), `methodology`, `overrides_used`, and `legacy`
(`{v1: {eco: RiskAggregator.analyze}, v2: {eco: compare_scoring_models}}`, byte-identical to the aggregate
stage output and to `legacy_scan`).

## Limitations

- **No ground truth.** Weights, boosts and thresholds are expert-set. The scores order packages for
  review; they are not calibrated probabilities. Phase 9 replays historical incidents (investigation mode
  with `baseline_version` and `as_of`) as a sanity check, not as a calibration set.
- **Coverage.** Behavioral and integrity cover only deep-scan targets (`SUPPLYGUARD_DEEP_SCAN_LIMIT`, the
  scan time budget). Most packages of a large lockfile are scored on metadata and name signals only. Their
  confidence is low and the project statement says so. Absence of findings is not evidence of safety.
- **Offline / unavailable engines** produce coverage gaps and lower confidence, never clean results.
- **PyPI** has no per-release uploader. Maintainer signals rely on PEP 740 attestations where they exist
  and on self-declared names (weak). Flat inputs (Pipfile.lock, requirements.txt without `# via`) have no
  exposure.
- **The time budget** (`SUPPLYGUARD_SCAN_BUDGET_SECONDS`, default 55 s) can cut behavioral analysis
  short. The scan is then `completed_partial`, and the skipped targets are coverage gaps.
