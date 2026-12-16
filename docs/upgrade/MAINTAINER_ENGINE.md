# SupplyGuard — Engine 2: Maintainer Trust and Publishing Analysis (Phase 4)

Engine 2 assesses who published a package version and how. Everything comes from **observable registry metadata** that Phase 2 has already fetched:
- npm: the packument and weekly downloads;
- PyPI: the project, Simple and per-version JSON, PEP 740 attestations and pypistats.

From that metadata it detects:
- changes of publisher or maintainers;
- unusual release cadence;
- provenance loss and repository changes;
- new install hooks and new dependencies.

It produces an explainable maintainer risk score with evidence, a confidence value and an explicit signal-availability matrix.

**It never invents history.** If the metadata cannot establish something, the signal is `unavailable` or `uncertain`, and that lowers confidence instead of counting as "safe". Registry metadata cannot prove an account takeover: every signal is a reason to review, not proof of compromise.

Code: `ml_engines/maintainer/` (package-style imports). Stage: `backend/services/maintainer_stage.py`. No new third-party dependency; it uses the stdlib, `packaging` and the Phase 2 services.

---

## 1. Modules

| Module | Responsibility |
|---|---|
| `history_view.py` | `build_view(history, installed_version, as_of, downloads)`: ordered versions, installed and previous record (`select_baseline`), publisher sequence, maintainer sets, release timestamps, data quality; `clean()` for untrusted strings; `get_package_age_days(history, at)` for Phase 5 |
| `signals.py` | S1–S13 as pure functions returning `SignalResult(id, name, status, strength, evidence, explanation, post_disclosure, weak, label)`; the per-ecosystem `APPLICABILITY` matrix |
| `trust_scorer.py` | noisy-OR scoring, groups, combinations, level cap, confidence |
| `maintainer_weights.npm.json`, `maintainer_weights.pypi.json` | weights, combinations, levels, thresholds (same keys) |
| `maintainer_engine.py` | `MaintainerEngine.analyze / analyze_many`, `MaintainerResult`, findings, timeline, cache |
| `cli.py` | investigator CLI |
| `testing_histories.py` | fixture loader (compact hand-built specs and exported real packuments) |

**Phase 2 changes:**
- PyPI per-version JSON and project JSON now keep **self-declared names**: `info.author`, `info.maintainer` and the display names of `author_email` / `maintainer_email`. Addresses are dropped before anything is stored.
- These names land in the new `VersionRecord.self_declared` field.
- `AcquisitionService` gained `enrich_versions()` (per-version detail for the installed and baseline version of every PyPI package) and `prime_histories()` (lets the split stages share histories).
- `select_deep_scan_targets(..., maintainer_flagged=...)` adds the selection tier `maintainer_flagged`.

---

## 2. History view

- **Ordering:** `ordered` is every version with a publish time, sorted by time (ties by version string).
  - Versions **without a valid timestamp** are kept in the version map but excluded from ordering and cadence statistics.
  - They are counted in `data_quality.versions_without_timestamp`.
- **Previous version:** `select_baseline` (Phase 2, `previous_published`) on the possibly filtered history.
- **`as_of` mode** (retrospective evaluation, Phase 9):
  - Versions published after `as_of` are dropped, as are versions without a timestamp, which cannot be placed.
  - `modified`, `current_maintainers` and PyPI current ownership roles are dropped, because they describe today.
  - Weekly downloads are dropped (present day only).
  - S12 (post-disclosure) becomes unavailable.
  - An installed version published after `as_of` gives the status `installed_after_as_of`.
- All datetimes are UTC-aware.
- **Untrusted strings:** usernames, scripts, URLs and dependency names are untrusted. `clean()` does the following:
  - strips C0/C1 control characters and bidi controls (U+202A–E, U+2066–9, U+200E/F);
  - replaces anything e-mail-shaped;
  - truncates.
  - Nothing is ever interpreted as HTML.

---

## 3. Signals and applicability

Status values: `observed`, `not_observed`, `unavailable` (the metadata cannot establish it), `uncertain` (data is partially missing or malformed). Strength is 0–1 and only non-zero when observed.

| Id | npm (name: source) | PyPI (name: source) |
|---|---|---|
| S1 | `new_publisher_on_installed`: `versions[v]._npmUser.name` of the installed version never published an earlier version. Strength 1.0, or 0.7 if they were already listed as a maintainer of the previous version. Evidence: publisher, first-seen date and version, earlier publishers with counts. Unavailable without `_npmUser` on the installed version or on all earlier versions, or for a first release | `trusted_publisher_identity_changed`: the PEP 740 attestation publisher identity (kind + repository + workflow) of the previous vs installed version differs (strong). **Without attestations on both: unavailable, "not exposed by PyPI public APIs"** (PyPI does not publish the uploader) |
| S2 | `maintainer_set_changed`: per-version `maintainers` snapshot, added/removed usernames. Strength 1.0 if fully replaced, 0.7 with removals, 0.5 for additions only. Uncertain if a snapshot is missing. The explanation notes that snapshots only approximate the transfer time | `self_declared_maintainers_changed`: self-declared author/maintainer **names** per version, labelled "self-declared metadata (weak)" and capped at 0.3. Account ownership history is not exposed |
| S3 | `sole_maintainer_new`: exactly one maintainer, not in the previous set. Composite of S1/S2; scored once with them (identity group) | `sole_declared_maintainer_new`: from S2, weak cap |
| S4 | `dormancy_then_release`: gap ≥ `dormancy_days` (365). Strength = 0.5 + 0.5·ln(gap/365)/ln 4, capped at 1. Boosted with S1 via a combination | same, from upload times |
| S5 | `release_burst`: ≥ 4 releases in a 24 h window containing the installed version, compared with the package's **own** history: robust z = (median interval − burst interval) / (1.4826·MAD) ≥ 3.5. With fewer than 4 historical intervals it is observed at 0.4 ("too little history") | same |
| S6 | `version_jump_anomaly`: reports the SemVer jump type only. Anomalous: skipped majors (Δmajor ≥ 2), a major bump after dormancy (S4), a patch that adds an install script (S8) | PEP 440: epochs, post/dev/pre releases; an epoch change is anomalous |
| S7 | `repository_changed`: normalized repository URL. Host/owner changed = 1.0, repo name only = 0.6, removed = 0.6; added = not observed | `project_urls` / `home_page` of the two versions (uncertain if per-version data was not fetched) |
| S8 | `install_script_added`: previous version without preinstall/install/postinstall, installed with one. Evidence: script names and truncated commands | `install_hook_added`: the installed release is **sdist-only** while the previous one shipped wheels (metadata-only; Phase 7 corroborates with Phase 3 setup.py / `.pth` findings) |
| S9 | `provenance_lost`: any of the last 3 earlier versions has `dist.attestations` and the installed one does not. **Unavailable if no version ever had provenance; never penalized** | PEP 740 provenance, same rule; unavailable if the project never had it or PyPI did not report it |
| S10 | `young_package`: package created < 30 days before the installed publish time | creation = earliest upload |
| S11 | `low_adoption_context`: < 1,000 weekly downloads (strength 0.3, context only). Unavailable in `as_of` mode | pypistats `last_week` |
| S12 | `deprecated_or_unpublished`: installed version deprecated, unpublished (in `time` but not in `versions`) or tombstoned. **Post-disclosure signal**: reported separately, never scored, unavailable in `as_of` mode | `yanked_or_missing`: all files yanked = **"maintainer-yanked"** (a maintainer action, not a security removal); release missing = `installed_not_in_registry` (post-disclosure) |
| S13 | `dependency_added_on_patch`: runtime dependencies added since the previous version (strength 1.0 on a patch, 0.6 otherwise). Evidence: names and ranges. The event-stream pattern when combined with S1 | `requires_dist` comparison |

Every observed signal carries evidence a reviewer can check against the registry: field paths such as `versions['3.3.5']._npmUser.name`, versions, dates and usernames. A bug inside one signal makes it `uncertain`; it never aborts the scan.

---

## 4. Scoring

```
risk  = 1 − Π (1 − weight_i × strength_i)      observed, scored signals (S12 excluded)
        identity group S1/S2/S3: only the strongest member counts
risk += (1 − risk) × min(Σ combination boosts, max_combination_boost = 0.6)
maintainer_risk = round(100 × risk, 1)    trust_score = round(100 × (1 − risk), 1)
level: low < 20 ≤ medium < 45 ≤ high < 75 ≤ critical
```

- **Single-signal cap:** without a combination, a single scored signal can never be above `medium`. `level_capped` records when the cap applied.
- **Post-disclosure signals** (S12) are listed in `post_disclosure` and never change the score.
- **Confidence:** `(Σ weight of observed + not_observed + ½ × Σ weight of uncertain) / Σ weight` × max(0.5, 1 − 0.1 × data-quality issues).
  - Data-quality issues: versions without a timestamp, an installed version without one, a missing creation time.
  - **Unavailable signals count as missing coverage, never as safe.**

### 5. Weights and their rationale

`maintainer_weights.npm.json` and `maintainer_weights.pypi.json` have the same keys and values. **PyPI weights are not raised to make up for signals PyPI does not expose; lower confidence is the honest outcome.**

| Signal | Weight | Rationale |
|---|---|---|
| S1 | 0.40 | The strongest single indicator in known takeovers (event-stream, many npm account hijacks): code from someone who never released the package before. Most handovers are legitimate, so a single S1 stays `medium` |
| S2 | 0.25 | Maintainer lists change often for legitimate reasons, and npm snapshots only approximate the timing |
| S3 | 0.35 | A full replacement by one new person is a classic transfer; grouped with S1/S2, so it never adds on top of them |
| S4 | 0.30 | Abandoned packages are the usual takeover targets; dormancy alone is common and benign |
| S5 | 0.25 | Bursts appear in incidents (rapid malicious re-publishes, protestware), but also in CI mistakes. Compared with the package's own cadence |
| S6 | 0.15 | Version jumps are weak evidence on their own; mainly context for S4/S8 |
| S7 | 0.30 | Pointing the package at a different repository breaks the link between the reviewed source and the published code |
| S8 | 0.35 | Install scripts run code at install time; adding one is the most common npm malware vehicle |
| S9 | 0.35 | Losing provenance means the release no longer comes from the usual CI; only computed when the package used provenance |
| S10 | 0.20 | Most malicious packages are new, but so are most new packages |
| S11 | 0.05 | Context only: low adoption means fewer eyes, not risk |
| S13 | 0.25 | A new dependency is a payload vehicle (flatmap-stream); common in normal development |

**Combinations** (each records `combination` evidence and a finding):

| Combination | Boost | Why |
|---|---|---|
| S1 + S4 `new_publisher_after_dormancy` | 0.2 | An ownership transfer of an abandoned package. This is the **precursor** pattern (event-stream 3.3.5 itself was benign; the payload came in 3.3.6), so the boost is moderate |
| S1 + S13 `new_publisher_adds_dependency` | 0.35 | New publisher plus a payload vehicle (event-stream 3.3.6 / flatmap-stream) |
| S1 + S8 `new_publisher_adds_install_script` | 0.4 | New publisher plus install-time code execution |
| S9 + S1 `provenance_lost_new_publisher` | 0.35 | The usual CI stopped publishing at the same time as the publisher changed |

**Calibration note.** The S1 + S4 boost was first 0.35, with critical at 70. On `dependency_test`, the legitimate 2024 handover of many jshttp / pillarjs packages to the new express maintainers then produced 5 `critical` results. Reserving `critical` for a new publisher **plus** a payload vehicle (boost 0.2 for S1 + S4, critical at 75) moved those to `high`, which reflects what the metadata can actually show (§9).

---

## 6. Result (`MaintainerResult`)

| Field | Meaning |
|---|---|
| `status` | `analyzed`, `metadata_unavailable` (confidence 0), `installed_not_in_registry`, `installed_after_as_of` |
| `maintainer_risk`, `trust_score`, `level`, `confidence`, `level_capped` | §4 |
| `signals` | all 13, with status, strength, evidence, explanation (the availability matrix) |
| `applicability` | how each signal is computed for the ecosystem, or why it is not exposed |
| `combinations`, `contributions` | fired combinations; per-signal weight × strength and whether it counted |
| `post_disclosure` | S12 when observed (never scored) |
| `findings` | `Finding` (engine `maintainer`) for observed signals with strength ≥ 0.2, plus one per combination |
| `publishers_summary` | username → versions, first and last publish date; versions without a publisher |
| `release_timeline` | up to 50 most recent `{version, published_at, publisher, maintainers_count, has_install_scripts, has_provenance, deprecated}` |
| `context` | present-day context: downloads, current maintainers / PyPI roles ("not used for change detection") |
| `data_quality`, `limitations`, `analyzer_version`, `history_revision` | |

**No e-mail addresses.** Phase 2 drops them at parse time, PyPI declared names are extracted without addresses, and `clean()` replaces anything e-mail-shaped. Tests assert that no address-like string appears in any result, API response or fixture output.

**Cache.** Results are stored in the Phase 2 analysis table.
- The key is `maintainer@<ANALYZER_VERSION>:<ecosystem>:<name>@<version>|<history revision>|<as_of>|<downloads>`.
- `PackageHistory` does not carry the HTTP ETag, so the history revision is a sha256 of the normalized history. It changes whenever the packument / project data changes, which is at least as strict as an ETag.

---

## 7. Orchestrator integration

The Phase 2 stage was split so that maintainer results can steer deep-scan selection:

```
... blast → typosquat → package_metadata → maintainer → package_acquisition → behavioral → aggregate → serialize
```

- **`package_metadata`** fetches:
  - metadata for all unique names (≤ 500);
  - per-version detail for the installed and baseline version of every **PyPI** package (requires_dist, project URLs, self-declared names, PEP 740 publishers);
  - weekly downloads for **every** name, with their own 15 s sub-budget.
- **`maintainer`** analyzes **every** (name, version) with requested metadata, not just the deep-scan targets. It is cheap: about 0.2–0.4 s for 80 packages.
  - Packages rated `medium` or above are passed to selection.
- **`package_acquisition`** does selection (tiers: typosquat, **maintainer_flagged**, install script, direct, reverse impact, forward reach, rest) and sources.
  - Its coverage has the same shape as in Phase 2, and the request statistics of both stages are added up.
  - Both stages share the 40 s budget.
  - If `package_metadata` is unavailable, `package_acquisition` reports the same detail.
- **Result:**
  - `engines.maintainer = {status (completed / offline / unavailable / skipped), ecosystems, detail, coverage}`.
  - The coverage has `packages_total, requested, analyzed, metadata_unavailable (+ by reason), installed_not_in_registry, unversioned, not_requested, cached, errors, duration_seconds, levels, average_confidence, signals {S1..S13: {status: count}}, flagged_for_deep_scan, findings, packages[]`.
  - Maintainer findings are in the top-level `findings`.
  - `schema_version` is `2.0-phase4`. Pydantic models: `MaintainerCoverage`, `MaintainerPackageResult`, `MaintainerSignal`, `MaintainerCombination`.
- **Health:** `maintainer` reports `ready`, `offline` (cache only), or `unavailable` (no cache).
- `/api/v1/scan` is unchanged.

**CLI:**

```powershell
python -m ml_engines.maintainer.cli event-stream --version 3.3.5
python -m ml_engines.maintainer.cli event-stream --version 3.3.5 --as-of 2018-09-10
python -m ml_engines.maintainer.cli requests --ecosystem pypi --json
python -m ml_engines.maintainer.cli lodash --offline
```

---

## 8. Measured results

### Fixtures (all pass)

Hand-built specs in `ml_engines/maintainer/tests/fixtures/` go through the real Phase 2 `normalize_packument`.

| Scenario | Result |
|---|---|
| (a) stable, one publisher, monthly | low, risk 0, confidence 0.89 (S9 unavailable: never had provenance) |
| (b) new publisher after ~2.5 years, adds a dependency | S1, S2, S3, S4, S13; two combinations; **critical** (84.8) |
| (c) maintainer list changes, long-standing publisher | S2 only; low (17.5); cap respected |
| (d) 6 patches in 2.5 h, median interval 40 days | S5; medium (single signal) |
| (e) provenance on the last 3, not on the installed one | S9; medium |
| (f) provenance never present | S9 unavailable, risk 0 |
| (g) installed version unpublished | `installed_not_in_registry`, S12 post-disclosure, not scored; unavailable in `as_of` |
| (h) `as_of` | later versions dropped; current maintainers, downloads and S12 unavailable |
| (i) no `_npmUser` | S1 unavailable; confidence 0.67 |
| (j) malformed timestamps | 2 versions excluded, confidence 0.59, no exception |
| (k) cache | an identical result on a hit; the key changes with the history revision, `as_of`, downloads and `ANALYZER_VERSION` |
| new publisher + postinstall + repository move | S1, S7, S8, S6; critical |
| PyPI Trusted Publisher change + new dependency | S1 (attestations), S13; high |
| PyPI attestations lost / 3-year dormancy / sdist-only / yanked / deleted | S9 / S4 + weak S2 / S8 / "maintainer-yanked" / `installed_not_in_registry` |
| real **event-stream** (exported packument) 3.3.5 | S1 (right9ctrl), S2, S4 → `new_publisher_after_dormancy`, **high** (63.1), also in `as_of` 2018-09-10 |

### Live registries (`tests/test_maintainer_network.py`, 2026-10-28)

| Package | Baseline | Level | Risk | Confidence | Observed |
|---|---|---|---|---|---|
| express 5.3.0 | 4.22.3 | low | 15.0 | 1.0 | S13 (0.6). **False positive:** the publish-time baseline is the 4.x line's 4.22.3 (a backport published after 5.2), so 5.x dependencies look "added" |
| lodash 4.18.1 | 4.18.0 | low | 0.0 | 0.89 | — (S9 unavailable) |
| chalk 6.0.1 | 6.0.0 | low | 0.0 | 0.89 | — (S9 unavailable) |
| event-stream 3.3.5 | 3.3.4 | high | 63.1 | 0.89 | S1, S2, S4 + combination |
| requests 2.34.2 (PyPI) | 2.34.1 | low | 0.0 | 0.90 | — (attested; Trusted Publisher unchanged) |
| flask 3.1.3 (PyPI) | 3.1.2 | low | 0.0 | 1.0 | — (attested; Trusted Publisher unchanged) |

**Typical PyPI confidence:**
- About 0.9–1.0 for projects that publish with PEP 740 attestations, because S1 and S9 can be computed.
- About 0.5–0.8 for projects without attestations or self-declared metadata, because S1, S2, S3 and S9 are unavailable. Most PyPI projects today fall here.

### `dependency_test` v2 scan

An online `/api/v2` scan of `dependency_test/package-lock.json` (Windows 11, fresh cache, 2026-10-28) after the calibration in §5:

| | Cold | Warm |
|---|---|---|
| Whole scan | 17.4 s | 2.5 s |
| Maintainer stage | 0.33 s | 0.16 s (80/80 cached) |
| Coverage | 80 package versions (77 names): 80 analyzed, 0 metadata unavailable | same |
| Downloads | 77/77 | 77/77 |
| Levels | 59 low, 11 medium, **10 high**, 0 critical | same |
| Average confidence | 0.90 | 0.90 |
| Flagged for deep scan | 21 | 21 |
| Findings | 68 | 68 |

- No address-like string appears in the result.
- `legacy_scan` equals the `/api/v1/scan` response.

Signals observed, out of 80:

| Signal | Observed | Unavailable |
|---|---|---|
| S1 | 9 | 1 |
| S2 | 10 | — |
| S4 | 22 | — |
| S5 | 1 | — |
| S6 | 3 | — |
| S7 | 1 | — |
| S9 | — | 65 |
| S10 | 9 | — |
| S13 | 5 | — |

Most packages never used provenance, which is why S9 is unavailable for 65.

**The 10 `high` results are, as far as the metadata can tell, legitimate maintainer handovers.** This is a benign project, so they are false positives in the sense of "not malicious", and they are reported honestly:
- encodeurl 2.0.0, accepts 2.0.0, range-parser 1.3.0, statuses 2.0.2, http-errors 2.0.1, router 2.2.0, wrappy 1.0.2 and type-is 2.1.0 were released by publishers who had never released those packages, after years of dormancy. This is the 2024 transfer of jshttp / pillarjs packages to the new express maintainers, and npm's own `isaacs/wrappy` move.
- ms 2.1.3: maintainer change, dormancy and a repository move (vercel/ms).
- negotiator 1.1.0: the maintainer set changed, it was dormant, and dependencies were added.

They were all correctly sent to deep scanning, and Phase 3 found no medium-or-higher behavioral finding in this project. Phase 7 is where the two engines' evidence is combined.

Before the calibration the same scan gave 5 `critical` and 5 `high` results.

---

## 9. Limitations

- **npm metadata cannot prove an account takeover.**
  - A new publisher after dormancy is exactly what a legitimate handover looks like (the express ecosystem in 2024) and what a hostile one looks like (event-stream in 2018).
  - Engine 2 flags such packages for review and for deep scanning; Phase 3 / Phase 7 must judge the code.
- **Per-version maintainer lists are snapshots** taken at publish time. They do not show when access was granted or removed.
- **No audit logs.** npm and PyPI do not publish ownership-transfer or login events; 2FA status and token use are not visible.
- **PyPI:**
  - The uploader of a release and the history of owners are not published. Publisher signals need PEP 740 attestations, and self-declared names are weak free text.
  - Current ownership roles describe today only and are shown as context.
- **Downloads are present-day only** (excluded in `as_of` mode). Download counts were fetched for all names within a 15 s sub-budget; names it did not reach get S11 unavailable.
- **Baselines:** publish-time ordering can choose a backport from another major line as the previous version (express 5.3.0 vs 4.22.3), which inflates S13/S6.
- **Post-disclosure signals** (unpublished, deprecated, yanked) are not knowable before disclosure and are never scored. A yank's time is unknown, so it is unavailable in `as_of` mode.
- **`as_of` fidelity:** registries do not keep historical snapshots of per-version metadata that was edited later, such as deprecation messages. `as_of` reconstructs history from publish times only.
