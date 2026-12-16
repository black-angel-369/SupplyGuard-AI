# Historical attack validation (Phase 9)

Code: `evaluation/historical/` (README there for the workflow and safety rules). Results:
`evaluation/historical/results/historical_<timestamp>.{json,md}` and
`docs/final_fyp/evidence/historical_validation_<timestamp>.md`.

## Purpose and what it does not claim

The harness runs SupplyGuard's production engines on documented incidents and on benign upgrades, and records
per **pre-registered indicator** whether it was detected (TP), missed (FN) or could not be evaluated
(unavailable), plus false-positive candidates on the controls.

- **Retrospective** (artifact available): engines run on the artifacts as they existed, with today's registry
  metadata.
- **Simulated pre-disclosure** (as_of metadata): the same artifacts, with maintainer history cut at the
  manifest's `as_of` date (the day before disclosure). This is a simulation; it is **never** a claim of genuine
  pre-disclosure detection.
- Hindsight bias: every case was chosen after disclosure and its indicators were written from the published
  analysis.

## Pipeline

1. `PREREGISTRATION.json` is checked against the manifests (`verified` / `modified`), and every artifact against
   `artifacts.lock.json`. A hash mismatch stops the run.
2. Each case runs through the **orchestrator's investigation path in-process**: `parse_investigation_request` →
   `ScanOrchestrator` with `investigation_registry()` (typosquat, metadata, maintainer, sources, behavioral,
   unified). `LocalArtifactAcquisition` is the real `AcquisitionService` in offline mode. It overrides only:
   - `_side`: the artifacts of a version come from hash-verified local files, read with the production reader plan;
   - `get_history`: an optional user-supplied archived npm packument, normalized by the production
     `normalize_packument`.

   Metadata, downloads and PyPI per-version data come from the harness cache filled by `snapshot-metadata`.
3. Experimental adapters (not part of the scan pipeline):
   - `adapters/autotools_release_adapter.py` (XZ): release vs git-tag divergence with `m4/` and build scripts
     highlighted; build-script constructs (`eval` of computed strings, `tr` substitution chains, `head`/`tail -c`
     into decompressors, test-fixture extraction, `sed`/`awk`-assembled fragments); new high-entropy binary test
     files; a new-releaser signal from a user-supplied release history.
   - `adapters/release_vs_repo.py` (ultralytics): the `.py` files of each wheel / sdist vs the git tag snapshot.

   Every adapter result is labelled "experimental adapter, non-npm, retrospective" (or "experimental adapter,
   retrospective" for PyPI).
4. Scoring (`scoring.py`): see the next section.
5. The network is blocked (socket guard) for the whole run, and offline mode is forced.

## Scoring

Indicators match on engine + category (+ rule ids, file glob and `introduced` when given) for the malicious
package version. Maintainer indicators also accept an observed signal of that name.

| Outcome | Meaning |
|---|---|
| TP | A matching finding or signal. |
| FN | Inputs available, no match. |
| unavailable | A named input is missing: artifact, baseline, metadata (e.g. `installed_not_in_registry`), repository snapshot, release history or engine status. |
| absent_ok / observed | For indicators pre-registered as *absent* (e.g. "S1 must not fire for an insider release"). |

Unmatched findings on case packages are listed as **unexpected** for manual adjudication. A person writes the
labels in `adjudication.csv`; the tool never assigns them. Pre-existing behavioral findings (`introduced: false`)
are context and are not listed.

For controls, a package at unified level ≥ medium is a package-level FP candidate. A finding with severity ≥
medium that is active (not pre-existing behavior) is a finding-level FP candidate. Rates are reported per
ecosystem.

## Cases (versions verified 2026-10-29)

| Case | Malicious vs baseline | Source of the version facts |
|---|---|---|
| A event-stream / flatmap-stream (npm) | 3.3.6 vs 3.3.5; flatmap-stream 0.1.1 vs 0.1.0 | GHSA-mh6f-8j2x-4483 (OSV), issue dominictarr/event-stream#116 (flatmap-stream 0.1.1 named; 0.1.0's status not stated) |
| B node-ipc protestware (npm) | 10.1.1 vs 10.1.0 | GHSA-97m3-w2cp-4xx6 / CVE-2022-23812 (affected 10.1.1, 10.1.2; fixed 10.1.3) |
| B2 node-ipc peacenotwar (npm) | 9.2.2 vs 9.2.1 | GHSA-8gr3-2gjw-jj7g (affected exactly 9.2.2); 9.2.1 listed in the registry |
| C XZ Utils (non-npm, experimental) | 5.6.1 vs 5.4.6 (+ v5.6.1 git tag) | CVE-2024-3094 / GHSA-rxwq-x6h5-x525 (affected 5.6.0, 5.6.1) |
| D ctx (PyPI) | 0.2.6 vs original 0.1.2 | PYSEC-2022-199 (11 affected versions incl. 0.2.6) |
| E ultralytics (PyPI) | 8.3.41 vs 8.3.40 (+ v8.3.41 git tag) | PYSEC-2024-154 (range 8.3.41 to before 8.3.47; Snyk / Socket name 8.3.41, .42, .45, .46 as malicious) |

`torchtriton` (optional case F) was not included: no artifact was available.

Registry reality, captured on 2026-10-29 by `snapshot-metadata`:
- No longer listed: event-stream 3.3.6, node-ipc 10.1.1 and 9.2.2, ultralytics 8.3.41, either flatmap-stream
  version (the packument exists without them), and the whole `ctx` project (not found).
- Still listed: every chosen baseline and every control version.

## Supplied malicious artifacts

| Case | Artifact | Source and verification |
|---|---|---|
| E ultralytics 8.3.41 | `ultralytics-8.3.41-py3-none-any.whl` (sha256 `6ea43f39…f96fa`, in `artifacts.lock.json`) | Added 2026-11-07. The DataDog *malicious-software-packages-dataset* (Apache-2.0) stores the unpacked wheel, not the original file. The wheel was rebuilt in memory from those files; all 237 files matched the sha256 in the wheel's own `dist-info/RECORD`. The file contents are therefore identical to the release; the zip container is new, so its hash differs from the deleted PyPI wheel. Nothing was extracted to disk or executed. |

Not available in that dataset (checked 2026-11-07): event-stream 3.3.6, flatmap-stream 0.1.1, node-ipc 10.1.1 / 9.2.2,
ctx 0.2.6. The ultralytics `v8.3.41` git tag no longer exists on GitHub, so E-R1 (release vs repository) stays
unavailable; no commit was substituted for it.

First result (`historical_20261106_210845`): **E-B1 TP**. The behavioral engine reported the introduced
`subprocess.Popen` in `ultralytics/utils/downloads.py:292` (OSV cites line 284 of the same file) and an
introduced `os.chmod` at line 283 (unexpected finding, awaiting adjudication). Package level medium, priority
48.48, confidence 0.65. E-M1 unavailable (version removed from PyPI), as expected.

## Controls

28 benign upgrade pairs, chosen before the first run with written rationale (`controls/*.json`):

- **npm (16):** lodash, express, axios, chalk (a major ESM rewrite), debug, cross-spawn, node-fetch, rimraf,
  dotenv, semver, uuid, ws, esbuild (a legitimate postinstall), commander, glob, minimist.
- **PyPI (12):** requests, urllib3, setuptools, psutil, Django, pytest-cov (reported to ship a `.pth`), certifi,
  idna, packaging, python-dateutil, charset-normalizer, click.

Artifacts are fetched through the production adapters with registry integrity verification.

## Known limitations

- **No malicious artifacts:** malicious artifacts must be supplied by the user. Without them every behavioral,
  integrity and adapter indicator is *unavailable*, never detected or missed.
- **Removed versions:** the live registry no longer lists the malicious versions, so maintainer indicators are
  unavailable unless an archived packument is supplied. Metadata is never reconstructed from write-ups.
- **Insider and pipeline attacks:** node-ipc was an insider release, and ultralytics came out of the project's
  own compromised CI. Publisher signals are expected to miss both, and the manifests pre-register those
  expected FNs.
- **Targeted payloads:** the event-stream payload was encrypted and targeted. Static analysis can at best show a
  generic decode-and-execute pattern.
- **Experimental adapter:** the XZ adapter's patterns were chosen knowing the published analysis.
- **Unanalyzed packages:** until 2026-11-07 a package with only the typosquat engine having run (no signal) was
  "low" with confidence ~0.13. Since then it is `not_analyzed` (`UNIFIED_RISK_MODEL.md`). This is a post-hoc
  reporting change made after seeing results; it changes levels, not detection, and results files from before
  that date show the old levels.
- **Artifact choice:** the PyPI adapter's artifact choice is the production policy. For psutil it picked the sdist
  and a `cp27` macOS wheel.
