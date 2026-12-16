# Historical attack validation (Phase 9)

A reproducible, offline, retrospective harness that runs SupplyGuard's actual engines against documented
supply-chain incidents and benign controls, and records per pre-registered indicator whether it was detected
(TP), missed (FN) or could not be evaluated (unavailable). Design and interpretation:
`docs/upgrade/HISTORICAL_VALIDATION.md`.

## Safety rules

- **Never execute, install, build, import or `configure`/`make`/`npm`/`pip` any artifact.** The harness reads
  archives as bytes, in memory, with the Phase 2 safe readers (size, ratio, member and path limits; `.tar.xz`
  supported). `setup.py` is never run.
- **Never commit artifacts.** `artifacts/` is git-ignored. Only `artifacts.lock.json` (SHA-256, size, role, source
  description; never content) is committed.
- Malicious files are **user-supplied**. The tool never downloads a `malicious_version`; `fetch-registry` downloads
  benign versions only (controls, and case baselines whose manifest sets `registry_fetch_allowed`).
- Antivirus may quarantine malicious samples placed in `artifacts/` (and may delete them from a password-protected
  archive once extracted). Add an exclusion for `evaluation/historical/artifacts/` only if you understand the risk;
  the harness never needs the files to be executable. A quarantined file shows up as `missing` in `intake verify`.
- Runs are offline: `SUPPLYGUARD_OFFLINE=1` plus a socket guard that makes any connection attempt fail.
- Results contain at most 240-character sanitized snippets as evidence, never artifact content.

## Layout

```
cases/                       one manifest per incident (pre-registered indicators)
controls/                    benign upgrade pairs (npm, PyPI), chosen before running
PREREGISTRATION.json         SHA-256 of every manifest, frozen before the first run
artifacts.lock.json          hashes of every artifact (committed)
artifacts/                   GIT-IGNORED: user-supplied and registry-fetched files, cache/
adapters/                    experimental non-production adapters (autotools, release-vs-repo)
intake.py                    intake / verify / fetch-registry / snapshot-metadata / preregister
run_historical_validation.py the runner
results/                     timestamped JSON + Markdown + adjudication template CSV
adjudication.csv             (optional) YOUR labels for unexpected findings
test_harness.py              unit tests with synthetic artifacts only
```

## Workflow

Run from `SupplyGuard/` with the virtualenv active.

```powershell
# 1. once, with network access: benign files and live registry metadata
python -m evaluation.historical.intake fetch-registry
python -m evaluation.historical.intake snapshot-metadata

# 2. supply the historical artifacts you have (repeat per file)
python -m evaluation.historical.intake intake A_event_stream event-stream C:\samples\event-stream-3.3.6.tgz
python -m evaluation.historical.intake intake A_event_stream flatmap-stream C:\samples\flatmap-stream-0.1.1.tgz
python -m evaluation.historical.intake intake A_event_stream flatmap-stream C:\samples\flatmap-stream-0.1.0.tgz --role baseline
python -m evaluation.historical.intake intake C_xz_utils xz C:\samples\xz-5.6.1.tar.gz
python -m evaluation.historical.intake intake C_xz_utils xz C:\samples\xz-5.4.6.tar.gz --role baseline
python -m evaluation.historical.intake intake C_xz_utils xz C:\samples\xz-v5.6.1-git.tar.gz --role repository
python -m evaluation.historical.intake intake A_event_stream event-stream C:\samples\event-stream.packument.json --role metadata
python -m evaluation.historical.intake verify

# 3. offline run (network blocked)
python -m evaluation.historical.run_historical_validation
```

Roles: `malicious` (default), `baseline`, `repository` (git tag snapshot), `release_history` (XZ:
`[{"version", "date", "released_by"}]` written from the tag / announcement history), `metadata` (an archived npm
packument). Each role's destination is the path declared in the case manifest; a file whose name is already locked
with a different hash is refused.

After a run, review `results/adjudication_template_<timestamp>.csv`, fill the `label` column (for example
`true positive`, `false positive`, `missed pre-registration`) and save it as `adjudication.csv`; the next run
shows your labels. The tool never assigns labels.

## Where to look for artifacts (all UNVERIFIED)

None of these sources was checked to contain any specific artifact during this work; treat each as a place to look.

| Case | Candidate sources (unverified) |
|---|---|
| A event-stream 3.3.6, flatmap-stream 0.1.0 / 0.1.1 | Public malicious-package research datasets maintained by security vendors or academic groups (often password-protected archives); the npm registry for the still-published baseline event-stream 3.3.5 (fetched automatically). |
| B node-ipc 10.1.1, 9.2.2 | The same research datasets; the npm registry for 10.1.0 and 9.2.1 (fetched automatically). |
| C XZ Utils 5.6.1, 5.4.6, v5.6.1 git tag | Distribution snapshot mirrors that keep historical source packages; Software Heritage for the git tag; the project's own release history for `release_history.json`. |
| D ctx 0.2.6 and the ORIGINAL 2014 0.1.2 | Research datasets / PyPI mirrors that kept the removed project (the 2022 republished 0.1.2 is not a valid baseline). |
| E ultralytics 8.3.41 wheel / sdist, v8.3.41 git tag | Research datasets or PyPI mirrors (8.3.41 was deleted from PyPI); the project repository for the tag archive; PyPI for 8.3.40 (fetched automatically). |

Archived npm packuments (for the maintainer indicators of removed versions) may exist in registry-mirror archives;
never write one by hand from blog posts. A "documented-facts metadata fixture" is not part of this harness.

## Pre-registration

The manifests' expected indicators were written from public advisories before any run, and
`intake preregister` froze their SHA-256 in `PREREGISTRATION.json` (this folder is not a git repository, so there
is no commit hash). Every result records whether the manifests still match (`verified`) or were changed afterwards
(`modified`: results are then post-hoc). Engine thresholds and rules must not be tuned after seeing results; if a
rule is changed, re-run every case and control and report the change as post-hoc.
