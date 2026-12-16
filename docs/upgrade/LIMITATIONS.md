# SupplyGuard limitations (consolidated, Phase 10)

One honest list for the FYP report and the viva. Each engine document has the detail; this page collects it and
adds the system-wide limits found while testing, measuring and reviewing the upgraded system. Performance numbers
are in `PERFORMANCE.md`, the threat model and residual risks in `SECURITY_REVIEW.md`.

## What SupplyGuard is and is not

- It produces **heuristic suspicion indicators** to decide what to review first. The unified score is **not a CVSS
  score, not a vulnerability rating and not proof of maliciousness**. Weights and thresholds are expert-set, not
  learned or calibrated: no labelled ground truth of malicious package versions exists in this project.
- **Absence of findings is not evidence of safety.** Packages that only some engines analyzed are reported with
  lower confidence and named coverage gaps; packages no engine analyzed (or that only the name check looked at, without a signal) are `not_analyzed`,
  never "low".
- It is a **static** analyzer. It never installs, builds, imports or runs package code, so behaviour that appears
  only at run time (downloaded second stages, encrypted payloads, environment-dependent triggers) is invisible.

## Inputs and ecosystems

- **npm:** `package-lock.json` lockfileVersion 3 only (npm 7+). Older lockfiles, `yarn.lock` and `pnpm-lock.yaml` are
  rejected.
- **PyPI:** `uv.lock`, `poetry.lock`, `Pipfile.lock`, `requirements*.txt`, plus `pyproject.toml` / `Pipfile` for
  direct dependencies.
  - Only `==` pins in requirements files are analyzed; ranges, URLs, VCS and editable requirements are recorded,
    never followed.
  - **Flat inputs have no dependency graph:** `Pipfile.lock` and `requirements.txt` without pip-compile `# via`
    comments get no exposure, impact paths or blast radius. Their unified confidence is lower accordingly.
  - Without a manifest, poetry / Pipfile direct dependencies are "unknown", never guessed.
  - Environment markers are kept as text and never evaluated: the graph is the union over platforms.
- **PyPI applicability matrix:** PyPI does not publish a release's uploader or owner history, so maintainer signals
  S1–S4 rely on PEP 740 attestations (when present) and weak self-declared names; many are "unavailable" for PyPI,
  lowering confidence. Weights are not raised to compensate.
- Private registries, mirrors, authenticated registries and mandatory proxies are not supported.

## Per engine

### Dependency graph, Blast Radius, reverse impact, exposure
- Structural reachability only: it shows who **could** be affected, never that code executes or is exploitable.
- Peer and optional dependencies are edges like any other (with an `edge_type`); unresolved dependencies create no
  edge and are counted.
- Exposure uses reverse impact, entry points and scope; it is unavailable for flat Python inputs.

### Typosquat (AI-assisted)
- Only the top 5,000 names per ecosystem are reference targets; typosquats of less popular packages are missed.
- Context uses present-day popularity, so it cannot be used for `as_of` evaluation.
- Combosquat affix list and family conventions are curated judgement calls (3 npm false positives on the dev set);
  combosquats using other words are not caught. Unicode homoglyphs are not covered.
- The held-out evaluation is small, npm-only and does not test the newer pathways (see `TYPOSQUAT_ENGINE.md` §8).

### Package acquisition and integrity
- Deep analysis covers only the selected targets (`SUPPLYGUARD_DEEP_SCAN_LIMIT`, default 50) within the time budget;
  in large lockfiles most packages are scored on metadata and name signals only.
- PyPI hash checks assume the lockfile lists every file hash of a version.
- Baselines are chosen by publish time; for packages maintaining several major lines the baseline can be a backport.
- The npm download-count API is rate limited; names it does not answer get the popularity signal "unavailable"
  (20 of 77 in the demo seed).
- Large lockfiles: registry metadata is fetched for at most 500 names, and since Phase 10 the metadata stage stops
  after 25 s so that deep-scan sources still get time. On the 928-package benchmark (W4) that meant metadata for
  355 of 500 names and no download counts; packages without metadata have maintainer signals "unavailable".
- PyPI PEP 740 provenance is read for at most 3 files per version (sdist, pure wheel, then other wheels); a publisher
  change visible only on an unchecked platform wheel is not seen.

### Behavioral code analysis (Engine 1)
- No data flow across files; within a file a combination means co-occurrence, not proven flow.
- Blind to computed module names, `obj[computed]()` calls, eval'd strings, reflection, code downloaded at run time.
- Bundled code attributes inner dependencies' behaviour to the bundle file.
- Python 2 code falls back to regexes; C extensions are not analyzed; only the preferred wheel plus sdist build files
  are analyzed.
- Heuristic thresholds (entropy, minification) were tuned on a small set of packages; declared-purpose matching uses
  attacker-controlled metadata.
- A timed-out package (90 s in scans) is reported, not analyzed.

### Maintainer trust (Engine 2)
- Registry metadata cannot distinguish a hostile account takeover from a legitimate handover; it flags for review.
- No audit logs (2FA, tokens, ownership transfers) are visible on npm or PyPI.
- Post-disclosure signals (unpublished, deprecated, yanked) are reported but never scored.
- `as_of` reconstructs history from publish times only; later metadata edits cannot be undone.

### Unified risk
- No ground truth, no calibration; scores order packages for review.
- Behavioral and integrity cover deep-scan targets only; the scan budget (55 s) can cut behavioral analysis short
  (`completed_partial`).

## Evaluation scope

- **Historical validation (Phase 9)** ran the real engines offline on six documented incidents and 28 benign
  upgrades. No malicious artifacts were supplied, so every behavioral, integrity and adapter indicator was
  *unavailable*: detection on real incidents is **unmeasured**. The registries no longer list the malicious versions,
  so maintainer indicators were also unavailable. The measurable part is the false-positive rate on benign upgrades:
  npm 2 of 16 packages at level ≥ medium (axios 1.7.2, dotenv 16.3.1), PyPI 0 of 12
  (`evaluation/historical/results/historical_20261029_193847.json`).
- Every incident was chosen after disclosure (hindsight bias); the XZ adapter is experimental.
- Typosquat metrics come from small curated datasets (`evaluation/results/`), not from a field study.

## System-wide

- **Single user, local:** no authentication; the API binds to 127.0.0.1. The rate limit is in memory per process.
- **Single process:** the job runner and the rate limiter do not scale across processes or machines; jobs left
  running by a crashed process are marked failed on restart, not resumed.
- **Performance:** see `PERFORMANCE.md` for which workloads meet the 60 s target on the development machine and which
  do not. Results depend on network latency and registry rate limits for online scans.
- **Offline demo data ages:** the committed demo cache shows the registries as they were on the seed date.
- **Windows specifics:** behavioral analysis uses a spawn process pool; scripts that import `backend.main` at module
  level make each worker load the typosquat model and can push packages past the timeout. The tree-sitter
  cancellation hook is unusable on Windows, so a pathological file costs the full per-package timeout.
- **Model availability:** the typosquat model must be downloaded once; without it `/api/v1/scan` returns 503 and
  `/api/v2` reports the typosquat engine unavailable.
