# Test fixtures (real backend output)

Generated on 2026-10-29 by running the real SupplyGuard backend (Phases 1-7) through `/api/v2` with registry access:

- `mixedResult.json` — `dependency_test/package-lock.json` + `ml_engines/python_deps/fixtures/uv.lock` (npm + PyPI, both with a dependency graph).
- `investigationResult.json` — investigation mode: npm `event-stream@3.3.6` (baseline 3.3.5), npm `crossenv@6.1.1`, PyPI `reqeusts@2.32.3`.
- `flatResult.json` — `ml_engines/python_deps/fixtures/Pipfile.lock` alone (no dependency graph).
- `*Status.json` / `*StatusRunning.json` / `*Accepted.json` — the job records of those scans (final and a mid-run snapshot).
- `history.json` (`GET /api/v2/scans`), `health.json` (`GET /api/v1/health`), `v1Scan.json` (`POST /api/v1/scan` of dependency_test).

Values are unchanged. To keep the files small, some lists were shortened (never edited):
maintainer `release_timeline` (first 12 releases), signal evidence (2 items), finding evidence (3 items),
exposure reports (those of the top 25 packages, 10 reverse dependents, 3 root paths), and in `mixedResult.json`
the behavioral findings and maintainer records of packages outside the top 30 and the PyPI packages.
Counts such as `unified.counts` and `engines.*.coverage` totals therefore describe the full scan, not the shortened lists.
