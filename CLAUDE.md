# SupplyGuard

Software supply-chain security scanner (FYP). A user uploads an npm `package-lock.json`; the backend builds a dependency graph, computes Blast Radius / reverse impact, runs AI typosquat detection, aggregates a 0–100 risk score, and the React frontend renders results and an interactive graph.

The upgrade (`docs/upgrade/`) adds an asynchronous job API (`/api/v2`, which also accepts PyPI lockfiles) alongside the unchanged `/api/v1/scan`. See `docs/upgrade/ARCHITECTURE_V2.md`. Phase 10 (final) added hardening (`docs/upgrade/SECURITY_REVIEW.md`), measured performance (`docs/upgrade/PERFORMANCE.md`), an offline demo and the consolidated `docs/upgrade/LIMITATIONS.md`; the user-facing setup guide is `README.md`.

## Core rule: graph direction is Package -> Dependency

Every edge in the dependency graph points **from a package to the package it depends on** (`express -> body-parser`). Do not invert this anywhere — backend, engines, API payload, or frontend.

- `ml_engines/blast_radius/graph_utils.py::create_dependency_graph` builds a `networkx.DiGraph` with `add_edge(package_path, dependency_path)`.
- **Blast Radius** (what a package pulls in) = forward traversal via `graph.successors()` (`get_reachable_nodes_bfs/dfs`, `BlastRadiusEngine.get_reachable_nodes`, `analyze_packages`).
- **Impact radius** (who is affected if a package is compromised) = reverse traversal via `graph.predecessors()` (`get_reverse_reachable_nodes_bfs/dfs`, `BlastRadiusEngine.get_impacted_nodes`, `analyze_impact_packages`).
- The API's `graph.edges[]` is `{source: package, target: dependency}` straight from `graph.edges()`; `frontend/src/DependencyGraph.jsx` treats `source -> target` as outgoing (arrows/particles point toward the dependency).
- Edges come from each lockfile entry's `dependencies`, `optionalDependencies` and `peerDependencies` maps. Each edge carries `edge_type` = `prod` / `optional` / `peer`; a name listed in several maps keeps the first of those. A dependency that `resolve_dependency_path` can't resolve creates no edge and is recorded in `graph.graph["unresolved_dependencies"]`, which the API returns as `dependency_statistics.unresolved_dependencies` (count, items capped at 50, truncated).
- Regression guard: `evaluation/test_blast_radius_direction.py`.
- Terminology (Phase 6): **dependency footprint (forward reach)** = what a package pulls in (successors; the Blast Radius metric). **Reverse impact (who depends on it)** = who is affected if it is compromised (predecessors). Keep them separate: the exposure signal uses reverse impact, entry points and scope, never forward reach. All of it is structural reachability only: it never establishes that code executes, is exploitable or is compromised (`impact_paths.STATEMENT` is in every ImpactReport).

Node IDs are package-lock paths (e.g. `node_modules/express`, `node_modules/a/node_modules/b`), with the display name in the `package_name` node attribute. Python graphs (`ml_engines/python_deps/graph_builder.py::create_python_dependency_graph`) use the same direction and attributes, with PEP 503 normalized names as node IDs and `edge_type` = `prod` / `optional` / `dev`; guard: `ml_engines/python_deps/test_python_graph_direction.py`. In `/api/v2` results node IDs are namespaced `<ecosystem>::<id>` (`npm::node_modules/express`, `pypi::requests`); `/api/v1` keeps raw paths.

## Architecture

```
frontend (Vite/React, :5174) --/api proxy--> backend/main.py (FastAPI, :8000) --> ml_engines/*
```

### backend/main.py
Single FastAPI app (`backend.main:app`). It inserts the project root into `sys.path` so `ml_engines.*` imports work, and constructs `TyposquatDetector` and `RiskAggregator` once at import time (each falls back to `None` on failure, so the API still starts without the model). It also builds the `/api/v2` job services (`build_v2_services`, stored in `app.state.v2`), which marks any job a previous process left queued or running as failed ("Interrupted by server restart").

Middleware (Phase 10, `backend/security.py`): CORS allowlist, then `GZipMiddleware` (responses ≥ 1 KB when the client accepts gzip), then `SecurityHeadersMiddleware` (outermost): `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` everywhere, `Cache-Control: no-store` on `/api/`, a CSP on HTML (`/docs`, `/redoc`). It is a pure ASGI middleware; don't replace it with `BaseHTTPMiddleware`.

Endpoints:
- `GET /` and `GET /api/v1/health` — status/engine availability. Health also reports `typosquat_npm` / `typosquat_pypi` (Phase 5, additive), `behavioral` as `"ready"` / `"unavailable"` (tree-sitter loads or not), `maintainer` as `"ready"` / `"offline"` / `"unavailable"`, `package_acquisition` as `"ready"` / `"offline"` / `"unavailable"` and (Phase 7) `unified_risk` as `"ready"` / `"unavailable"`. When `unified_weights.json` / `unified_actions.json` are invalid, the top-level `status` is `"degraded"` and `unified_risk_detail` names the bad key; otherwise `unified_risk_detail` is null. The frontend's overall status still follows the four original keys; since Phase 8 it also shows the others per engine (`EXTRA_ENGINES` in `useBackendHealth.js`) and treats a `"degraded"` backend as reachable.
- `POST /api/v1/scan` — multipart upload; the file must be named `package-lock.json`. `run_scan()` is a thin composition of the stage functions in `backend/services/scan_pipeline.py`: `validate_filename`/`check_upload_size` → `parse_stage` → `graph_stage` → `blast_stage` → `enrichment_stage` → `typosquat_stage` → `aggregation_stage` → `serialize_graph_stage` → `build_v1_response`. Stages raise `PipelineError(status_code, detail)`, which `run_scan` turns into an `HTTPException` with the same status and detail. `backend/test_pipeline_equivalence.py` checks the composition field for field, including every error message.
- `/api/v2` (`backend/api_v2.py`, schemas in `backend/schemas_v2.py`):
  - `POST /scans` — multipart `files` field with 1–5 files, or the legacy single `file` field. Validated synchronously; returns 202 `{scan_id, status, links}` (links: `self`, `result`, `cancel`, `report_json`, `report_pdf`).
    - Phase 7 **investigation mode**: a JSON body `{mode: "investigate", packages: [{name, version, baseline_version?, ecosystem?: "npm"|"pypi"}], as_of?: "YYYY-MM-DD"}` (`backend/services/investigation.py`).
    - Limits: ≤ 25 packages, body ≤ 64 KB (else 413). `ecosystem` defaults to npm. Names are checked with the Phase 2 validators; versions with `names.validate_version` (SemVer / PEP 440). Messages never echo submitted values.
    - Rate limit (Phase 10): `V2Services.rate_limiter` (`backend.security.RateLimiter`, in memory, per client IP) allows `SUPPLYGUARD_SCAN_RATE_LIMIT_PER_MINUTE` submissions per minute; more get 429 with `Retry-After`. Only `POST /scans` is limited. The root `conftest.py` sets the limit to 100000 for tests; `backend/test_security_hardening.py` tests it with a low limit.
    - It runs `investigation_registry()`: typosquat, metadata, maintainer (`as_of`), sources (explicit baseline), behavioral, unified. There is no graph, so `exposure`, `dependency_graph`, `blast_radius` and `risk_aggregation` are `not_applicable`, `graph` / `legacy_scan` are null and `ecosystems` is `{}`.
  - `GET /scans` (paginated history) and `GET /scans/{id}` (status and per-stage progress; stage records carry `duration_seconds`).
  - `GET /scans/{id}/result` — 409 until the scan is `completed` or `completed_partial`.
  - `GET /scans/{id}/report.json` and `/report.pdf` (Phase 7) — 409 until the scan has a result.
    - The PDF is `application/pdf`, served as an attachment named `[A-Za-z0-9._-]`.
    - PDF bytes are cached in the job store's `reports` table per `REPORT_VERSION + RENDERER_VERSION`, and deleted with the scan.
  - `DELETE /scans/{id}` (finished scans only) and `POST /scans/{id}/cancel`.
  - `GET /scans/{id}/impact/{node_id}` (Phase 6) — ImpactReport computed on demand from the graph stored with the result (`graph.adjacency`); `node_id` is the URL-encoded namespaced id (`npm::node_modules/x`, `pypi::name`), only ever looked up in that graph (404 otherwise, 409 when the ecosystem has no graph), `k` ≤ 20 root paths.
  - Scan IDs must match `^[0-9a-f]{32}$`, otherwise 404.
  - Uploads are routed by name in `backend/services/scan_inputs.py`: `package-lock.json` → npm; `uv.lock`, `poetry.lock`, `Pipfile.lock`, `requirements.txt`, `requirements-*.txt`, `requirements/*.txt` → PyPI; `pyproject.toml` / `Pipfile` → used only to find direct dependencies. At most one lockfile per ecosystem.

`/api/v2` services live in `backend/services/` (none of them import `backend.main`):
- `job_store.py` — `JobStore`: sqlite3 at `SUPPLYGUARD_DATA_DIR/supplyguard.db`, WAL mode, one lock around every statement.
  - It stores input names, sizes and sha256 digests only, never file contents, plus zlib-compressed result JSON.
  - `error_detail` must be a sanitized string (`PipelineError.safe_detail`), never an exception message.
  - Statuses add `completed_partial` (Phase 7): the time budget cut optional work short. It is terminal, and `RESULT_STATUSES` = completed + completed_partial.
  - `reports` table: `get_report` / `put_report` cache PDF bytes.
- `job_runner.py` — `JobRunner`: a ThreadPoolExecutor sized by `SUPPLYGUARD_SCAN_WORKERS`, with a cancel `threading.Event` per job that is checked between stages. It sets `current_scan_id` in the worker, so log lines carry `[scan=<32-hex id>]`. Single-process only.
- `orchestrator.py` — `ScanOrchestrator` runs a `StageRegistry` of `StageDefinition(name, run, required, depends_on, optional_depends_on)`.
  - Stages: `validate, parse, graph, blast, typosquat, package_metadata, maintainer, package_acquisition, behavioral, exposure, aggregate, unified, serialize`.
    - The Phase 7 brief calls them acquisition-metadata = `package_metadata`, selection + acquisition-sources = `package_acquisition`, report-json = `serialize`. The existing names were kept.
    - `unified` (`backend/services/unified_stage.py`) builds one input per `(ecosystem, normalized name, version)` from every engine output and runs `UnifiedRiskModel`. Missing engines become coverage gaps, never clean results. Invalid config makes the stage `unavailable`; the scan continues.
    - Every stage records `duration_seconds`.
    - Soft time budget `Settings.scan_budget_seconds` (default 55 s): `budgeted` stages (behavioral) are skipped once it is spent, and behavioral gets at most the remaining time. Cut-off work goes into `ctx.partial_reasons`, and the job then completes as `completed_partial`.
    - `exposure` (Phase 6, `backend/services/exposure_stage.py`) runs after every finding-producing stage: ImpactReports for packages with Phase 3–5 findings, deep-scan targets and the top 20 by exposure; `compute_exposure(ctx, extra_nodes)` is public for Phase 7. Inputs without a graph (Pipfile.lock, requirements.txt without `# via`) are "unavailable: input format has no dependency graph". Never log node IDs above DEBUG. parse, graph and blast run once per ecosystem. `package_metadata` and `package_acquisition` (Phase 2, split in Phase 4 so maintainer results can steer deep-scan selection) live in `backend/services/acquisition_stage.py`, `maintainer` (Phase 4) in `backend/services/maintainer_stage.py`, `behavioral` (Phase 3) in `backend/services/behavioral_stage.py`.
  - New engines register a stage; they don't edit the run loop.
  - An optional stage that raises `StageUnavailable` is recorded as `unavailable` and the scan continues. Example: without the typosquat model, v1 returns 503 but v2 completes with `engines.typosquat.status == "unavailable"`.
- Result: `UnifiedScanResult` in `schemas_v2.py` (`ScanResultV2` is an alias), `schema_version` `"3.0"`.
  - Phase 7 adds:
    - `scan`: id, created_at, mode, input digest, tool / engine versions, typosquat model revision, `as_of`, `budget {seconds, elapsed_seconds, exhausted, partial, reasons}`, `stage_durations`.
    - `project`: name and manifests per ecosystem.
    - `packages`: PackageAssessment list, sorted by priority then name, `not_analyzed` last.
    - `unified`: the project assessment, with `legacy {v1, v2}` per ecosystem, unchanged.
    - `graph.nodes[].unified_level`.
    - Findings are deduplicated by id.
  - `backend/test_v2_contract.py` fails on undeclared fields.
  - Earlier fields: `legacy_scan` (the exact v1 `ScanResponse`, or null without npm input or risk aggregation), `ecosystems.{npm,pypi}`, `engines` coverage (`engines.package_acquisition.coverage` has the acquisition numbers, `engines.typosquat.coverage`, `engines.maintainer.coverage`, `engines.behavioral.coverage` and `engines.exposure.coverage` the engine results), `graph` (Phase 6: namespaced superset of every ecosystem's `dependency_graph` with exposure fields, plus a compact adjacency list per ecosystem) and `findings` (integrity, typosquat, maintainer and behavioral findings, `Finding.to_dict()`).

The response shape is defined in `backend/schemas.py` (`ScanResponse`, matching SRS Appendix C) and set as the endpoint's `response_model`. When you add or change a response field, update the schema too: `backend/test_scan_contract.py` fails on any undeclared field, and checks that the served response equals the raw pipeline output. Never rename existing fields; the frontend reads them directly.

The scan endpoint is a plain `def` (not `async def`) on purpose: FastAPI runs it in the threadpool so the CPU-heavy pipeline doesn't block `/api/v1/health`. The upload is parsed in memory with `parse_package_lock_bytes`; no temp files are written.

Configuration comes from environment variables. `backend/config.py::load_settings()` reads them once at startup into the frozen `Settings` dataclass. Invalid values raise `RuntimeError`, so the server refuses to start. `backend/main.py` still exposes `get_cors_origins`, `get_positive_int_env`, `format_byte_size`, `DEFAULT_CORS_ORIGINS`, `CORS_ORIGINS`, `MAX_UPLOAD_BYTES` and `MAX_PACKAGES`. Tests monkeypatch the two limits, so both APIs read them per request (`main.current_settings()`).

| Variable | Default | Effect |
|---|---|---|
| `SUPPLYGUARD_CORS_ORIGINS` | localhost/127.0.0.1 on ports 5173, 5174, 3000 | Comma-separated list of allowed origins. No wildcard or regex. |
| `SUPPLYGUARD_MAX_UPLOAD_BYTES` | `10485760` (10 MB) | Larger uploads get HTTP 413 (in v2, the total of all files). |
| `SUPPLYGUARD_MAX_PACKAGES` | `20000` | Lockfiles with more installed packages get HTTP 400. |
| `SUPPLYGUARD_LOG_LEVEL` | `INFO` | Level for the `supplyguard.*` loggers (DEBUG, INFO, WARNING, ERROR, CRITICAL). |
| `SUPPLYGUARD_DATA_DIR` | `<repo>/.supplyguard/data` | Job database location. Relative paths resolve against the repo root. |
| `SUPPLYGUARD_CACHE_DIR` | `<repo>/.supplyguard/cache` | Download and metadata cache (Phase 2+). |
| `SUPPLYGUARD_OFFLINE` | `0` | `1` disables registry access (Phase 2+). |
| `SUPPLYGUARD_REGISTRY_URL` | `https://registry.npmjs.org` | npm registry base URL (Phase 2+). |
| `SUPPLYGUARD_HTTP_TIMEOUT_SECONDS` | `15` | Registry request timeout (Phase 2+). |
| `SUPPLYGUARD_FETCH_CONCURRENCY` | `12` | Parallel registry requests (Phase 2+; default raised from 6 in Phase 10 after measurement). |
| `SUPPLYGUARD_DEEP_SCAN_LIMIT` | `50` | Packages downloaded for deep analysis per scan (Phase 2+). |
| `SUPPLYGUARD_SCAN_WORKERS` | `2` | `/api/v2` worker threads. |
| `SUPPLYGUARD_MAX_TARBALL_BYTES` | `20971520` | Maximum package archive download (Phase 2+). |
| `SUPPLYGUARD_MAX_EXTRACTED_BYTES` | `104857600` | Maximum extracted archive size (Phase 2+). |
| `SUPPLYGUARD_MAX_ARCHIVE_FILES` | `5000` | Maximum files per archive (Phase 2+). |
| `SUPPLYGUARD_MAX_PACKUMENT_BYTES` | `67108864` | Maximum registry metadata document (Phase 2+). |
| `SUPPLYGUARD_PACKUMENT_TTL_HOURS` | `24` | Registry metadata cache lifetime (Phase 2+). |
| `SUPPLYGUARD_JOB_RETENTION` | `50` | Maximum stored `/api/v2` scans; older finished ones are pruned. |
| `SUPPLYGUARD_SCAN_BUDGET_SECONDS` | `150` | Soft time budget of one `/api/v2` scan (Phase 7); behavioral work past it is skipped and the scan is `completed_partial`. |
| `SUPPLYGUARD_SCAN_RATE_LIMIT_PER_MINUTE` | `10` | `POST /api/v2/scans` submissions per client IP per minute (Phase 10); more get HTTP 429. |
| `SUPPLYGUARD_AUTH_REQUIRED` | auto (`1` when Supabase settings are present; otherwise `0`) | Require a valid Supabase session and active subscription for scan APIs. Set to `1` in production. |
| `SUPPLYGUARD_SUPABASE_URL` | unset | Supabase project URL used by the backend to validate sessions and load the user's profile. |
| `SUPPLYGUARD_SUPABASE_ANON_KEY` | unset | Supabase public anon key used by the backend alongside the user's bearer token. Never use a service-role key here. |

Frontend (Vite dev server only): `SUPPLYGUARD_API_URL` overrides the `/api` proxy target (default `http://127.0.0.1:8000`); the E2E tests use it.

Supabase login/signup, profile RLS and manual subscription assignment are documented in `README.md`; apply `docs/SUPABASE_AUTH_SETUP.sql` to initialize the profile table. With auth enabled, API scan history is isolated per user; `/api/v1/health` remains public.

`.supplyguard/` is git-ignored.

Logging: `main.py` configures the `supplyguard` logger once (stderr, with `[scan=<id>]` on every line). Library code uses `logging.getLogger("supplyguard.<area>")`, never `print()`. `print()` is allowed only in `__main__` blocks, `print_*` CLI helpers and the standalone scripts listed in `backend/test_logging.py::CLI_SCRIPTS`, and that test enforces it. **Never log lockfile contents:** log sizes, counts, durations and exception *types*. Use `log_exception_without_message` for errors, since exception messages can echo lockfile values. `backend/services/log_utils.py` has the same helper with a logger argument, for code that can't import `backend.main`. The handler also has `backend.security.ControlCharacterFilter` (Phase 10): CR / LF and other control characters in interpolated log arguments become `?`, so names cannot forge log lines. Records logged with `extra={"supplyguard_multiline": True}` (the traceback helpers) keep their newlines.

### ml_engines/
- `blast_radius/`
  - `package_lock_parser.py` — `parse_package_lock()` / `parse_package_lock_bytes()` / `parse_package_lock_data()` for **lockfileVersion 3 only** (Phase 10: `parse_package_lock_bytes` first runs `check_json_structure`: nesting ≤ 64, strings ≤ 1 MB) (the `packages` map, matching SRS FR-02), resolving nested `node_modules` paths. Any other version is rejected with HTTP 400. For the security engines, `package_metadata` also records `resolved`, `integrity`, `has_install_script`, `license`, `has_bin` (presence only) and `engines`; these are not part of the v1 response.
  - `dependency_parser.py` — `parse_package_json()` for plain `package.json` (legacy/demo).
  - `graph_utils.py` — graph construction, forward/reverse BFS/DFS, reachability and reverse-impact percentages, `get_dependency_summary`.
  - `engine.py` — `BlastRadiusEngine`: blast radius, impact radius, risk bands, BFS/DFS comparison; `get_impact_analyzer(package_metadata)` (Phase 6, additive).
  - `impact_paths.py` (Phase 6) — `ImpactAnalyzer(graph, package_metadata).impact_for(node)`: reverse dependents, entry points (direct dependencies among them; the lockfile root `""` is not a graph node), up to K (≤ 20) shortest root paths entry → … → node with edge types (PyPI marker shown as `condition`), exposure scope (production / development_only / optional_only / unknown), instances of the same name, the unchanged blast/impact metrics and `exposure_signal` = 0.5 reverse impact share + 0.3 entry-point share + 0.2 scope factor. `ReachabilityIndex` gives exact reverse-reach sets for all nodes as int bitsets over the condensation DAG (tests assert equality with the BFS functions). Direct status `None` (no manifest) → entry points/scope "unknown". Sibling-import style like the rest of the folder.
  - `dependency_input.py`, `integration_test.py`, `parse_test.py`, `sample_package.json` — demo scripts, not pytest tests.
- `typosquat/` (extended in Phase 5; see `docs/upgrade/TYPOSQUAT_ENGINE.md`)
  - **v1 contract:** `detect_batch(names, top_k=5)` with defaults is the original pathway; detections only gain extra keys (`attack_types`, `edit_operations`, `evidence`, `target_rank`, `pathway`) after the ten v1 keys, and `scan_pipeline.v1_typosquat_view` strips them, so `/api/v1/scan` is byte-identical (`backend/test_api_v2_typosquat.py` compares with golden files in `backend/fixtures/`). Never change the original pathway's thresholds or `_calculate_confidence`.
  - v2: `detect_batch(..., extended_patterns=True, context_provider=...)` adds look-alike / combosquat / scope / non-ASCII pathways (`confusion_patterns.py`, `keyboard_layout.py`), a family-member filter (`npm_families.json`, `pypi_families.json`), context (`typosquat_context.py`) and returns `legacy` (the untouched v1 result), `dismissed_detections` (kept and labelled), `status`. `typosquat_signal.py` gives package signals and Findings.
  - PyPI: PEP 503 names everywhere, delimiter confusion disabled. `detector.sibling("pypi")` reuses the loaded model and matrix (`main.typosquat_detector_pypi`; v1 uses only npm).
  - Evaluation: `evaluate_typosquat.py --dataset/--output-dir/--extended/--with-context/--seed-context/--phase4-semantics`, `evaluate_holdout.py --output-dir [--extended]`; outputs in `evaluation/results/`. Never tune on `typosquat_holdout.csv`; the dev-only sets are `typosquat_attack_types*.csv` (built by `evaluation/build_attack_type_datasets.py`).
  - `detector.py` — `TyposquatDetector(ecosystem="npm")`: hybrid detection using sentence-transformer (`all-MiniLM-L6-v2`) cosine similarity, plus normalization, Levenshtein, adjacent transposition, package-family and trusted-reference filtering, and a combined confidence. It only compares against reference names from its own ecosystem (`npm` or `pypi`); v1 uses npm, v2 both.
  - Reference data: `reference_names.json` (names, ecosystems, model name and revision) plus `embeddings.npy` (float32, one row per name), loaded with `np.load(allow_pickle=False)`. **Never use pickle here.**
  - The model is pinned to `MODEL_REVISION` in `detector.py` and loaded from the local Hugging Face cache only. If it's missing, the detector raises `ModelNotAvailableError` instead of downloading. Fetch it once with `python ml_engines/typosquat/build_embeddings.py --download-model`. If you change the revision, rebuild the embeddings; the detector refuses data built with a different revision.
  - `build_package_lists.py` / `build_embeddings.py` — regenerate `top5000_npm.txt` / `top5000_pypi.txt` and the reference data. `migrate_embeddings_cache.py` was the one-time converter from the old pickle cache, which now lives at `ml_engines/typosquat/legacy/embeddings_cache.pkl`. That file is git-ignored and not loaded at runtime. It must not be shipped, because unpickling can execute code.
- `risk_aggregation/risk_aggregator.py` — `RiskAggregator`: overall score = 60% Blast Radius + 40% Typosquat (weights normalized); levels LOW <40, MEDIUM 40–69.99, HIGH 70–89.99, CRITICAL 90–100; `compare_scoring_models` for scoring v2. Unchanged by Phase 7 (V1/V2 stay available via `legacy_scan` and `unified.legacy`).
- `risk_aggregation/unified_risk.py` (Phase 7; see `docs/upgrade/UNIFIED_RISK_MODEL.md`) — `UnifiedRiskModel`, scoring model `unified-v3`. Unlike the rest of the folder it uses **package imports** (`ml_engines.common.finding`).
  - It is a heuristic suspicion / prioritization score: not CVSS, not a vulnerability rating, not proof of maliciousness. Every surface carries `DISCLAIMER`.
  - Formulae:
    - suspicion = noisy-OR `1 − Π(1 − w·s·c)` over behavioral / integrity / maintainer / typosquat, plus bounded corroboration boosts.
    - priority = `100·suspicion·(0.6 + 0.4·exposure)`, with unknown exposure taken as 1.0 and investigation mode as 1.0.
    - level = RiskAggregator thresholds, then the escalation guard (critical needs 2 engines with s ≥ 0.6 or an active behavioral combination with confidence ≥ 0.7).
    - confidence is coverage-weighted. No engine ran, or only the name check (typosquat) ran with signal 0 → `not_analyzed`, never low.
    - A version the registry no longer serves (S12 `installed_not_in_registry` / `unpublished` / `tombstoned`) gets an uncertainty note and a project statement, but is never scored (post-disclosure).
    - project = `0.6·max + 0.4·mean(top 5)`, never above the highest package level.
  - Config:
    - `unified_weights.json` (versioned; `ecosystem_overrides` empty by default; every override needs a `reason`).
    - `unified_actions.json` (finding category → action templates).
    - Both are validated strictly: unknown keys raise `UnifiedConfigError`, and `check_configuration()` feeds the health check.
  - Never add hidden per-ecosystem multipliers; ecosystems differ only through engine confidence and coverage.

- `common/` (stdlib only):
  - `ecosystem.py` — `Ecosystem` (npm/pypi); `normalize_name` (npm names unchanged after validation, PyPI names PEP 503 normalized); `PackageRef`.
  - `finding.py` — the shared finding contract for the new engines. `Engine`, `Severity` and `SignalStatus` enums. `Evidence`: snippets are capped at 240 characters, with control characters stripped. `Finding`: a deterministic sha256 `id` over ecosystem|engine|package|version|category|primary evidence location; scores clamped to 0–1; NaN/inf rejected; `to_dict`/`from_dict`.
- `python_deps/` — PyPI lockfile parsers. They return the same structure as `parse_package_lock_data`, plus `ecosystem`, `format`, `graph_available`, `direct_dependencies_known`, `limitations` and `unsupported_sources`.
  - `uv_lock_parser.py`, `poetry_lock_parser.py` (both hash layouts), `pipfile_lock_parser.py` (no graph).
  - `requirements_parser.py` — only `==` pins count as resolved; `# via` annotations become edges; `-r`/`-c`/`-e`/VCS/URL lines are recorded but never followed.
  - `manifests.py` reads direct dependencies from `pyproject.toml` / `Pipfile`. Without a manifest, poetry and Pipfile direct status is `None` ("unknown"); it is never guessed.
  - `dispatch.py::parse_python_lockfile` picks the parser.
  - Errors are `LockfileError`, whose messages never contain file contents. Markers are kept as text and never evaluated. Test inputs live in `fixtures/`.
  - `common.check_structure` (Phase 10) runs before `tomllib.loads` / `json.loads` (neither has a depth limit): text ≤ 10 MB, bracket depth ≤ 64 (brackets in strings and comments ignored).

- `package_acquisition/` (Phase 2; see `docs/upgrade/ACQUISITION.md`) — fetches registry history, downloads and package sources for later engines. **It never executes package code and never extracts archives to disk.**
  - `http_client.py` — `RegistryHttpClient`: https-only host allowlist, manual redirect validation, byte caps, retries, `trust_env=False`; offline mode never touches the network. Expected outcomes are typed results, not exceptions.
  - `cache.py` — `AcquisitionCache` under `SUPPLYGUARD_CACHE_DIR`: content-addressed artifacts plus `metadata.db`. Registry documents are cached trimmed and **email-free**. Every sqlite read fetches its rows under the cache lock, because the connection is shared between threads.
  - `archive_reader.py` — `SafeArchiveReader` (tar: .tgz / .tar.gz / .tar.bz2 / .tar.xz since Phase 9, all through bounded incremental decompression) and `SafeZipReader` (zip) produce an `ArchiveSnapshot` fully in memory, with bomb, ratio, member-count, name and link checks.
  - Integrity: `tarballs.py` / `adapters/pypi_adapter.py` verify every artifact (`integrity.py`). A mismatch is an `integrity` Finding, and the artifact is not analyzed.
  - Adapters (`adapters/base.py` `EcosystemAdapter`, npm, pypi): `AcquisitionService` dispatches through them.
  - `version_selector.py` — baseline selection. `selection.py` — deep-scan targets.
  - Tests use `fake_registry.py` (a requests transport adapter) and `testing_archives.py` (in-memory archives). `fixtures/` holds trimmed real registry documents exported with `evaluation/tools/seed_cache.py export-fixture`.
  - Never log packument bodies or archive contents; package names only at DEBUG. Maintainer emails are dropped at parse time.
  - PEP 740 provenance is untrusted input: `pypi_adapter.trim_provenance` keeps only `PUBLISHER_FIELDS` strings, replaces control / bidi characters and caps each at 300 characters (Phase 10).

- `behavioral/` (Phase 3, Engine 1; see `docs/upgrade/BEHAVIORAL_ENGINE.md`) — static behavioral analysis of package sources and a diff against the baseline version. **It never executes, imports or installs analyzed code**: JS/TS is parsed by tree-sitter (`js_parser.py`, pinned 0.26.0 / javascript 0.25.0 / typescript 0.23.2), Python by `ast.parse` only (`python/`). Sentinel tests patch `subprocess`, `os.system`, `eval`, `exec` and require `compile` to carry `PyCF_ONLY_AST`.
  - `capability_rules.py` is the declarative rule table (81 rules); extractors (`capability_extractor.py`, `python/py_capability_extractor.py`) turn syntax trees into events with alias tracking; only `fallback_scanner.py` uses regexes (files that do not parse, confidence ≤ 0.5).
  - `package_diff.py` classifies hits as introduced / pre_existing / pre_existing_moved / no_baseline. Without a baseline `introduced` is None and nothing is called "new".
  - `context_filter.py` applies the modifiers and combination patterns; factors and purpose profiles live in `context_profiles.json` (data, not code). Python literals carry a text context (`documentation` / `message` / code, `text_contexts()` in `python/py_capability_extractor.py`): docstrings and messages are not high-entropy obfuscation, and URLs in them are references (`documentation_text` / `message_text`); see BEHAVIORAL_ENGINE.md §6.
  - `behavioral_engine.py`: `BehavioralEngine.analyze(source_pair)` runs `analyze_payload` (top-level, plain dicts) in a spawn `ProcessPoolExecutor` with a 90 s per-package timeout (`PER_PACKAGE_TIMEOUT_SECONDS` in `backend/services/behavioral_stage.py`; raised from 20 s so large packages such as pandas finish); results are cached in the Phase 2 analysis table keyed by artifact integrities + `ANALYZER_VERSION` (bump it when analysis output changes). `snapshot_from_tarball_bytes` builds snapshots from local archives.
  - Any script that runs the pool on Windows must guard its work with `if __name__ == "__main__":` (spawn re-imports `__main__`). Keep heavy imports (`backend.main`, which loads the typosquat model) out of such a script's module level too: every worker re-imports it, and the per-package timeout starts at submission, so cold workers time out (seen in Phase 10). `python -m uvicorn` and pytest are unaffected.
  - Test fixtures are `.txt` scenario files in `behavioral/tests/fixtures/`, assembled into in-memory archives by `testing_packages.py`; tests live in `behavioral/tests/`. CLI: `python -m ml_engines.behavioral.cli diff <name> <version> [--baseline X] [--ecosystem pypi] [--offline] [--json]`.

- `maintainer/` (Phase 4, Engine 2; see `docs/upgrade/MAINTAINER_ENGINE.md`) — maintainer trust and publishing analysis from registry metadata only (no network calls of its own, no package code).
  - `history_view.py` (`build_view`, `as_of` filtering, `clean()` for untrusted strings, `get_package_age_days` for Phase 5), `signals.py` (S1–S13 pure functions + the per-ecosystem `APPLICABILITY` matrix), `trust_scorer.py`, `maintainer_engine.py` (`MaintainerEngine.analyze/analyze_many`, cache keyed by a sha256 history revision + `as_of` + downloads + `ANALYZER_VERSION`).
  - Weights: `maintainer_weights.npm.json` / `maintainer_weights.pypi.json` (same keys; rationale in the doc). Never raise PyPI weights to compensate for unavailable signals.
  - Never invent history: what the metadata cannot establish is `unavailable`/`uncertain` and lowers confidence; it is never "safe". S12 (unpublished/deprecated/yanked) is post-disclosure: reported, never scored, unavailable in `as_of` mode. Present-day data (downloads, current maintainers, PyPI roles) is never used for change detection.
  - No e-mail addresses anywhere in results (tests assert it). PyPI self-declared names (`VersionRecord.self_declared`) are extracted without addresses in the PyPI adapter.
  - Fixtures: `maintainer/tests/fixtures/*.json`, compact specs expanded by `testing_histories.py` and normalized by the real `normalize_packument`, plus exported real packuments. CLI: `python -m ml_engines.maintainer.cli <name> [--version V] [--ecosystem pypi] [--as-of YYYY-MM-DD] [--offline] [--json]`.

Import styles:
- The **legacy engines** (`blast_radius/`, `typosquat/`, `risk_aggregation/`) use **sibling imports inside their own folder** (`from graph_utils import ...`).
- **New engines** (`common/`, `python_deps/` and the engines of later phases) use **package imports** (`from ml_engines.common.finding import Finding`), as do `backend/` and `evaluation/`.
- There are no `__init__.py` files in `ml_engines/` (namespace packages), so keep both styles working.
- Test file names must be unique across the repo, because pytest imports `ml_engines` tests by basename.

### frontend/src/
React 19 + Vite, `react-router-dom` 7.18.4 (pinned, **HashRouter**: no server rewrites), `react-force-graph-2d` for the graph and `chart.js`/`react-chartjs-2` for charts. Plain CSS with variables; no UI framework.

- `main.jsx` — entry point; imports `styles/tokens.css` (design tokens: dark default, light via `data-theme="light"` on `<html>` or `prefers-color-scheme`; severity/ecosystem pairs meet WCAG AA, checked by `styles/tokens.test.js`).
- `App.jsx` — `<HashRouter>` + `app/routes.jsx`.
- Routes (stable for the Phase 10 E2E tests):
  - `#/` dashboard;
  - `#/scan/new`;
  - `#/scans/:scanId/progress`;
  - `#/scans/:scanId` (overview), and `/behavioral`, `/maintainers`, `/typosquat`, `/graph`, `/risk` under it;
  - `#/reports`;
  - `#/legacy` (the v1 flow).
- `app/AppShell.jsx` — sidebar (collapsible; a drawer below 768 px; breakpoints 1280 / 1024 / 768), per-scan sub-navigation, top bar with backend health per engine, the current scan's name and score, and a theme toggle. It polls health once (`useBackendHealth`) and shares it with `shellContext`. Every page is wrapped in `components/ErrorBoundary`, reset on navigation.
- `app/ScanLayout.jsx` — parent of the `#/scans/:scanId/*` result pages. It loads the result once and passes `{model, result, reload}` through the outlet context (`useOutletContext()`), and handles 409 (no result yet) and 404. It also writes the `supplyguard_latest_scan_ref` storage key.
- `api/http.js` — shared request helper:
  - proxy-then-direct fallback; `ApiError(message, status)` with FastAPI's `detail`; `BACKEND_UNREACHABLE_MESSAGE`.
  - `scanApi.js` (v1: `requestScan`, `requestHealth`) reuses it; its exports are unchanged.
- `api/scanApiV2.js` — `submitScan(files | investigation)`, `getScan`, `getResult`, `listScans`, `cancelScan`, `deleteScan`, `getImpact` (URL-encoded namespaced node id), `reportUrl(id, "json" | "pdf")`.
  - Every URL is built only from ids matching `/^[0-9a-f]{32}$/`.
  - Report links are same-origin, so `<a download>` works; Vite proxies `/api` in dev and preview.
- `hooks/`:
  - `useScanJob`: polls with backoff 1 s → 3 s, aborts on unmount, stops at completed / completed_partial / failed / cancelled or a 404.
  - `useScanResult`.
  - `useUnifiedResultModel` (`buildUnifiedModel`): everything the pages derive from a `UnifiedScanResult`. A missing engine section gives `null` / `[]`, and pages render `EngineUnavailable`.
  - `useUrlFilters`: filters live in the URL query.
- `components/` (co-located CSS; tokens only):
  - `RiskBadge` / `SeverityBadge` / `IntroducedBadge` and `EcosystemBadge` always show icon + text, never colour only.
  - `ReviewRequiredBanner` (overview page, above `CoverageBanner`): versions the registry no longer serves (from maintainer S12 evidence, `utils/registryState.js`) and `not_analyzed` packages, so a LOW project score cannot hide them.
  - `ScoreGauge` (Chart.js doughnut), `ConfidenceMeter` (a "why?" toggle listing coverage gaps), `CoverageBanner`, `DisclaimerNote` (the standard "Heuristic suspicion indicators…" text, wherever a score appears).
  - `FindingCard`, `EvidenceViewer`: snippets go in `<pre><code>` as React text and long ones collapse; PyPI sdist/wheel artifacts are shown only when the evidence records them.
  - `FilterBar`, `DataTable` (sortable, keyboard accessible, paginated, sticky header), `PackageDrawer` (every engine's view of one package; missing engines are labelled coverage gaps), `EngineStatusChip`, `States` (loading / empty / error / engine unavailable), `ErrorBoundary`.
  - `scan-results/GraphErrorBoundary` is now a thin wrapper over `ErrorBoundary`.
- `pages/`: `DashboardPage` (the former App.jsx dashboard sections and wording, plus recent v2 scans), `NewScanPage`, `ScanProgressPage`, `ResultsOverviewPage`, `BehavioralPage`, `MaintainerPage`, `TyposquatPage`, `GraphPage` (lazy), `RiskAssessmentPage`, `ReportsPage`, `LegacyResultsPage` (lazy).
  - `DashboardPage` gets its figures from the latest v2 scan reference, falling back to the saved v1 scan.
  - `NewScanPage` has multi-file upload with one ecosystem chip per file (`utils/scanFiles.js` mirrors `scan_inputs.py`) and an investigation form (up to 25 rows, ecosystem, baseline, `as_of`).
  - `ScanProgressPage` shows real stages and durations, cancel, and a link to partial results.
  - `LegacyResultsPage` is the v1 flow ScanPage → ScanProgress → ScanResults, with cancel / retry.
  - The pre-Phase 8 sections (`App.css`, `ScanResults.css`, `ScanPage.css`, `ScanProgress.css`, `DependencyGraph.css`) are dark-only, so they sit on a dark `.sg-legacy-surface` in both themes.
- `utils/`:
  - `npmName.js` / `pypiName.js` mirror the Phase 2 validators (names, SemVer / PEP 440 versions, PEP 503 normalization).
  - `scanFiles.js`, `categories.js` (category labels, Python vectors), `results.js` (pure helpers: signal states incl. "Not exposed by PyPI", action grouping, graph neighbourhood, edge markers), `nameDiff.js`, `format.js`, `storage.js`.
- Storage (`utils/storage.js`): every access is wrapped (blocked storage, `QuotaExceededError`).
  - `supplyguard_latest_scan_ref` = `{scanId, summary, savedAt}` only.
  - `supplyguard_scan_summaries` caches up to 50 small summaries for the history lists.
  - The v1 keys `supplyguard_latest_scan` / `supplyguard_latest_file` are still read (dashboard fallback, `#/legacy`) and written only by the legacy flow.
- `DependencyGraph.jsx` — force-directed graph of the API `nodes`/`edges` (Package -> Dependency arrows). Phase 8 added props whose defaults keep the old behaviour:
  - `colorMode`: `"legacy"` (blast band), `"unified"` (`unified_level`) or `"exposure"`;
  - `highlightNodeIds` (ringed);
  - `focusPath` (node ids drawn as emphasized links);
  - edges with a `condition` (PyPI marker) are dashed, with the marker in an escaped link tooltip.
- `ScanPage.jsx` / `ScanProgress.jsx` / `ScanResults.jsx` + `scan-results/` — the v1 screens, unchanged and used by `#/legacy`. In `scan-results/`:
  - `useScanResultsModel.js` computes every value derived from a v1 response once, and passes it to each section as `derived`. `chartConfig.js` holds the Chart.js setup, `formatters.js` the shared helpers, and `exportReport.js` the "Export Report" JSON (`buildScanReport`, whose key order is part of the export format; also offered on `#/reports`).
  - Sections: `summary/*`, `RiskSummary`, `ScoreComparison` (also on `#/scans/:id/risk` with the legacy values), `InterpretationNotes`, `ExecutiveSnapshot`, `ResultsTabs`, `overview/*` (`TyposquatSection` is reused on the typosquat page), `PackagesTab`, `EngineStatusTab`, `PackageDetailModal`, `NextActionCard`. Their styling stays in `ScanResults.css`.
- `data-testid`s for E2E: `upload-input`, `start-scan`, `tab-investigate`, `start-investigation`, `investigate-name` / `-version` / `-ecosystem` / `-add-row` / `-as-of`, `cancel-scan`, `stage-row` (`data-stage`, `data-status`), `job-status`, `partial-notice`, `score-gauge`, `score-gauge-value`, `unified-statement`, `priority-row`, `risk-row`, `download-report-json` / `-pdf`, `report-row`, `report-json-link` / `report-pdf-link`, `delete-scan` / `confirm-delete`, `graph-container`, `graph-node-panel`, `graph-node-select` (Phase 10: keyboard-accessible package picker that opens the impact panel, also used by E2E), `path-crumb`, `graph-eco-<eco>`, `filter-eco-<eco>`, `package-drawer`, `coverage-banner`, `review-required-banner` (`removed-versions`, `not-analyzed-packages`), `disclaimer-note`.

### Other folders
- `evaluation/historical/` (Phase 9; see `docs/upgrade/HISTORICAL_VALIDATION.md` and the folder README) — offline retrospective validation against documented incidents (event-stream, node-ipc, XZ Utils, ctx, ultralytics) and 28 benign control pairs.
  - **Never execute, install, build or import an artifact**; never commit one. `artifacts/` is git-ignored; `artifacts.lock.json` (hashes only) is committed. Malicious files are user-supplied via `intake.py intake`; `fetch-registry` downloads benign versions only.
  - Expected indicators are pre-registered; `PREREGISTRATION.json` freezes the manifests' SHA-256 (no git here). Never tune engines after looking at results; a rule change means re-running everything, reported as post-hoc.
  - `run_historical_validation.py` runs the real orchestrator investigation path in-process (`LocalArtifactAcquisition`: the offline `AcquisitionService` serving hash-verified local files and the cached registry metadata), twice (retrospective / simulated `as_of`), with the network blocked (`socket_guard.py`). Missing inputs are "unavailable", never detected or missed. Unexpected findings go to an adjudication CSV that only a person labels.
  - `adapters/` (XZ autotools, release-vs-repository) are experimental and not part of the scan pipeline.
  - Must run as a module (`python -m evaluation.historical.run_historical_validation`): the behavioral process pool re-imports `__main__` on Windows.
- `evaluation/` — offline evaluation and dataset scripts, result JSON/CSV files, plus pytest tests (`test_*.py`). `review_package.py` and `repair_invalid_review.py` write timestamped `*.backup_*` / `*.invalid_review_backup_*` files; these are not for submission.
- `dependency_test/` — sample npm project used as scan input. `dependency_test_python/` (Phase 10) — sample Python project (`pyproject.toml` + `uv.lock`, wheel-publishing packages only, locked with uv outside SupplyGuard).
- `demo/` (Phase 10) — `offline_cache/` is a committed acquisition cache (about 15 MB, MIT/ISC/BSD/Apache/MPL packages) for both sample projects, with `MANIFEST.json` (sha256 of every file, licences). `python demo/build_manifest.py verify|write`. `start_demo_offline.bat` copies it to `.supplyguard\demo_cache` and runs both servers offline; tests and E2E also work on copies. Never scan into the committed copy.
- `evaluation/performance/` (Phase 10) — `benchmark_scan.py` (workloads W1–W8, real uvicorn child processes, stage durations from the job records; `--profile W?` runs one scan under cProfile), `inputs/` (public lockfiles with `SOURCES.md`: repository and commit), `results/benchmark_<ts>.{json,md}`. Never write performance numbers that are not in a results file.
- `docs/final_fyp/` — FYP report chapters and `architecture/SUPPLYGUARD_ARCHITECTURE.md`.
- `scan_response*.json` — captured API responses for reference.

## Running on Windows

Use a virtualenv at `SupplyGuard\.venv`; `start_backend.bat` and `.vscode/settings.json` expect it there. Dependencies are pinned for Python 3.12: `backend/requirements.txt` holds runtime packages and `backend/requirements-dev.txt` adds the test-only ones (it includes the runtime file). When you add a third-party import in `backend/`, `ml_engines/` or `evaluation/`, add a pinned entry to the matching file.

```powershell
cd SupplyGuard
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r backend\requirements-dev.txt   # or requirements.txt for runtime only
```

The first `TyposquatDetector()` downloads `all-MiniLM-L6-v2` from Hugging Face if it isn't cached locally (it tries `local_files_only=True` first).

**Backend** (http://127.0.0.1:8000, docs at `/docs`):
```powershell
.\start_backend.bat
# or, from SupplyGuard\ with the venv active:
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload
```

**Frontend** (http://localhost:5174; `/api` is proxied to :8000):
```powershell
.\start_frontend.bat
# or:
cd frontend; npm install; npm run dev
```
Other frontend scripts: `npm run build` (writes `frontend/dist`, which is not committed), `npm run lint` (oxlint).

## Tests

Run from `SupplyGuard\` with `python -m pytest` rather than bare `pytest`, so the project root lands on `sys.path` for the `ml_engines.*` imports in `evaluation/`. pytest's default rootdir insertion handles the engines' sibling imports.

```powershell
python -m pytest                                        # full suite
python -m pytest ml_engines\blast_radius                # one engine
python -m pytest evaluation\test_blast_radius_direction.py -v
```

Frontend (Vitest + React Testing Library, jsdom), run from `frontend\`:

```powershell
npm test              # vitest run
npm run test:watch    # watch mode
npm run lint          # oxlint
```

Frontend tests sit next to their code as `src/**/*.test.{js,jsx}`; the setup is in `src/test/setup.js` and `vite.config.js` (`test` block).
- `setup.js` mocks `react-chartjs-2` globally, because jsdom has no canvas.
- Mock `react-force-graph-2d` in any test that renders `DependencyGraph`, since it's canvas-based. `pages/GraphPage.test.jsx` has a mock that renders nodes as buttons and exposes each link's colour, dash and tooltip.
- Escape every value inserted into the graph's HTML tooltips (node and link labels) with `escapeHtml` (`src/escapeHtml.js`). Everywhere else, render package-controlled strings as React text; never use `dangerouslySetInnerHTML`.
- Fixtures in `src/test/fixtures/` are real Phase 7 backend outputs, with lists shortened only; their README says how they were made. `src/test/api.js` stubs `fetch` and routes `/api/...` to them.

Phase 7 reports live in `backend/reports/`.
- `report_builder.build_report(result)` returns the `supplyguard-report/1.0` dict. Its section key order is part of the format, package sections are grouped by ecosystem, and e-mail addresses are scrubbed.
- `pdf_renderer.render_pdf(report)` returns PDF bytes (reportlab 4.4.4):
  - title page, table of contents, risk gauge, severity-coloured tables, monospace evidence, footer disclaimer and page numbers;
  - at most 200 findings in the evidence appendix (the JSON has all of them).
- Every package-controlled string goes through `xml.sax.saxutils.escape` before it reaches a `Paragraph`. Code goes into `Preformatted`, and non-Latin-1 characters are shown as `\u{XXXX}`. Never pass raw strings to `Paragraph`.

Python test locations: `backend/test_*.py`, `ml_engines/behavioral/tests/test_*.py`, `ml_engines/maintainer/tests/test_*.py`, `ml_engines/package_acquisition/test_*.py`, `ml_engines/blast_radius/test_*.py`, `ml_engines/common/test_*.py`, `ml_engines/python_deps/test_*.py`, `ml_engines/risk_aggregation/test_risk_aggregator.py`, `ml_engines/risk_aggregation/test_unified_risk.py`, `ml_engines/typosquat/test_detector.py`, `evaluation/test_*.py`, `evaluation/historical/test_harness.py` (synthetic artifacts only), `backend/tests_integration/test_integration_*.py` (Phase 10). The typosquat tests (`ml_engines/typosquat/test_detector.py`, `evaluation/test_transposition_regression.py`) load the real embedding cache and sentence-transformer model, so they're slow and need the model (or network access) on first run.

The root `conftest.py`:
- puts the repo root on `sys.path`;
- points `SUPPLYGUARD_DATA_DIR`/`SUPPLYGUARD_CACHE_DIR` at a temporary directory, so tests never write into `.supplyguard/`;
- sets `SUPPLYGUARD_OFFLINE=1` (unless set), so no test reaches a real registry by accident;
- registers the `network` marker (skipped unless `SUPPLYGUARD_RUN_NETWORK_TESTS=1`), the `slow` marker and (Phase 10) the `integration` marker (skipped unless selected with `-m integration`). Run the live registry tests with `set SUPPLYGUARD_RUN_NETWORK_TESTS=1` and `set SUPPLYGUARD_OFFLINE=0`, then `python -m pytest -m network`;
- sets `SUPPLYGUARD_SCAN_RATE_LIMIT_PER_MINUTE=100000` (unless set).

Test commands:

```powershell
python -m pytest                      # unit (default)
python -m pytest -m integration       # backend/tests_integration: offline v2 scans on a copy of demo/offline_cache
python -m pytest -m slow              # typosquat model / full scans
python -m pytest --cov=backend --cov=ml_engines --cov-report=term
cd frontend; npm run test:e2e         # Playwright (one-time: npx playwright install chromium)
```

- `backend/tests_integration/` (Phase 10): full HTTP-level scans offline under `evaluation.historical.socket_guard.block_network(allow_loopback=True)` (npm, Python, mixed, investigation, reports, 3 concurrent scans with health < 500 ms, restart recovery, an engine degradation matrix per ecosystem). Their `offline_app` fixture monkeypatches `main.current_settings` **before** `build_v2_services`, which captures it.
- Property tests use Hypothesis (`ml_engines/package_acquisition/test_properties.py`, incl. a 500-case random tarball fuzz marked `slow`; `ml_engines/risk_aggregation/test_unified_properties.py`).
- E2E (`frontend/e2e/*.spec.js`, `frontend/playwright.config.js`): `e2e/start-backend.mjs` starts uvicorn on :8010 (offline, temp copy of the demo cache), Vite runs on :5180 with `SUPPLYGUARD_API_URL`; outputs in `frontend/e2e-results/` and `frontend/e2e-report/` (git-ignored).

There's no pytest.ini. `/api/v2` tests build their own services with `main.build_v2_services(settings)` and swap `app.state.v2`. To run the acquisition stage against a fake registry, they monkeypatch `main.acquisition_factory` (see `backend/test_api_v2_acquisition.py`).

Offline demos: `start_demo_offline.bat` uses the committed `demo/offline_cache` (see `demo/README.md`). For other projects, run `python evaluation\tools\seed_cache.py seed --lockfile <lockfile> --with-baselines` once with network access, then scan with `SUPPLYGUARD_OFFLINE=1`.
