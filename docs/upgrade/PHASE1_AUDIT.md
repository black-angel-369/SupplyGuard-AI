# SupplyGuard Upgrade — Phase 1 Audit (baseline)

This document records the **state of the repository before the Phase 1 changes**, as found on 2026-10-28. Any statement about Phase 1 changes is labelled as such. The Phase 1 completion report records the post-change test results.

Repository root: `SupplyGuard/` (it sits inside `final work strt/` next to `Daigram.png`). It is **not a git repository**, so this audit is based on the files themselves, not on history.

---

## 1. Folder tree

Excluded from the tree: `.venv/`, `frontend/node_modules/`, `dependency_test/node_modules/`, `__pycache__/` and `SupplyGuard.rar` (a 60 MB archive at the root, which was not inspected).

```
SupplyGuard/
├── CLAUDE.md
├── start_backend.bat            # activates .venv, uvicorn backend.main:app :8000 --reload
├── start_frontend.bat           # npm run dev in frontend/ (:5174)
├── scan_response.json           # captured v1 responses (reference only)
├── scan_response_v2.json
├── .vscode/settings.json
├── backend/
│   ├── __init__.py
│   ├── main.py                  # FastAPI app, logging, config, engines, run_scan()
│   ├── schemas.py               # ScanResponse (SRS Appendix C)
│   ├── requirements.txt / requirements-dev.txt
│   └── test_hardening.py, test_logging.py, test_scan_contract.py, test_scan_validation.py
├── ml_engines/                  # no __init__.py files (namespace packages)
│   ├── blast_radius/
│   │   ├── package_lock_parser.py, dependency_parser.py, graph_utils.py, engine.py
│   │   ├── dependency_input.py, integration_test.py, parse_test.py, sample_package.json  (demo scripts)
│   │   └── test_dependency_parser.py, test_engine.py, test_graph_utils.py,
│   │       test_package_lock_parser.py, test_real_blast_radius.py, test_real_dependency_graph.py
│   ├── typosquat/
│   │   ├── detector.py, build_embeddings.py, build_package_lists.py, migrate_embeddings_cache.py
│   │   ├── embeddings.npy (15.4 MB), reference_names.json, top5000_npm.txt, top5000_pypi.txt
│   │   ├── embeddings_cache.pkl (15.7 MB, legacy pickle)
│   │   └── test_detector.py
│   └── risk_aggregation/
│       ├── risk_aggregator.py
│       └── test_risk_aggregator.py
├── frontend/
│   ├── package.json, vite.config.js, .oxlintrc.json, index.html
│   └── src/
│       ├── main.jsx, App.jsx, ScanPage.jsx, ScanProgress.jsx, ScanResults.jsx, DependencyGraph.jsx
│       ├── scanApi.js, useBackendHealth.js, escapeHtml.js
│       ├── scan-results/  (useScanResultsModel.js, chartConfig.js, formatters.js, exportReport.js,
│       │                   RiskSummary, ScoreComparison, InterpretationNotes, ExecutiveSnapshot,
│       │                   ResultsTabs, PackagesTab, EngineStatusTab, PackageDetailModal,
│       │                   NextActionCard, ResultsHeader, GraphErrorBoundary,
│       │                   overview/*, summary/*)
│       ├── App.test.jsx, ScanPage.test.jsx, escapeHtml.test.js, test/setup.js
│       └── *.css
├── evaluation/                  # scripts, datasets, result JSON/CSV, pytest tests
│   ├── evaluate_*.py, build_unfamiliar_dataset.py, collect_provenance.py, compare_api_graph.py,
│   │   create_holdout_dataset.py, diagnose_typos.py, prepare_review_queue.py, review_package.py,
│   │   repair_invalid_review.py, run_evidence.py, validate_typosquat_dataset.py
│   └── test_blast_radius_direction.py, test_scoring_v2.py,
│       test_transposition_regression.py, test_typosquat_aggregation.py
├── dependency_test/             # sample npm project: package.json, package-lock.json (v3, 82 packages)
└── docs/final_fyp/              # report chapters, architecture/SUPPLYGUARD_ARCHITECTURE.md, evidence/
```

There was no root `.gitignore`; `frontend/.gitignore` exists. There was no `conftest.py` or pytest config.

---

## 2. Endpoints (baseline)

| Method | Path | Handler | Notes |
|---|---|---|---|
| GET | `/` | `root()` | `{status, service, version}` |
| GET | `/api/v1/health` | `health_check()` | `{status: "healthy", service, engines: {typosquat, blast_radius, dependency_graph, risk_aggregation}}`; each is `"ready"` or `"unavailable"` |
| POST | `/api/v1/scan` | `scan_dependency_file()` → `run_scan(file)` | multipart field `file`; `response_model=ScanResponse`; error bodies `{detail}` for 400/413/500/503 |
| GET | `/docs`, `/openapi.json` | FastAPI | |

`scan_dependency_file` is a plain `def`, so FastAPI runs it in the threadpool. It sets a 12-hex `current_scan_id` for log correlation. `run_scan()` was a single ~880-line function that ran every stage inline.

Error responses of `/api/v1/scan` at baseline (exact text):

| Status | Detail |
|---|---|
| 400 | `No file was provided.` |
| 400 | `Please upload a file named package-lock.json.` |
| 413 | `Uploaded file is too large. The maximum size is {10 MB \| N bytes}.` |
| 400 | `Uploaded file is empty.` |
| 400 | parser `ValueError` message (e.g. `Unsupported lockfileVersion: 2. This parser currently supports version 3 only.`), which **echoes lockfile values** and is returned but never logged |
| 500 | `The AI Typosquat Engine failed while analyzing the dependency file.` |
| 503 | `The AI Typosquat Engine is currently unavailable.` |
| 503 | `The Risk Aggregation Engine is currently unavailable.` |
| 500 | `The Risk Aggregation Engine failed while calculating the overall security risk.` |
| 500 | `An internal error occurred while analyzing the dependency file.` |

---

## 3. Engine APIs (public functions and signatures)

### ml_engines/blast_radius/package_lock_parser.py
- `get_package_name_from_path(package_path) -> str`
- `get_dependency_map(package_info, key) -> dict`, `get_string_field(info, key, default)`, `get_flag(info, key) -> bool`
- `parse_package_lock(file_path, max_packages=None) -> dict` — the file must be named `package-lock.json`
- `parse_package_lock_bytes(content, max_packages=None) -> dict` — UTF-8 + JSON decoding
- `parse_package_lock_data(data, max_packages=None) -> dict` — returns `{project_name, lockfile_version, packages, dependencies{path: {package_name, dependencies, optional_dependencies, peer_dependencies}}, package_metadata{path: {name, version, resolved, integrity, dev, optional, dev_optional, direct, dependency_type, package_path}}, direct_dependencies}`
- `print_dependency_tree(result)` (CLI helper)

### ml_engines/blast_radius/graph_utils.py
- `create_dependency_graph(dependencies) -> nx.DiGraph` — edges package → dependency, `edge_type` prod/optional/peer, `graph.graph["unresolved_dependencies"]`
- `resolve_dependency_path(package_path, dependency_name, dependencies) -> str | None` (npm upward lookup)
- `get_reachable_nodes_bfs/dfs(graph, package) -> set`, `get_reverse_reachable_nodes_bfs/dfs(graph, package) -> set`
- `calculate_reachability_percentage(graph, package, method="bfs")`, `calculate_reverse_impact_percentage(graph, package, method="bfs")`
- `get_dependency_summary(graph) -> {total_nodes, total_dependencies}`

### ml_engines/blast_radius/engine.py — `BlastRadiusEngine(graph=None)`
- `add_dependency(package, dependency)`, `get_reachable_nodes(package, method="bfs")`
- `calculate_blast_radius(package, method="bfs") -> {package, package_name, reachable_nodes, total_nodes, blast_radius, risk_band, method}`
- `get_risk_band(blast_radius)`: >50 Critical, ≥30 High, ≥10 Medium, else Low
- `analyze_packages(packages=None, method="bfs")` (sorted by blast_radius, descending)
- `get_impacted_nodes`, `calculate_impact_radius`, `analyze_impact_packages(packages=None, method="bfs")`
- `compare_traversal_methods(package)`
- module-level `print_results(results)`

### ml_engines/blast_radius/dependency_parser.py
- `parse_package_json(file_path)`, `print_package_summary(result)`. Legacy/demo; the API does not use it.

### ml_engines/typosquat/detector.py
- Constants: `MODEL_NAME = "all-MiniLM-L6-v2"`, `MODEL_REVISION = "1110a243…"`, `SIMILARITY_THRESHOLD = 0.85`, `HIGH_SIMILARITY_THRESHOLD = 0.90`, `SUPPORTED_ECOSYSTEMS = ("npm", "pypi")`
- `ModelNotAvailableError(RuntimeError)`
- `load_reference_data(names_file, embeddings_file)`, `save_reference_data(...)`, `load_pinned_model(model_name, revision)` (local Hugging Face cache only)
- `TyposquatDetector(ecosystem="npm", names_file, embeddings_file, model_name, model_revision, threshold)`
  - `detect(package_name, top_k=5) -> list[detection]`
  - `detect_batch(package_names, top_k=5) -> list[{package, suspicious, detections[...]}]`

### ml_engines/risk_aggregation/risk_aggregator.py — `RiskAggregator(blast_weight=0.60, typosquat_weight=0.40)`
- `calculate_blast_radius_score(blast_results)`, `calculate_typosquat_score(typosquat_data)`, `calculate_overall_score(blast, typo)`
- `get_risk_level(score)`: LOW <40, MEDIUM 40–69.99, HIGH 70–89.99, CRITICAL 90–100
- `build_risk_summary(...)`, `analyze(top_dependencies, typosquat_data) -> RiskSummary dict`
- `compare_scoring_models(blast_results, impact_results, typosquat_data) -> ScoringV2 dict`

---

## 4. Response contract summary (`/api/v1/scan`, `backend/schemas.py`)

The top-level keys, in this order (checked by `test_scan_contract.py`): `status` ("success"), `message`, `file{filename, size}`, `project{name, lockfile_version, direct_dependencies, transitive_dependencies}`, `dependency_graph{total_packages, total_relationships, nodes[], edges[]}`, `dependency_statistics{total, direct, transitive, unresolved_dependencies{count, items≤50, truncated}}`, `blast_radius{analysis_method, packages_analyzed, risk_distribution, top_dependencies[10]}`, `impact_analysis{analysis_method, description, packages_analyzed, top_impacted_packages[10]}`, `typosquat{engine, threshold, packages_checked, suspicious_packages, clean_packages, total_detections, findings[]}`, `risk_summary{overall_score, risk_level, components{blast_radius, typosquat}}`, `scoring_v2{model_version, baseline, experimental, score_difference, methodology_note}`, `analysis_stage{7 × "complete"}`.

- Graph node: `id, name, version, direct, dependency_type, dev, optional, blast_radius, risk_band, reachable_nodes, total_nodes, impact_radius, impacted_nodes, impact_band`.
- Graph edge: `source` (package), `target` (dependency), `edge_type`.
- The models allow extra fields, but `test_scan_contract.py` fails on any undeclared field and checks that the served response equals the raw pipeline output.

**Reference files:**
- `scan_response.json` predates `scoring_v2` and the edge types.
- `scan_response_v2.json` is **stale**. Compared with the live response for `dependency_test/package-lock.json`, it lacks `dependency_graph.edges[].edge_type`, the whole `dependency_statistics.unresolved_dependencies` object and `scoring_v2.experimental.risk_level`. Its other paths match the current shape.

As instructed, neither file was regenerated. The live response is the reference: Phase 1 captured it before the refactor and compared it byte for byte afterwards.

---

## 5. Baseline test results

Run on Windows 11, Python 3.12.10 (`.venv`), before any Phase 1 change.

**Python, `python -m pytest`: 156 passed, 0 failed, 0 skipped (48.9 s).** The sentence-transformer model `all-MiniLM-L6-v2` is in the local Hugging Face cache, so the typosquat tests ran for real; no test failed or was skipped because of a missing model.

| File | Tests |
|---|---|
| backend/test_hardening.py | 15 |
| backend/test_logging.py | 15 |
| backend/test_scan_contract.py | 10 |
| backend/test_scan_validation.py | 6 |
| evaluation/test_blast_radius_direction.py | 4 |
| evaluation/test_scoring_v2.py | 4 |
| evaluation/test_transposition_regression.py | 2 |
| evaluation/test_typosquat_aggregation.py | 4 |
| ml_engines/blast_radius/test_dependency_parser.py | 9 |
| ml_engines/blast_radius/test_engine.py | 6 |
| ml_engines/blast_radius/test_graph_utils.py | 15 |
| ml_engines/blast_radius/test_package_lock_parser.py | 12 |
| ml_engines/risk_aggregation/test_risk_aggregator.py | 30 |
| ml_engines/typosquat/test_detector.py | 24 |
| **Total** | **156** |

**Frontend, `npm test` (Vitest 5.0.5): 3 files, 48 passed, 0 failed.**

**Frontend, `npm run lint` (oxlint): exit code 0, 0 errors, 8 warnings.** The warnings were already there:
- 6 × `react-hooks(exhaustive-deps)` (`useScanResultsModel.js` lines 314–316 and 517, `DependencyGraph.jsx` line 160 twice)
- 2 × `no-unused-vars` (`App.jsx:168 totalRelationships`, `DependencyGraph.jsx:99 neighborsMap`)

---

## 6. SRS feature classification

The source is `docs/final_fyp/CHAPTER_3_REQUIREMENTS_AND_SYSTEM_ANALYSIS.md`. Status values: implemented / partial / missing / broken / **new** (outside the SRS and added in Phase 1).

| ID | Requirement | Status | Evidence |
|---|---|---|---|
| FR-01 | Upload `package-lock.json`, reject other names | implemented | `main.run_scan` filename check (case-insensitive basename); `ScanPage.jsx` upload; `test_scan_contract.py` |
| FR-02 | Validate structure, v3 only, controlled errors | implemented | `package_lock_parser.parse_package_lock_data` (`lockfileVersion != 3` → ValueError, `packages` checks); `test_scan_validation.py` |
| FR-03 | Extract path, name, version, declared dependencies | implemented | `parse_package_lock_data` → `dependencies` / `package_metadata`; `test_package_lock_parser.py` |
| FR-04 | Direct vs transitive | implemented | root `dependencies/devDependencies/optionalDependencies` + top-level path rule (`is_direct`), `dependency_type`; `test_package_lock_parser.py::test_single_installed_package_parses` |
| FR-05 | Directed graph, Package → Dependency | implemented | `graph_utils.create_dependency_graph`; `evaluation/test_blast_radius_direction.py` |
| FR-06 | Blast Radius, start node excluded | implemented | `get_reachable_nodes_bfs` (`visited.discard(package)`), `BlastRadiusEngine.calculate_blast_radius`; `test_graph_utils.py`, `test_engine.py` |
| FR-07 | Blast Radius risk bands | implemented | `BlastRadiusEngine.get_risk_band` |
| FR-08 | Reverse dependency impact | implemented | `get_reverse_reachable_nodes_bfs`, `analyze_impact_packages`; `test_blast_radius_direction.py::test_dependency_and_reverse_impact` |
| FR-09 | BFS and DFS | implemented (engine); API uses BFS only | `get_reachable_nodes_dfs`, `compare_traversal_methods`; `test_graph_utils.py::test_dfs_reachable_nodes`, `test_bfs_dfs_consistency` |
| FR-10 | Unique names for typosquat | implemented | de-duplication loop in `run_scan` (stage 16) |
| FR-11 | AI-assisted typosquat detection | implemented, but availability is **partial** | `TyposquatDetector.detect_batch`; `test_detector.py`. When the model is missing, the whole scan fails with 503 (see 7.4) |
| FR-12 | Baseline V1 score (60/40) | implemented | `RiskAggregator.analyze`; `test_risk_aggregator.py` |
| FR-13 | Experimental V2 score | implemented | `RiskAggregator.compare_scoring_models`; `evaluation/test_scoring_v2.py` |
| FR-14 | Overall risk levels | implemented | `RiskAggregator.get_risk_level` / `RISK_LEVELS` |
| FR-15 | Scan summary display | implemented | `scan-results/summary/*`, `RiskSummary.jsx`, `ExecutiveSnapshot.jsx` |
| FR-16 | Interactive dependency graph | implemented | `DependencyGraph.jsx` (`react-force-graph-2d`), `overview/DependencyGraphPanel.jsx` |
| FR-17 | Blast Radius results display | implemented | `overview/BlastRadiusTable.jsx` |
| FR-18 | Reverse impact display | implemented | `overview/ReverseImpactTable.jsx` |
| FR-19 | Typosquat results display | implemented | `overview/TyposquatSection.jsx` |
| FR-20 | V1/V2 comparison display | implemented | `ScoreComparison.jsx` |
| FR-21 | Latest scan persisted in the browser | implemented | `App.jsx` localStorage keys `supplyguard_latest_scan`, `supplyguard_latest_file`; `App.test.jsx` |
| FR-22 | Invalid input handled without crashing | implemented | `run_scan` ValueError → 400; `test_scan_validation.py::test_health_after_invalid_uploads` |
| FR-23 | Health endpoint | implemented | `GET /api/v1/health`; `useBackendHealth.js` |
| NFR-01 | Usability | partial | labelled metrics exist, but the progress screen is indeterminate (`ScanProgress.jsx`, "indeterminate" bar) |
| NFR-02 | Performance | partial | the endpoint runs in the threadpool so health stays responsive (`test_hardening.py::test_health_responds_while_scan_is_running`); the request is still synchronous, with no progress or jobs |
| NFR-03 | Reliability | partial | invalid files are handled; a missing typosquat model makes **every** scan fail with 503 |
| NFR-04 | Maintainability (modular) | partial | engines are modular, but `run_scan()` was a monolithic ~880-line function |
| NFR-05 | Testability | implemented | 156 Python + 48 frontend tests |
| NFR-06 | Evidence integrity | implemented | evaluation scripts write timestamped files and record input sha256 (`evaluate_blast_radius.py::sha256`, `run_evidence.py`) |
| NFR-07 | Explainability | implemented | `InterpretationNotes.jsx` ("structural exposure alone is not proof of …"); the `impact_analysis.description` text |
| NFR-08 | Input-handling security | implemented | size cap (413), package cap (400), in-memory parsing, no lockfile content in logs (`test_logging.py`) |
| NFR-09 | Consistency | implemented | `test_scan_contract.py` (served == raw pipeline output) |
| NFR-10 | Portability | implemented | pinned `requirements*.txt` for Python 3.12, `start_*.bat` |
| — | Python (PyPI) lockfile support | **new** (Phase 1) | missing at baseline; Phase 1 adds `ml_engines/python_deps/` (uv.lock, poetry.lock, Pipfile.lock, requirements*.txt) |
| — | Asynchronous job API, scan history | **new** (Phase 1) | missing at baseline; Phase 1 adds `/api/v2` |
| — | Behavioral / maintainer / package-acquisition engines | missing | planned for later phases; reported as `not_configured` |

No SRS feature was found **broken** (each one works as specified when its dependencies are present). FR-11 and NFR-03 are classified partial because of the availability issue in 7.4.

---

## 7. Known inconsistencies

1. **Lockfile versions (v2/v3 documentation mismatch).** `CLAUDE.md` said the parser handles "lockfile v2/v3". The code (`parse_package_lock_data`) rejects anything other than `lockfileVersion == 3`, which is what SRS FR-02 specifies ("supports package-lock.json version 3"). *Phase 1:* CLAUDE.md now says "v3 only"; parser behavior is unchanged.
2. **Dropped `hasInstallScript`.** The parser kept `resolved` and `integrity` but discarded `hasInstallScript`, `license`, `bin` and `engines`, which the planned behavioral and integrity engines need. *Phase 1:* these are added to `package_metadata` as `has_install_script`, `license`, `has_bin` (presence only) and `engines`. They are not added to the v1 response.
3. **Legacy pickle.** `ml_engines/typosquat/embeddings_cache.pkl` (15.7 MB) sat next to the runtime data. A grep shows that no runtime code loads it: `detector.py` uses `embeddings.npy` with `np.load(allow_pickle=False)`, and only the one-time CLI `migrate_embeddings_cache.py` unpickles it. *Phase 1:* the file moved to `ml_engines/typosquat/legacy/embeddings_cache.pkl`, which is git-ignored. The migration script's path was updated. The file must not be shipped, because unpickling can execute code.
4. **503 hard failure without the typosquat model.** If `TyposquatDetector()` fails at startup (`ModelNotAvailableError`, missing reference data), `typosquat_detector` is `None`, and every `/api/v1/scan` returns 503, even though parsing, graph and Blast Radius work. *Phase 1:* v1 keeps this contract unchanged. `/api/v2` instead marks the typosquat stage `unavailable`, completes the scan and reports `engines.typosquat.status = "unavailable"`.
5. **Indeterminate progress UI.** `ScanProgress.jsx` shows only elapsed time, because the backend reported no stages (its comment says so). *Phase 1:* `/api/v2` exposes real per-stage progress. The frontend is not changed in this phase.
6. **Stale `scan_response_v2.json`** (see section 4).
7. **CLAUDE.md pipeline wording.** It said "save to temp dir → parse_package_lock", but the code parses in memory with `parse_package_lock_bytes`, as another CLAUDE.md paragraph correctly states. *Phase 1:* corrected.
8. **CLAUDE.md model download claim.** One paragraph said the first `TyposquatDetector()` "downloads all-MiniLM-L6-v2 if it isn't cached". Another said it loads from the local cache only and raises `ModelNotAvailableError`. The code (`load_pinned_model`) does the latter. This is noted for the report; Phase 1 does not change it.
9. **Not a git repository**, and there was no root `.gitignore`. *Phase 1:* added a root `.gitignore` (`.supplyguard/`, the legacy pickle, Python caches, evaluation backups).

---

## 8. Ecosystems

| Ecosystem | Baseline | Phase 1 |
|---|---|---|
| npm (`package-lock.json` v3) | implemented (v1 API) | unchanged in v1; also served by `/api/v2` |
| PyPI | **missing** for scanning. The typosquat detector already holds PyPI reference names (`TyposquatDetector(ecosystem="pypi")`), but the API used npm only. | **new**: uv.lock, poetry.lock, Pipfile.lock and requirements*.txt parsers, a Python graph builder and v2 multi-file scans. PyPI typosquat detection is not wired into the API yet (reported as `not_configured`). |
