# SupplyGuard — Target Architecture (v2)

Status: **Phases 1–6 implemented**.
- Phase 1: stage pipeline, configuration, finding contract, job store, runner, orchestrator, `/api/v2`, npm + PyPI parsing.
- Phase 2: package acquisition (registry metadata, downloads, verified in-memory sources for npm and PyPI; see `ACQUISITION.md`).
- Phase 3: Engine 1, behavioral code analysis and AST version diffing for npm and PyPI (see `BEHAVIORAL_ENGINE.md`).
- Phase 4: Engine 2, maintainer trust and publishing analysis from registry metadata (see `MAINTAINER_ENGINE.md`).
- Phase 5: Engine 3, typosquat improvements: attack-type taxonomy, new pathways, context, PyPI (see `TYPOSQUAT_ENGINE.md`).
- Phase 6: Engine 4, dependency blast radius and attack-impact integration: entry points, root paths, exposure scope, instances, exposure signal, the v2 graph overlay and the impact endpoint (§9).

The unified engine follows in Phase 7.

---

## 1. Components

```
                 ┌───────────────────────── frontend (Vite/React :5174) ─────────────────────────┐
                 │  ScanPage ─ ScanProgress ─ ScanResults            (Phase 1: still uses v1)     │
                 └──────────────┬──────────────────────────────────────────┬──────────────────────┘
                                │ POST /api/v1/scan (sync)                 │ /api/v2/scans (async jobs)
┌───────────────────────────────▼──────────────────────────────────────────▼─────────────────────┐
│ backend/main.py  (FastAPI app, logging, engine singletons, build_v2_services)                   │
│   run_scan() ── thin composition ──┐            backend/api_v2.py (router) ── schemas_v2.py     │
│                                    │                    │                                       │
│ backend/config.py  Settings ◄──────┼────────────────────┤                                       │
│                                    ▼                    ▼                                       │
│ backend/services/                                                                               │
│   scan_pipeline.py   pure stage functions, PipelineError ◄─── shared by v1 and v2               │
│   scan_inputs.py     upload routing (npm / pypi, lockfile / manifest), size and count limits    │
│   orchestrator.py    ScanOrchestrator + StageRegistry ─► stage callables                        │
│   job_runner.py      ThreadPoolExecutor, cancel Event per job, scan-ID log context              │
│   job_store.py       sqlite3 (WAL) at SUPPLYGUARD_DATA_DIR/supplyguard.db                       │
└───────────────┬───────────────────────────────┬────────────────────────────────┬────────────────┘
                │                               │                                │
   ml_engines/blast_radius/          ml_engines/python_deps/           ml_engines/common/
   package_lock_parser, graph_utils,  uv / poetry / Pipfile.lock /     ecosystem.py (Ecosystem,
   engine (BlastRadiusEngine)         requirements parsers, manifests,  normalize_name, PackageRef)
   ml_engines/typosquat/detector      graph_builder                     finding.py (Finding, Evidence)
   ml_engines/risk_aggregation/       (package imports)                 (stdlib only)
   (sibling imports, unchanged)
```

Rules that carry over unchanged:
- Graph direction is **Package → Dependency** in every ecosystem.
- Lockfile contents are never logged or stored.
- No pickle.
- `/api/v1/scan` and its schema are frozen.

---

## 2. Data flow

### `/api/v1/scan` (synchronous, unchanged contract)

```
upload ─► validate_filename ─► read ≤ MAX+1 ─► check_upload_size ─► parse_stage ─► graph_stage
      ─► blast_stage ─► enrichment_stage ─► typosquat_stage ─► aggregation_stage
      ─► serialize_graph_stage ─► build_v1_response ─► ScanResponse
PipelineError(status, detail) ─► HTTPException(status, detail)   (byte-identical messages)
```

### `/api/v2/scans` (asynchronous)

```
POST /api/v2/scans (files[1..5] | file)
  ├─ synchronous: classify names, read within the total budget, build_scan_input (400/413)
  ├─ JobStore.create(names, sizes, sha256s, stage list)  → status "queued"
  ├─ JobRunner.submit(job)  ──► 202 {scan_id, status, links}
  └─ JobStore.prune(SUPPLYGUARD_JOB_RETENTION)

worker thread  [scan=<scan_id>] in every log line
  ScanOrchestrator.run
    for stage in registry:
      cancelled? → JobStore.cancel, stop
      required inputs missing? → required: fail / optional: skipped
      update_stage(running) → stage.run(ctx) → update_stage(completed | unavailable | failed, detail)
    JobStore.complete(result)         (zlib-compressed JSON)

GET /api/v2/scans/{id}           status + stages[] (live progress)
GET /api/v2/scans/{id}/result    409 until completed
POST /api/v2/scans/{id}/cancel   queued → cancelled now; running → stops at the next stage boundary
DELETE /api/v2/scans/{id}        finished scans only
GET /api/v2/scans?limit&offset   history summaries (no stages, no results)
```

On startup, `build_v2_services` marks jobs left `queued`/`running` by a previous process as `failed` with the detail "Interrupted by server restart".

---

## 3. Stage registry

`StageDefinition(name, run, required=True, depends_on=(), optional_depends_on=(), description)`

`StageRegistry.register(stage, before=None)` checks that every dependency names an earlier stage. A new engine registers its stage; it does not edit `ScanOrchestrator.run`.

| # | Stage | Required | Depends on | Per ecosystem | Output |
|---|---|---|---|---|---|
| 1 | `validate` | yes | — | — | ecosystems present, npm upload info |
| 2 | `parse` | yes | validate | npm, pypi | parsed lockfile structures |
| 3 | `graph` | yes | parse | npm, pypi | `nx.DiGraph` + summary |
| 4 | `blast` | yes | graph | npm, pypi | blast / impact results + enrichment |
| 5 | `typosquat` | no | blast | npm, pypi | v1 view (legacy_scan, aggregation) + v2 results (extended pathways, context), package signals, Findings |
| 5a | `package_metadata` | no | blast | npm, pypi | histories (all names), PyPI installed/baseline detail, downloads (all names) |
| 5b | `maintainer` | no | package_metadata | npm, pypi | MaintainerResult per (name, version), maintainer findings, flagged packages, coverage |
| 5c | `package_acquisition` | no | blast (+ typosquat, package_metadata, maintainer) | npm, pypi | deep-scan selections (maintainer-flagged tier), SourcePairs, integrity findings, coverage |
| 5d | `behavioral` | no | package_acquisition | npm, pypi | BehavioralResult per deep-scan target (process pool, 90 s per package), behavioral findings, coverage |
| 5e | `exposure` | no | blast (+ typosquat, maintainer, package_acquisition, behavioral) | ecosystems with a graph | ImpactReports for flagged packages, deep-scan targets and the top 20 by exposure; per-node exposure overview; compact adjacency |
| 6 | `aggregate` | no | blast (+ typosquat, if present) | ecosystems with a graph | risk_summary, scoring_v2 |
| 7 | `serialize` | yes | blast (+ typosquat, package_metadata, maintainer, package_acquisition, behavioral, aggregate) | npm, pypi | final result |

Stage statuses are `pending`, `running`, `completed`, `skipped`, `failed` and `unavailable`. An optional stage that raises `StageUnavailable` (engine not loaded) is recorded as `unavailable`, and the scan continues with an explicit coverage flag. Example: no typosquat model → `engines.typosquat.status = "unavailable"` and `ecosystems.npm.risk.typosquat_coverage = "unavailable"`, so the risk score ran with no typosquat input.

Stored error details are always sanitized:
- `PipelineError.safe_detail`
- parser messages that match a whitelist (lockfile values are replaced; for example, `Unsupported lockfileVersion: <value>.` becomes `Unsupported lockfileVersion.`)
- `LockfileError` messages, which never contain file contents
- otherwise a generic message

Planned additions, each registered as an optional stage between `behavioral` and `aggregate`:
- `integrity`
- Later, `aggregate` will consume their `Finding` lists.

---

## 4. Result shape (`schema_version` `"2.0-phase6"`)

```json
{
  "schema_version": "2.0-phase6",
  "scan_id": "<32 hex>",
  "inputs": [{"name", "ecosystem", "role", "format", "sha256", "size"}],
  "legacy_scan": "<exact v1 ScanResponse> | null",
  "ecosystems": {
    "npm":  {"ecosystem", "input", "project", "graph_available", "direct_dependencies_known",
             "dependency_statistics", "dependency_graph{nodes, edges}", "blast_radius",
             "impact_analysis", "typosquat{status, ...}", "risk{status, typosquat_coverage,
             risk_summary, scoring_v2}", "limitations", "unsupported_sources"},
    "pypi": { ... same keys ... }
  },
  "engines": {"dependency_graph", "blast_radius", "typosquat", "risk_aggregation",
              "behavioral", "maintainer", "package_acquisition":
              {"status", "ecosystems": {"npm": "...", "pypi": "..."}, "detail", "coverage"}},
  "findings": ["<Finding.to_dict()>: Phase 2 integrity, Phase 3 behavioral, Phase 4 maintainer, Phase 5 typosquat findings"]
}
```

- Node IDs in `ecosystems.*` are namespaced as `<ecosystem>::<id>` (`npm::node_modules/express`, `pypi::requests`). The `raw_id` field keeps the original ID, and `legacy_scan` keeps raw npm paths.
- `graph` (Phase 6): every ecosystem's graph as separate components with namespaced ids (no cross-ecosystem edges); nodes are the `dependency_graph` nodes plus `package_name, exposure_signal, exposure_scope, is_entry_point, instances_count, unified_level`; `adjacency` holds a compact per-ecosystem graph for the impact endpoint. `ecosystems.<eco>.dependency_graph` is unchanged.
- `engines.exposure.coverage` (Phase 6): per-ecosystem status / direct and total counts, the terminology block, the exposure formula, the caveat statement and the ImpactReports.
- `engines.typosquat.coverage` (Phase 5): per-ecosystem counts, package signals and the full v2 detections (dismissed ones kept).
- `engines.maintainer.coverage` (Phase 4): counts by status, level and signal status, `flagged_for_deep_scan`, `packages[]` (one `MaintainerResult` without findings each).
- `engines.behavioral.coverage` (Phase 3): `targets, analyzed, baseline_unavailable, source_unavailable, timed_out, errors, cached`, timings, finding counts and `packages[]` (one `BehavioralResult` without findings each; `finding_ids` point into `findings`).
- `legacy_scan` is null when no `package-lock.json` was uploaded or risk aggregation was unavailable.
- `direct` / `dependency_statistics.direct` are `null` when the lockfile cannot tell (`direct_dependencies_known: false`).
- Ecosystems without dependency edges (Pipfile.lock, requirements.txt without `# via` annotations) get `risk.status = "not_applicable"` rather than a misleadingly low structural score.

---

## 5. Ecosystems and inputs

| Upload name | Ecosystem | Role | Graph | Direct dependencies |
|---|---|---|---|---|
| `package-lock.json` (v3) | npm | lockfile | yes | from the root package |
| `uv.lock` | pypi | lockfile | yes | from the editable/virtual root entry |
| `poetry.lock` | pypi | lockfile | yes | needs `pyproject.toml`, else unknown |
| `Pipfile.lock` | pypi | lockfile | **no** (flat list) | needs `Pipfile`, else unknown |
| `requirements.txt`, `requirements-*.txt`, `requirements/*.txt` | pypi | lockfile | only with pip-compile `# via` annotations | `# via -r …`, or `pyproject.toml` |
| `pyproject.toml`, `Pipfile` | pypi | manifest | — | — |

Upload rules:
- 1–5 files per scan, with a total size ≤ `SUPPLYGUARD_MAX_UPLOAD_BYTES`.
- At most one lockfile per ecosystem.
- A manifest needs a PyPI lockfile.
- Each lockfile may list at most `SUPPLYGUARD_MAX_PACKAGES` entries.
- Text-file lines may be at most 64 KB.

Python node IDs are PEP 503 names (one version per name). Locks that pin several versions of a name for different environments keep the first and record `alternate_versions` plus a limitation.

How the Python parsers handle sources and markers:
- `-r`/`-c` includes, `-e` editable installs and VCS/URL/path requirements are recorded in `unsupported_sources`; they are never followed or fetched.
- pip option values (for example index URLs, which can contain credentials) are not stored; only the flag names are.
- Environment markers are stored as text and never evaluated.

---

## 6. Finding contract (`ml_engines/common/finding.py`)

| Field | Type | Rule |
|---|---|---|
| `id` | str | sha256 of `ecosystem\|engine\|package\|version\|category\|<primary evidence file:line:column>`. Computed, not settable; `from_dict` rejects a mismatch |
| `ecosystem` | `Ecosystem` | `npm` (default) or `pypi` |
| `engine` | `Engine` | behavioral, maintainer, typosquat, exposure, integrity |
| `package`, `version`, `category`, `title`, `description` | str | non-empty |
| `severity` | `Severity` | info, low, medium, high, critical |
| `signal_strength`, `confidence` | float | clamped to [0, 1]; NaN, inf, bool and non-numbers raise ValueError |
| `status` | `SignalStatus` | observed, not_observed, unavailable, error |
| `evidence` | list[`Evidence`] | `kind, description, file?, line?, column?, snippet?, data{}`. Snippets are ≤240 characters with control characters removed (except `\n` and `\t`); `data` must be JSON-serializable |
| `baseline_version` | str? | |
| `introduced` | bool? | |
| `recommendations`, `limitations` | list[str] | |

Unknown enum values raise `ValueError`. `to_dict()` / `from_dict()` round-trip losslessly through JSON.

---

## 7. Configuration (`backend/config.py`)

`load_settings()` returns a frozen `Settings` dataclass. Positive-integer variables are validated like `get_positive_int_env`, and an invalid value raises `RuntimeError` at startup.

| Variable | Default | Used by |
|---|---|---|
| `SUPPLYGUARD_CORS_ORIGINS` | localhost/127.0.0.1 on 5173, 5174, 3000 | CORS |
| `SUPPLYGUARD_MAX_UPLOAD_BYTES` | 10485760 | v1 and v2 uploads (v2: total) |
| `SUPPLYGUARD_MAX_PACKAGES` | 20000 | all parsers |
| `SUPPLYGUARD_LOG_LEVEL` | INFO | logging (read in `main.get_log_level`) |
| `SUPPLYGUARD_DATA_DIR` | `<repo>/.supplyguard/data` | job store |
| `SUPPLYGUARD_CACHE_DIR` | `<repo>/.supplyguard/cache` | acquisition cache (created at startup) |
| `SUPPLYGUARD_OFFLINE` | 0 | acquisition: cache only, never touches the network |
| `SUPPLYGUARD_REGISTRY_URL` | https://registry.npmjs.org | npm packuments and tarballs (allowlisted host) |
| `SUPPLYGUARD_HTTP_TIMEOUT_SECONDS` | 15 | registry connect/read timeout |
| `SUPPLYGUARD_FETCH_CONCURRENCY` | 6 | acquisition worker threads |
| `SUPPLYGUARD_DEEP_SCAN_LIMIT` | 50 | sources fetched per scan (split between ecosystems) |
| `SUPPLYGUARD_SCAN_WORKERS` | 2 | job runner |
| `SUPPLYGUARD_MAX_TARBALL_BYTES` | 20971520 | artifact download cap |
| `SUPPLYGUARD_MAX_EXTRACTED_BYTES` | 104857600 | archive decompressed-size cap |
| `SUPPLYGUARD_MAX_ARCHIVE_FILES` | 5000 | archive member cap |
| `SUPPLYGUARD_MAX_PACKUMENT_BYTES` | 67108864 | registry document cap |
| `SUPPLYGUARD_PACKUMENT_TTL_HOURS` | 24 | registry document cache lifetime |
| `SUPPLYGUARD_JOB_RETENTION` | 50 | job store pruning |

Directories are created with `exist_ok` and must resolve inside the configured directory (`ensure_directory`). Relative paths resolve against the repository root. Phase 1 needs no external service. Phase 2 uses public, unauthenticated registry endpoints only: `registry.npmjs.org`, `api.npmjs.org`, `pypi.org`, `files.pythonhosted.org` and `pypistats.org` (see `ACQUISITION.md`). No credentials are used, and with `SUPPLYGUARD_OFFLINE=1` none of them is contacted.

---

## 8. Known limits of the Phase 1 design

- **Single-process runner.** Jobs live in one backend process. Queued and running jobs do not survive a restart (they are marked failed), and several uvicorn workers would each have their own runner over a shared database.
- **Coarse progress.** Progress is reported per stage, not within a stage. Cancellation takes effect at the next stage boundary.
- **Results in memory.** Uploads are held in memory until the job finishes (bounded by the upload limit and the worker count).
- **No PyPI typosquat detection.** The detector supports `ecosystem="pypi"`, but it is not loaded by the API in Phase 1.
- **No frontend for v2.** The frontend still uses `/api/v1/scan`.


---

## 9. Attack-impact analysis (Phase 6, Engine 4)

**Terminology** (graph direction is always Package -> Dependency):

| Term | Meaning | Traversal |
|---|---|---|
| Dependency footprint (forward reach) | what a package pulls in; the Blast Radius metric | successors |
| Reverse impact (who depends on it) | who would load a compromised version of the package | predecessors |
| Entry point | a direct dependency of the project through which the package enters the tree | direct nodes among the reverse dependents (or the node itself) |

The lockfile root (`""`) is not a graph node. Direct dependencies are the nodes whose `package_metadata.direct` is true:
- **npm:** the package is listed in the root entry's `dependencies`, `devDependencies` or `optionalDependencies`, and installed at the top level (no nested `/node_modules/`).
- **PyPI:** the package is declared in the manifest. Without a manifest, `direct` is None and entry points and scope are "unknown".

**ImpactReport** (`ml_engines/blast_radius/impact_paths.py`):
- `reverse_dependents` and `affected_direct_dependencies` (the entry points).
- `root_paths`: up to K = 5 shortest paths, at most 20 on demand. They come from a BFS on the reverse graph, capped at length 30 and 50,000 explored nodes, and each reads entry -> ... -> node with its edge types. A PyPI marker on an optional edge is shown as `condition`.
- `exposure_scope`, which takes the first of these that applies:
  1. **production:** reachable from a non-dev direct dependency over prod/peer edges only;
  2. **development_only:** every entry point is a dev dependency;
  3. **optional_only:** every path has an optional, extra or marker-gated edge;
  4. **unknown:** otherwise.
- `instances`: every node with the same name, for duplicate npm installs. A PyPI name always has one instance.
- `forward_reach` and `reverse_impact`: the existing metrics, unchanged.
- `exposure_signal` = 0.5 × reverse impact share + 0.3 × entry-point share + 0.2 × scope factor (production 1.0, optional_only 0.6, development_only 0.3, unknown 0.5). **Forward reach is not part of it**: it describes what a package pulls in, not who is affected.
- `statement`: *Structural reachability only; does not establish that compromised code executes, is exploitable, or has been compromised.*

**Inputs without a graph.** Pipfile.lock, and requirements.txt without `# via` annotations, get exposure status "unavailable: input format has no dependency graph", with the recommendation to upload uv.lock, poetry.lock or an annotated pip-compile output. No blast radius or impact is computed for them in the exposure engine.

**Impact endpoint.** `GET /api/v2/scans/{id}/impact/{node_id}?k=5` rebuilds the graph from `result.graph.adjacency`, so nothing is re-uploaded.
- The node id must carry an `npm::` or `pypi::` prefix that matches its ecosystem, and must be a node of that graph. Anything else (no prefix, wrong prefix, `../`, more than 600 characters) gets 404.
- An ecosystem without a graph gets 409.
- `k` must be between 1 and 20.

**Verified numbers** (2026-10-29, replacing the figures in `docs/final_fyp/PROJECT_STATUS.md`):

| Evaluation | Result |
|---|---|
| Ground truth | 12/12 |
| Edge cases | 30/30 |
| Real dependency graph | 164/164 |
| Structural total | **206/206 (confirmed)** |
| Exact API graph comparison | **0 mismatches (confirmed)**: 82 nodes, 143 edges |

- The four structural runs after Phase 6 are identical to the runs before it, excluding timestamps (`evaluation/results/before_phase6_*` vs `after_phase6_*`).
- The "78 regression tests" and "24 API contract checks" in PROJECT_STATUS.md are from an earlier snapshot. Today there are 49 blast-radius and direction tests and 10 contract tests (28 assertions) in `backend/test_scan_contract.py`.
- The new impact-path ground truth (`evaluation/evaluate_impact_paths.py`) passes 9/9 cases (63/63 checks).

**Performance** (Windows 11, Python 3.12):

| Graph | `analyze_packages` + `analyze_impact_packages` | All-node exposure overview |
|---|---|---|
| dependency_test (82 nodes) and frontend/package-lock.json (187 nodes) | < 0.01 s | |
| Synthetic 5,000-node DAGs (14.6k edges) | 3.9 s and 7.3 s, under the 10 s threshold, so the existing methods were not changed | 1.0 s with the bitset index |

The bitset index replaces three BFS traversals per node and matches BFS on 20 random 2,000-node DAGs and on cyclic graphs with self-loops.

**Limitations:**
- Structural only: there is no call-graph or code-reachability analysis.
- The view is lockfile-only: bundled or vendored code, runtime `require` and dynamic imports are invisible.
- Python markers are aggregated per package, not per edge.
- Partially known direct status (requirements.txt with some unannotated lines) is treated as unknown for the whole graph.

## Phase 7: unified risk, investigation mode, reports

- Stage `unified` (after `aggregate`, before `serialize`) runs the `unified-v3` model; see `UNIFIED_RISK_MODEL.md`.
- The result schema is `"3.0"` (`UnifiedScanResult`). It adds `scan`, `project`, `packages` and `unified`; `unified.legacy` holds V1/V2 unchanged.
- The soft scan time budget (`SUPPLYGUARD_SCAN_BUDGET_SECONDS`, 55 s) can end a scan as `completed_partial`.
- `POST /api/v2/scans` also accepts a JSON investigation request (≤ 25 named npm / PyPI packages, optional `baseline_version` and `as_of`).
- `GET /api/v2/scans/{id}/report.json` returns a `supplyguard-report/1.0` dict and `/report.pdf` its reportlab PDF rendering. Both return 409 until the scan has a result.
