# Evaluation Evidence: Re-run Summary

**Run:** 2026-10-26 22:52 UTC (`20261026_225227`) · **Command:** `python -m evaluation.run_evidence` (from `SupplyGuard/`)
**Compared against:** the original evidence in `evaluation/` (runs of 2026-09-18 to 2026-09-22), which this re-run did not modify.

**Why re-run:** two changes could affect the results:
- **Section 4:** the parser now also creates graph edges from `optionalDependencies` and `peerDependencies`, and tags every edge with `edge_type`.
- **Section 8:** the typosquat reference set moved from a pickle to JSON + `.npy`, the model is pinned to revision `1110a243…`, and each detector compares only against names from its own ecosystem (npm or PyPI).

**Result:** all six evaluations pass. No graph count, structural score, risk score or typosquat metric changed. The only differences are new response fields and one metadata count (both explained below).

## Results at a glance

| Evaluation | Old | New | Status |
|---|---|---|---|
| Blast Radius ground truth (synthetic, 6 nodes / 5 edges) | 12 / 12 cases pass | 12 / 12 pass, every case identical | PASS |
| Blast Radius edge cases (cycles, shared, disconnected, self-loop, empty) | 30 / 30 | 30 / 30, every case identical | PASS |
| Real dependency graph (`dependency_test`, BFS / DFS / NetworkX) | 82 nodes, 143 edges, 164 / 164 | 82 nodes, 143 edges, 164 / 164, every case identical | PASS |
| API vs independent graph rebuild | 82 / 82 nodes, 143 / 143 edges, 0 mismatches | 82 / 82 nodes, 143 / 143 edges, 0 mismatches | PASS |
| Typosquat development set (20 rows: 12 npm, 8 PyPI) | 10 TP, 10 TN, 0 FP, 0 FN | identical | PASS |
| Typosquat frozen holdout (60 npm rows) | 30 TP, 30 TN, 0 FP, 0 FN | identical | PASS |

## Sample project (`dependency_test/package-lock.json`, API response)

Old: `evaluation/api_scan_step5125.json`. New: `api_scan_20261026_225227.json`.

| Metric | Old | New |
|---|---|---|
| Graph nodes | 82 | 82 (same node IDs) |
| Graph edges | 143 | 143 (same source→target pairs); `edge_type`: 143 prod, 0 optional, 0 peer |
| Unresolved dependencies | field not present | 0 |
| Direct / transitive packages | 3 / 79 | 3 / 79 |
| Blast Radius bands (Critical / High / Medium / Low) | 1 / 2 / 11 / 68 | 1 / 2 / 11 / 68 |
| V1 overall risk score | 37.93 (LOW) | 37.93 (LOW) |
| V1 components (Blast Radius / typosquat) | 63.22 / 0.0 | 63.22 / 0.0 |
| V2 experimental score | 24.42 (LOW) | 24.42 (LOW) |
| V2 − V1 difference | −13.51 | −13.51 |
| Typosquat: names checked / suspicious / detections | 77 / 0 / 0 | 77 / 0 / 0 |
| Per-node metrics changed (Blast Radius, Reverse Impact, bands, versions, flags) | — | 0 of 82 |

## Typosquat metrics

| Metric | Dev, old | Dev, new | Holdout, old | Holdout, new |
|---|---|---|---|---|
| Accuracy / Precision / Recall / F1 | 1.0 / 1.0 / 1.0 / 1.0 | same | 1.0 / 1.0 / 1.0 / 1.0 | same |
| False-positive rate / Specificity | 0.0 / 1.0 | same | 0.0 / 1.0 | same |
| Correct target in top 5 (recall@5) | 10 / 10 (1.0) | same | 30 / 30 (1.0) | same |
| Reference packages compared against | 10,000 (npm + PyPI mixed) | 10,000 (npm 5,000 used for npm rows, PyPI 5,000 for PyPI rows) | 10,000 (mixed) | 5,000 (npm only) |

Holdout predictions that changed (labels and targets unchanged):

| Package | Top match ecosystem | Detections |
|---|---|---|
| `jsonppath` (→ jsonpath) | pypi → **npm** | 2 → 1 |
| `proise` (→ promise) | pypi → **npm** | 2 → 1 |
| `jsonpzinter` (→ jsonpointer) | npm → npm | 3 → 2 |

## What changed and why

1. **Graph edges (Section 4): no numeric change for this lockfile.** `dependency_test/package-lock.json` declares no `optionalDependencies` and no `peerDependencies` (it has only two `peerDependenciesMeta` entries, which do not create edges). Every edge is therefore a regular dependency, now labelled `edge_type: "prod"`. The node set, the edge set and every Blast Radius / Reverse Impact value are identical, and so are the risk scores built from them. The visible differences are additions only: `edge_type` on each edge, and `dependency_statistics.unresolved_dependencies` (count 0, meaning every dependency resolved to an installed package).

2. **Structural evaluations: unchanged by design.** The ground-truth and edge-case evaluations run the traversal engine on hand-built graphs, and the engine's formulas were not changed. All 12 + 30 cases match the old reports exactly.

3. **Typosquat reference set (Section 8): same metrics, cleaner matches.** The pickle → JSON/`.npy` migration was verified lossless: every stored embedding has cosine 1.000000 to a fresh encoding with the pinned model revision, and the rebuild is byte-identical. So the move from one mixed reference set to per-ecosystem sets is the only change that can affect results.
   - **Holdout:** every row is npm, so it now compares against 5,000 npm names instead of 10,000 mixed names, hence `reference_packages` 10,000 → 5,000.
   - **Holdout matches:** previously, for `jsonppath` and `proise` the top match was the *PyPI* package of the same name, which would tell an npm user their package resembles a PyPI one. Both now match the npm package. The duplicate cross-ecosystem detections are gone (`detection_count` drops by one for `jsonppath`, `proise` and `jsonpzinter`).
   - **Labels:** no classification changed.
   - **Development set:** PyPI rows are now evaluated against the PyPI set and npm rows against the npm set. `evaluate_typosquat.py` was updated in Section 8 to use one detector per ecosystem, otherwise the 8 PyPI rows would have been compared against npm names only. No prediction changed.

4. **API graph comparison now uses a fresh response.** `compare_api_graph.py` pins the hash of the old saved response, so the runner points it at the newly generated `api_scan_20261026_225227.json`. The input lockfile hash is still checked and unchanged (`d4db1239…`).

## Limitations of this evidence

- **Independent rebuilds read regular dependencies only:** both `evaluate_real_dependency_graph.py` and `compare_api_graph.py` rebuild the graph from regular `dependencies` and ignore optional and peer dependencies. That's fine for this lockfile, which has none. On a lockfile with optional or peer dependencies, the production graph would have edges these rebuilds lack, so `compare_api_graph` would report them as extra edges. Extending both rebuilds to read the same three maps would keep them in step with the parser.
- **The synthetic typosquat sets are small** (20 + 60 rows), and perfect scores on them are not an estimate of real-world malicious-package detection.
- **Structural reach and impact** indicate exposure, not confirmed vulnerabilities.

## Files in this directory

| File | Produced by |
|---|---|
| `blast_radius_evaluation_<ts>.json`, `blast_radius_ground_truth_<run>.log` | `evaluate_blast_radius.py` |
| `blast_edge_cases_<ts>.json`, `blast_edge_cases_<run>.log` | `evaluate_blast_edge_cases.py` |
| `real_graph_evaluation_<ts>.json`, `real_dependency_graph_<run>.log` | `evaluate_real_dependency_graph.py` |
| `api_scan_<run>.json` | current backend, scanning `dependency_test/package-lock.json` |
| `api_graph_comparison_<ts>.json`, `api_graph_comparison_<run>.log` | `compare_api_graph.py` (against `api_scan_<run>.json`) |
| `typosquat_dev_metrics_<run>.json`, `typosquat_dev_predictions_<run>.csv`, `typosquat_dev_<run>.log` | `evaluate_typosquat.py` |
| `typosquat_holdout_metrics_<run>.json`, `typosquat_holdout_predictions_<run>.csv`, `typosquat_holdout_<run>.log` | `evaluate_holdout.py` |

`<run>` is the shared run timestamp (`20261026_225227`); `<ts>` is the timestamp each script adds to its own report (`20261026_225242_…`).
