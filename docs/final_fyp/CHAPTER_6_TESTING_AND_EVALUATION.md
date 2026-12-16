# Chapter 6 — Testing and Evaluation

## 6.1 Introduction

This chapter presents the testing and evaluation strategy used to validate
SupplyGuard.

The purpose of testing was not only to confirm that individual functions
execute successfully, but also to verify that the complete dependency-analysis
workflow produces consistent and reproducible results.

The evaluation covered:

- automated regression testing
- manually specified ground-truth graphs
- edge-case graph structures
- real package-lock dependency data
- independent NetworkX comparison
- production API graph verification
- risk-scoring validation
- frontend–backend integration
- API response-contract verification
- dashboard synchronization
- invalid-input handling
- backend stability after errors

SupplyGuard's structural metrics were evaluated as graph-analysis results.
The evaluation does not claim to prove vulnerability or maliciousness.

---

## 6.2 Testing Objectives

The major testing objectives were:

1. Verify correct dependency graph construction.
2. Verify forward dependency traversal.
3. Verify reverse dependency traversal.
4. Confirm BFS and DFS consistency.
5. Validate Blast Radius calculations.
6. Validate Reverse Impact calculations.
7. Validate project-level risk scoring.
8. Confirm API and frontend consistency.
9. Verify controlled handling of invalid input.
10. Preserve evaluation evidence for reproducibility.

---

## 6.3 Automated Regression Testing

The project contains automated tests implemented using Pytest.

These tests cover multiple core components including:

- Blast Radius logic
- dependency graph utilities
- dependency parsing
- Typosquat Detection behavior
- Risk Aggregation
- Experimental V2 scoring
- edge cases and validation behavior

The regression suite was executed after major development changes.

Final observed result:

78 tests passed.

No regression failures were reported during the final validated run.

---

## 6.4 Synthetic Ground-Truth Evaluation

A manually specified dependency graph was created to provide independently
defined expected results.

The graph contained six nodes:

- Application
- A
- B
- C
- D
- E

The relationships were:

Application -> A

Application -> B

A -> C

B -> C

C -> D

E was an isolated node.

Expected reachable dependencies and reverse dependents were defined manually
before executing the SupplyGuard engine.

The evaluation was performed using both BFS and DFS.

---

## 6.5 Ground-Truth Results

The synthetic evaluation produced:

```text
Total cases : 12
Passed      : 12
Failed      : 0
Status      : PASS
```

---

## 6.x Final Testing and Evaluation (Phase 10)

All counts are from runs on 2026-10-30 on the development machine (Intel Core i5-8265U, 15.8 GB RAM, Windows 11,
Python 3.12.10).

### Automated test suites

| Suite | Command | Result |
|---|---|---|
| Python unit tests | `python -m pytest` | 1,352 passed, 30 skipped (16 integration, 14 network tests, run separately) |
| Python integration tests | `python -m pytest -m integration` | 16 passed |
| Frontend unit / component tests | `npm test` | 202 passed (10 files) |
| Frontend lint | `npm run lint` | 0 errors (pre-existing warnings only) |
| Frontend production build | `npm run build` | succeeded |
| End-to-end tests (Playwright, Chromium) | `npm run test:e2e` | 10 passed |

The integration tests run complete offline scans (npm, Python, mixed, investigation mode), report downloads,
three concurrent scans with the health endpoint answering in under 500 ms, restart recovery and an engine
degradation matrix per ecosystem. The end-to-end tests cover dashboard, upload, progress, results, every engine page,
the graph impact panel, PDF and JSON downloads, cancellation and invalid uploads.

### Coverage

`python -m pytest --cov=backend --cov=ml_engines`: **94% line coverage** (19,216 statements, 1,188 missed). Every
module added in the upgrade is at or above 80%. Below 80% are only legacy demo scripts and legacy modules of the
original blast-radius engine (`integration_test.py` 15%, `parse_test.py` 50%, `dependency_parser.py` 52%, `engine.py`
64%, `package_lock_parser.py` 72%), which are exercised through the evaluation scripts rather than unit tests.

### Security review and audits

`docs/upgrade/SECURITY_REVIEW.md` lists 33 threats (malicious uploads and archives, SSRF, resource exhaustion, XSS,
PDF injection, path traversal, log injection, dependency risk) with the control and the passing test for each.
`pip-audit` and `npm audit` were run; the only findings (dev-only `pypdf`, the venv's `pip`, dev-server `vite` and
`source-map-js`) were fixed by version upgrades and both audits now report no known vulnerabilities. A secret scan found
no tokens or keys.

### Performance

See Chapter 7 and `docs/upgrade/PERFORMANCE.md`.

### Regression re-runs of earlier evaluations

| Evaluation | Result file | Result |
|---|---|---|
| Blast radius ground truth | `evaluation/blast_radius_evaluation_20261029_224557_566630.json` | 12/12 passed |
| Typosquat holdout | `evaluation/typosquat_holdout_metrics.json` (re-run: identical) | 60 examples, precision 100%, recall 100%, FPR 0% |
| Historical validation (Phase 9) | `evaluation/historical/results/historical_20261029_224535.json` | identical to `historical_20261029_193847`: pre-registration verified; benign controls npm 2/16, PyPI 0/12 packages at level ≥ medium |
