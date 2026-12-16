# SupplyGuard — Final Project Status

## Project
SupplyGuard — AI Supply-Chain Security Platform

## Current Milestone
Final FYP Documentation and Demo Preparation

## Verified Functional Areas

- Dependency file parsing
- Dependency graph construction
- Blast Radius analysis
- Reverse Dependency Impact analysis
- AI Typosquat Detection
- Risk Aggregation V1
- Experimental Risk Scoring V2
- Interactive Dependency Graph
- Backend API integration
- Dynamic frontend dashboard
- Dashboard persistence
- Input validation and controlled error handling

## Evaluation Evidence

- Synthetic Ground-Truth Evaluation: 12/12 passed
- Edge-Case Evaluation: 30/30 passed
- Real Dependency Graph Evaluation: 164/164 passed
- Structural Evaluation Total: 206/206 passed
- Existing Regression Suite: 78 passed
- API Contract Checks: 24/24 passed
- Exact API Graph Comparison: 0 mismatches

## Demo Dataset

Project: dependency_test

- Installed package instances: 82
- Dependency relationships: 143
- Unique package names analyzed: 77
- Typosquat detections: 0

## Blast Radius

- Maximum Blast Radius: 81.71%
- Highest structural reach package: express

## Reverse Impact

- Maximum Reverse Impact: 19.51%
- Highest reverse-impact package: es-errors

## Risk Scoring

- Dependency Reach Score: 63.22
- Reverse Impact Score: 18.19
- Structural Exposure Score: 40.70
- Baseline V1 Score: 37.93
- Experimental V2 Score: 24.42
- Overall Risk Level: LOW

## Important Interpretation

Blast Radius and Reverse Impact are structural dependency metrics.

They do not prove that a package is vulnerable, malicious, or compromised.

The V2 scoring model remains experimental and is used for methodology comparison.

## Remaining Evaluation Work

Unfamiliar legitimate-package Typosquat manual review:

- Approved: 1
- Pending: 59

This remaining evaluation does not block the functional project demo.

---

## Final Status After the Upgrade (Phase 10, 2026-10-30)

Milestone: upgrade Phases 1–10 complete.

- Ecosystems: npm (`package-lock.json` v3) and PyPI (`uv.lock`, `poetry.lock`, `Pipfile.lock`, `requirements.txt`).
- Engines: dependency graph / blast radius / exposure, AI typosquat detection, package acquisition and integrity,
  behavioral code analysis, maintainer trust, unified risk; JSON and PDF reports; router-based dashboard.
- Tests: Python 1,352 passed (30 skipped by design), integration 16 passed, frontend 202 passed, end-to-end 10 passed;
  coverage 94%.
- Audits: pip-audit and npm audit clean after upgrades; 33-threat security review with a test per control.
- Performance: 60 s target met for the demo projects (npm, Python, mixed) and a 169-package PyPI lockfile; not met for
  a 928-package npm lockfile (71.5 s, partial) or a synthetic 5,000-package lockfile (136 s).
- Historical validation: false-positive rate on benign upgrades measured (npm 2/16, PyPI 0/12); detection on real
  malicious artifacts unmeasured (no artifacts available).
- Offline demo: `start_demo_offline.bat`.

Open items: real malicious artifacts for the historical harness; manual review of the unfamiliar-package typosquat
set (above); scan time for very large lockfiles.
