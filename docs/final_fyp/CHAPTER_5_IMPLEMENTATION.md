# Chapter 5 — Implementation

## 5.1 Introduction

This chapter explains the implementation of SupplyGuard and describes how
the major architectural components were converted into a working software
system.

SupplyGuard was implemented as a modular web application consisting of:

- React/Vite frontend
- FastAPI backend
- package-lock.json parser
- NetworkX dependency graph
- Blast Radius Engine
- Reverse Impact Engine
- AI-assisted Typosquat Detection Engine
- Risk Aggregation Engine
- Interactive dependency visualization
- Evaluation and testing scripts

The implementation was designed so that each major analysis component could
be tested independently while still supporting a complete end-to-end scan
workflow.

---

## 5.2 Development Environment

SupplyGuard was primarily developed and tested in a Windows development
environment.

The main technologies used were:

### Backend

- Python
- FastAPI
- Uvicorn

### Frontend

- React
- Vite
- JavaScript
- CSS

### Graph Analysis

- NetworkX

### Machine Learning

- Sentence Transformers
- all-MiniLM-L6-v2

### Testing

- Pytest
- Custom evaluation scripts
- PowerShell verification commands

A Python virtual environment was used to isolate project dependencies.

The backend was executed using the project-specific virtual environment:

```powershell
.\.venv\Scripts\python.exe -m uvicorn backend.main:app --reload
```

---

## 5.x Upgrade Implementation (Phases 1–10)

The original structural scanner was extended in ten phases (details in `docs/upgrade/`):

| Phase | Implementation |
|---|---|
| 1–2 | Asynchronous job API `/api/v2` (sqlite job store, worker threads, stage orchestrator) next to the unchanged `/api/v1/scan`; package acquisition from npm and PyPI (HTTPS host allowlist, integrity verification, in-memory archive readers, offline cache) |
| 3 | Behavioral engine: static analysis of package code (tree-sitter for JS/TS, `ast` for Python) and a diff against the previous version; code is never executed |
| 4 | Maintainer trust engine: publishing-history signals S1–S13 from registry metadata |
| 5 | Typosquat engine extended (look-alike, combosquat, scope confusion; PyPI) |
| 6 | Exposure: reverse impact, entry points and root paths per package |
| 7 | Unified risk model (coverage-aware suspicion and review priority, not CVSS), JSON and PDF reports |
| 8 | Router-based React dashboard with per-engine pages, graph impact panel, report downloads |
| 9 | Offline historical-attack validation harness with pre-registered indicators |
| 10 | Hardening, performance optimization, integration and end-to-end tests, offline demo, final documentation |

Python lockfiles (`uv.lock`, `poetry.lock`, `Pipfile.lock`, `requirements.txt`) are supported alongside npm
`package-lock.json`; one scan can contain both ecosystems.

### Phase 10 implementation

- `backend/security.py`: security headers (nosniff, frame denial, no-store, CSP for HTML), gzip compression, an
  in-memory rate limit on scan submission (HTTP 429), and a log filter that removes control characters from logged
  names.
- Upload guards: JSON nesting ≤ 64 and strings ≤ 1 MB before parsing `package-lock.json`; TOML / Pipfile.lock size and
  depth limits before parsing.
- Performance: banded edit-distance check in typosquat candidate search; bounded PyPI provenance requests; a reserved
  share of the acquisition budget for package sources; shorter cache file names for Windows paths
  (`docs/upgrade/PERFORMANCE.md`).
- Offline demo: committed demo cache (`demo/offline_cache`, about 15 MB) and `start_demo_offline.bat`; Python sample
  project `dependency_test_python/`.
- Tests: integration tests (`backend/tests_integration/`), Playwright end-to-end tests (`frontend/e2e/`), property-based
  tests with Hypothesis, benchmark script `evaluation/performance/benchmark_scan.py`.
