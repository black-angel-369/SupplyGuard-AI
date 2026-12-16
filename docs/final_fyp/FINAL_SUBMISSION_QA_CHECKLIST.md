# SupplyGuard — Final Submission & Demo QA Checklist

## 1. Project Identity

Project Title:

SupplyGuard — AI-Assisted Software Supply-Chain Security Platform

Team Members:

- Muhammad Danyal
- Hassan Nadeem

Project Type:

Final Year Project

---

# 2. Core System Checklist

Before final submission, confirm the following:

- [ ] Frontend starts successfully
- [ ] Backend starts successfully
- [ ] Backend health endpoint responds
- [ ] package-lock.json upload works
- [ ] Valid scan completes successfully
- [ ] Dependency graph renders
- [ ] Blast Radius results display
- [ ] Reverse Impact results display
- [ ] Typosquat results display
- [ ] Baseline V1 score displays
- [ ] Experimental V2 score displays
- [ ] Dashboard updates after scan
- [ ] Dashboard survives browser refresh
- [ ] Invalid input produces controlled error
- [ ] Backend remains online after invalid input

---

# 3. Backend Startup Test

From the SupplyGuard project root:

```powershell
cd "E:\FYP\final work strt\SupplyGuard"
.\.venv\Scripts\python.exe -m uvicorn backend.main:app --reload
```

---

# Phase 10 Final Checks (2026-10-30)

From a fresh clone on Windows (see `README.md`):

| # | Step | Status |
|---|---|---|
| 1 | `py -3.12 -m venv .venv` | verified in the development environment; fresh clone requires manual verification on Windows |
| 2 | `pip install -r backend\requirements-dev.txt` | verified (development environment) |
| 3 | `python ml_engines\typosquat\build_embeddings.py --download-model` | model already cached; requires manual verification on a clean machine |
| 4 | `python -m pytest` | 1,352 passed, 30 skipped |
| 5 | `cd frontend; npm install` | verified (development environment) |
| 6 | `npm test` | 202 passed |
| 7 | `npm run build` | succeeded |
| 8 | Start servers (`start_backend.bat` + `start_frontend.bat`, or `start_demo_offline.bat`) | servers started by the E2E and benchmark runs; double-clicking the `.bat` files requires manual verification on Windows |
| 9 | Upload a sample | verified by E2E tests (npm, Python, mixed) |
| 10 | Download the PDF | verified by E2E and integration tests |

Additional checks:
- [ ] Run `start_demo_offline.bat` with the network disconnected and complete the 10-minute demo.
- [ ] `python -m pytest -m integration` (16 passed on 2026-10-30) and `npm run test:e2e` (10 passed).
- [ ] `python demo\build_manifest.py verify` reports all files verified.
