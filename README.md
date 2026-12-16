# SupplyGuard

AI-assisted software supply-chain security scanner (Final Year Project). Upload an npm `package-lock.json` and/or a
Python lockfile (`uv.lock`, `poetry.lock`, `Pipfile.lock`, `requirements.txt`) and SupplyGuard:

- builds the dependency graph (Package → Dependency) and computes dependency footprint, reverse impact and exposure;
- detects typosquatting with a sentence-transformer model plus edit-distance and confusion patterns;
- fetches registry metadata and package archives (read in memory, never executed) to check integrity, analyse
  maintainer and publishing history, and statically diff the code of the installed version against its predecessor;
- combines everything into a unified, explainable suspicion and review-priority score with coverage-aware confidence,
  interactive result pages and JSON / PDF reports.

The score is a **heuristic suspicion indicator for deciding what to review first. It is not a CVSS score, not a
vulnerability rating and not proof of maliciousness.** See `docs/upgrade/LIMITATIONS.md`.

Developer documentation: `CLAUDE.md` (architecture, endpoints, configuration, tests) and `docs/upgrade/`.
FYP report: `docs/final_fyp/`.

## Installation on Windows

Requirements: Windows 10/11, **Python 3.12**, **Node.js LTS** (22 or 24) with npm, internet access for the first
setup. Run everything from the `SupplyGuard` folder.

```powershell
# 1. Python environment
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1          # cmd.exe: .venv\Scripts\activate.bat
python -m pip install --upgrade pip==26.2.1
pip install -r backend\requirements-dev.txt   # runtime + test tools (requirements.txt = runtime only)

# 2. Typosquat model (one time, pinned revision; loaded from the local cache afterwards)
python ml_engines\typosquat\build_embeddings.py --download-model

# 3. Frontend
cd frontend
npm install
npx playwright install chromium      # one time, only for the end-to-end tests (npm run test:e2e)
cd ..
```

If PowerShell refuses to run `Activate.ps1`, run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once, or use
`.venv\Scripts\activate.bat` from cmd.exe.

## Running

Two terminals (or double-click the `.bat` files):

```powershell
.\start_backend.bat      # API on http://127.0.0.1:8000  (docs: /docs)
.\start_frontend.bat     # UI  on http://localhost:5174
```

Open http://localhost:5174, choose **New Security Scan**, and upload e.g. `dependency_test\package-lock.json`, or
`dependency_test_python\uv.lock` together with `dependency_test_python\pyproject.toml`. The progress page shows each
analysis stage; the results open when the scan completes. Reports are downloaded from the result pages or
**Security Reports**.

Configuration is through `SUPPLYGUARD_*` environment variables (upload limits, offline mode, cache and data folders,
deep-scan limit, workers, time budget, rate limit); see the table in `CLAUDE.md`.

## User accounts and subscriptions

SupplyGuard uses Supabase Auth for email/password signup and login. To enable it:

1. Create a Supabase project and run [docs/SUPABASE_AUTH_SETUP.sql](./docs/SUPABASE_AUTH_SETUP.sql) in its SQL Editor.
2. Set `VITE_SUPABASE_URL` and `VITE_SUPABASE_ANON_KEY` in `frontend/.env.local` (or your frontend hosting environment).
3. Set `SUPPLYGUARD_SUPABASE_URL`, `SUPPLYGUARD_SUPABASE_ANON_KEY`, and `SUPPLYGUARD_AUTH_REQUIRED=1` in the backend environment. The anon key is public; never put a Supabase service-role key in the frontend.
4. Sign up, confirm the email if Supabase email confirmation is enabled, then promote the first administrator in Supabase SQL Editor:

   ```sql
   update public.profiles
   set role = 'admin', subscription_status = 'active', subscription_plan = 'enterprise'
   where email = 'admin@example.com';
   ```

Administrators can then open **Manage users** and manually assign `free`, `pro`, or `enterprise` access, activate/suspend an account, and optionally set an expiry date. New accounts start pending and cannot scan until activated. There is no payment processing. The backend checks the Supabase session and current subscription on API requests, and each user sees only their own scans. The health endpoint remains public.

## Deploying

Recommended for this project: **Vercel for the frontend + Render (or another persistent Python web service) for the backend**. The FastAPI backend runs background scan workers and stores jobs/results in SQLite, so do not deploy it as a Vercel serverless function. Keep it as one backend instance with persistent storage; local/ephemeral disks lose scan history when the service restarts or redeploys.

### Frontend on Vercel

1. Import the repository in Vercel and set the project **Root Directory** to `frontend`.
2. Use `npm run build` as the build command and `dist` as the output directory.
3. Add these environment variables in the Vercel project settings for Production (and Preview if used):
   - `VITE_SUPABASE_URL` — Supabase Project URL.
   - `VITE_SUPABASE_ANON_KEY` — Supabase anon/publishable key; never use the service-role/secret key.
   - `VITE_SUPPLYGUARD_API_URL` — the backend origin, e.g. `https://your-service.onrender.com` (no trailing slash).
4. Redeploy after setting or changing environment variables; Vite embeds them at build time.

### Backend on Render

1. Create a **Web Service** from the same repository, with the repository root as its Root Directory.
2. Set the build command to `pip install -r backend/requirements.txt`.
3. Set the start command to `python -m uvicorn backend.main:app --host 0.0.0.0 --port $PORT`.
4. Set the health check path to `/api/v1/health`.
5. Attach a persistent disk mounted at `/var/data`, then set `SUPPLYGUARD_DATA_DIR=/var/data/data` and `SUPPLYGUARD_CACHE_DIR=/var/data/cache`.
6. Add backend environment variables:
   - `SUPPLYGUARD_SUPABASE_URL` — same Supabase Project URL.
   - `SUPPLYGUARD_SUPABASE_ANON_KEY` — same anon/publishable key.
   - `SUPPLYGUARD_AUTH_REQUIRED=1`.
   - `SUPPLYGUARD_CORS_ORIGINS=https://your-project.vercel.app` (include any production custom domain; comma-separate explicitly allowed origins).
   - `SUPPLYGUARD_OFFLINE=0`.
7. Deploy, then update the frontend's `VITE_SUPPLYGUARD_API_URL` with the deployed backend origin and redeploy the frontend.

Set Supabase Auth's Site URL and allowed redirect URLs to the deployed frontend origin. The typosquat engine requires its pinned Hugging Face model to be available in the backend's local model cache; provision/download it during the backend image build using the documented `build_embeddings.py --download-model` step, or the engine will report unavailable. The project is computationally heavy, so verify your host's memory/disk limits and retain the persistent disk across deploys.

## Offline demo (no internet)

After the installation steps above (the typosquat model must be downloaded once):

```powershell
.\start_demo_offline.bat
```

It starts both servers with `SUPPLYGUARD_OFFLINE=1` on a copy of the committed demo cache (`demo\offline_cache`,
about 15 MB: registry metadata and package archives for the two sample projects) and opens the browser. Scan
`dependency_test\package-lock.json` and/or `dependency_test_python\uv.lock` + `pyproject.toml`; every engine runs
without network access. Details and how the cache was built: `demo\README.md`.

The Python demo lockfile was generated with uv, outside SupplyGuard, using only packages that publish wheels and
`uv lock --no-build`. **Resolving packages that ship only source distributions can execute their build code**, so
never resolve untrusted projects on a machine you care about. SupplyGuard itself only reads lockfiles.

## Tests

```powershell
python -m pytest                          # unit tests (default; integration and network tests are skipped)
python -m pytest -m integration           # offline end-to-end backend scans on the demo cache
python -m pytest -m slow                  # tests that load the typosquat model / run full scans
$env:SUPPLYGUARD_RUN_NETWORK_TESTS="1"; $env:SUPPLYGUARD_OFFLINE="0"; python -m pytest -m network
python -m pytest --cov=backend --cov=ml_engines --cov-report=term   # coverage

cd frontend
npm test                  # Vitest unit / component tests
npm run lint              # oxlint
npm run build             # production build into frontend\dist
npm run test:e2e          # Playwright: starts an offline backend (:8010) and Vite (:5180) by itself
```

Benchmarks: `python -m evaluation.performance.benchmark_scan` (see `docs/upgrade/PERFORMANCE.md`).
Audits: `python -m pip_audit -r backend\requirements-dev.txt` and `cd frontend; npm audit`.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `/api/v1/scan` returns 503, v2 shows the typosquat engine "unavailable" | The model is not downloaded: `python ml_engines\typosquat\build_embeddings.py --download-model` (needs internet once). |
| Frontend shows "Backend offline" | Start the backend first (`start_backend.bat`); it listens on 127.0.0.1:8000, which Vite proxies. |
| Port 8000 or 5174 already in use | Close the other server, or run uvicorn with `--port 8001` and start Vite with `SUPPLYGUARD_API_URL=http://127.0.0.1:8001`. |
| Scans end `completed_partial` | The 55 s scan budget cut behavioral analysis short (slow network, large lockfile). Raise `SUPPLYGUARD_SCAN_BUDGET_SECONDS` or lower `SUPPLYGUARD_DEEP_SCAN_LIMIT`. |
| HTTP 429 "Too many scans submitted" | More than `SUPPLYGUARD_SCAN_RATE_LIMIT_PER_MINUTE` (default 10) scans in a minute; wait and retry. |
| Registry data missing / "offline" engine statuses | `SUPPLYGUARD_OFFLINE=1` is set, or the registry is unreachable. Online scans need HTTPS access to registry.npmjs.org, pypi.org and files.pythonhosted.org. |
| Antivirus quarantines files under `evaluation\historical\artifacts` | Expected for real malware samples; see `evaluation\historical\README.md`. |
| `npm run test:e2e` says the browser is missing | `npx playwright install chromium` once. |
| Long-path errors | SupplyGuard keeps cache paths short (hashed names); if the repository itself sits in a very deep folder, move it closer to the drive root or enable Windows long paths. |
