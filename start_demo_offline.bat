@echo off
rem ============================================================
rem SupplyGuard offline demo: no internet needed after setup.
rem Uses the committed demo cache (demo\offline_cache) for the sample
rem projects dependency_test\ (npm) and dependency_test_python\ (PyPI).
rem The typosquat model must already be in the local Hugging Face cache
rem (python ml_engines\typosquat\build_embeddings.py --download-model).
rem ============================================================
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    echo ERROR: .venv not found. See README.md, "Installation on Windows".
    pause
    exit /b 1
)
if not exist "demo\offline_cache\metadata.db" (
    echo ERROR: demo\offline_cache is missing. See demo\README.md.
    pause
    exit /b 1
)
if not exist "frontend\node_modules" (
    echo ERROR: frontend dependencies missing. Run: cd frontend ^&^& npm install
    pause
    exit /b 1
)

rem Scans write analysis results into their cache, so the demo works on a
rem copy and the committed demo\offline_cache stays unchanged.
if not exist ".supplyguard\demo_cache\metadata.db" (
    echo Copying the demo cache to .supplyguard\demo_cache ...
    xcopy "demo\offline_cache" ".supplyguard\demo_cache\" /E /I /Q /Y >nul
)
if not exist ".supplyguard\demo_data" mkdir ".supplyguard\demo_data"

set SUPPLYGUARD_OFFLINE=1
set SUPPLYGUARD_CACHE_DIR=.supplyguard\demo_cache
set SUPPLYGUARD_DATA_DIR=.supplyguard\demo_data
set HF_HUB_OFFLINE=1

echo.
echo   Offline demo
echo   Backend:   http://127.0.0.1:8000  (docs: /docs)
echo   Frontend:  http://localhost:5174
echo   Upload:    dependency_test\package-lock.json
echo              dependency_test_python\uv.lock + pyproject.toml
echo   Close both windows to stop.
echo.

start "SupplyGuard backend (offline demo)" cmd /k ".venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000"
start "SupplyGuard frontend" cmd /k "cd /d frontend && npm run dev"

rem Wait until the backend answers (it loads the AI model first, which
rem can take 30 s or more), at most about 90 s, then open the browser.
echo Waiting for the backend to finish loading...
set /a SG_TRIES=0
:wait_backend
curl.exe -s -o nul http://127.0.0.1:8000/api/v1/health && goto backend_ready
set /a SG_TRIES+=1
if %SG_TRIES% geq 45 goto backend_ready
timeout /t 2 /nobreak >nul
goto wait_backend
:backend_ready
start "" "http://localhost:5174"
