@echo off
echo ============================================================
echo Starting SupplyGuard Backend Server (FastAPI / Uvicorn)...
echo ============================================================
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    echo ERROR: .venv not found. See README.md, "Installation on Windows".
    pause
    exit /b 1
)

rem Online mode: clear any offline flag inherited from the shell.
set SUPPLYGUARD_OFFLINE=
set SUPPLYGUARD_SCAN_BUDGET_SECONDS=400
if not exist ".supplyguard\data" mkdir ".supplyguard\data"
if not exist ".supplyguard\cache" mkdir ".supplyguard\cache"

echo.
echo   API:       http://127.0.0.1:8000
echo   API docs:  http://127.0.0.1:8000/docs
echo   Frontend:  http://localhost:5174  (run start_frontend.bat)
echo.
".venv\Scripts\python.exe" -m uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload
pause