@echo off
title CyberShield Launcher
echo Starting CyberShield Backend and Frontend...

start "CyberShield Backend (FastAPI)" cmd /k "cd /d "%~dp0backend" && venv\Scripts\python.exe -m uvicorn app.main:app --reload --port 8000"
start "CyberShield Frontend (Next.js)" cmd /k "cd /d "%~dp0frontend" && npm run dev"

echo.
echo Backend:  http://127.0.0.1:8000/docs
echo Frontend: http://localhost:3000
echo.
