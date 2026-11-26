@echo off
echo ========================================================
echo Starting PhishGuard AI Frontend (React + Vite + Tailwind)
echo ========================================================
cd frontend
if not exist "node_modules" (
    echo Installing npm dependencies...
    npm.cmd install
)
echo Launching Vite Dev Server on http://localhost:5173 ...
npm.cmd run dev
pause
