@echo off
echo ========================================================
echo Starting PhishGuard AI Backend Server (FastAPI + SQLite)
echo ========================================================
cd backend
if not exist "venv\Scripts\python.exe" (
    echo Creating virtual environment...
    python -m venv venv
    call venv\Scripts\activate.bat
    pip install -r requirements.txt
) else (
    call venv\Scripts\activate.bat
)
echo Running Uvicorn on http://127.0.0.1:8000 ...
python -m uvicorn main:app --host 127.0.0.1 --port 8000 --reload
pause
