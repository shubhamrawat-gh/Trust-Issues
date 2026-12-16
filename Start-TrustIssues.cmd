@echo off
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" goto missing
if not exist "out\index.html" goto missing
echo Open http://127.0.0.1:8341/ in your browser. Press Ctrl+C to stop.
".venv\Scripts\python.exe" -m uvicorn server.main:app --host 127.0.0.1 --port 8341 --no-access-log
pause
exit /b
:missing
echo Create .venv with python -m venv .venv and install requirements.txt using its pip.
echo Configure .env locally, then run npm ci and npm run build.
pause
