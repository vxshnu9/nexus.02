@echo off
setlocal
cd /d "%~dp0"
if not exist backend\.venv\Scripts\python.exe (
  echo Run INSTALL_WINDOWS.bat first.
  pause
  exit /b 1
)
for /f "usebackq delims=" %%T in (`backend\.venv\Scripts\python.exe -c "import sys;sys.path.insert(0,'backend');from app.main import TOKEN;print(TOKEN)"`) do set NEXUS_TOKEN=%%T
if "%NEXUS_TOKEN%"=="" (
  echo Could not read the NEXUS pairing token.
  pause
  exit /b 1
)
echo.
echo ==============================================
echo       NEXUS 3.1.6 - OPERATIONS RELIABILITY SERVER
echo ==============================================
echo This computer: http://127.0.0.1:8000
echo Other computers on your Wi-Fi/LAN: http://THIS-PC-IP:8000
echo.
echo Pairing token (enter in NEXUS Settings):
echo %NEXUS_TOKEN%
echo.
echo Keep this window open while using NEXUS.
echo Press Ctrl+C to stop the server.
echo ==============================================
start "NEXUS Dashboard" http://127.0.0.1:8000
set NEXUS_HOST=0.0.0.0
backend\.venv\Scripts\python.exe -m uvicorn app.main:app --app-dir backend --host 0.0.0.0 --port 8000
pause
