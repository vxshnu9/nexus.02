@echo off
setlocal
cd /d "%~dp0"
where py >nul 2>nul
if errorlevel 1 (
  echo Python 3.10 or newer is required. Install Python and enable the Python Launcher.
  pause
  exit /b 1
)
py -3 -c "import sys; raise SystemExit(0 if sys.version_info >= (3,10) else 1)"
if errorlevel 1 (
  echo NEXUS requires Python 3.10 or newer.
  pause
  exit /b 1
)
if not exist backend\.venv\Scripts\python.exe py -3 -m venv backend\.venv
call backend\.venv\Scripts\activate.bat
python -m pip install --upgrade pip
if errorlevel 1 goto failed
pip install -r backend\requirements.txt
if errorlevel 1 goto failed
python -c "import sys; sys.path.insert(0,'backend'); from app.main import TOKEN; print('NEXUS pairing token:', TOKEN)"
if errorlevel 1 goto failed
echo.
echo Installation complete. Start NEXUS using START_NEXUS.bat.
pause
exit /b 0
:failed
echo.
echo Installation failed. Check your internet connection and Python installation.
pause
exit /b 1
