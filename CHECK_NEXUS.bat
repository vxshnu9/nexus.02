@echo off
setlocal
cd /d "%~dp0"
if not exist backend\.venv\Scripts\python.exe (
 echo NEXUS is not installed. Run INSTALL_WINDOWS.bat first.
 pause
 exit /b 1
)
backend\.venv\Scripts\python.exe -c "import sys;sys.path.insert(0,'backend');from app.main import app,TOKEN;from app.db import init_db,DB_PATH;init_db();print('NEXUS backend import: OK');print('API version:',app.version);print('Database:',DB_PATH);print('Pairing token configured:',bool(TOKEN))"
if errorlevel 1 echo NEXUS diagnostic failed.
pause
