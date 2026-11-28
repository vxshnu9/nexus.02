@echo off
setlocal
cd /d "%~dp0"
if not exist "NEXUS-PORTABLE-DEMO\index.html" (
  echo Portable presentation files are missing.
  pause
  exit /b 1
)
start "" "%~dp0NEXUS-PORTABLE-DEMO\index.html"
