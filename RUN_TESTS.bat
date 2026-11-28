@echo off
setlocal
cd /d "%~dp0"
if not exist backend\.venv\Scripts\python.exe (
  echo Install NEXUS first with INSTALL_WINDOWS.bat.
  pause
  exit /b 1
)
backend\.venv\Scripts\python.exe -m py_compile backend\app\*.py
if errorlevel 1 goto failed
backend\.venv\Scripts\python.exe -m pytest -q
if errorlevel 1 goto failed
echo.
echo NEXUS validation completed successfully.
pause
exit /b 0
:failed
echo.
echo Validation failed. Copy the error details before requesting support.
pause
exit /b 1
