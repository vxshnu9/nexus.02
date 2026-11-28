@echo off
setlocal
cd /d "%~dp0"
echo WARNING: Restore replaces the current NEXUS database.
set /p SOURCE=Enter backup file path (example: backups\nexus-backup-20261128-120000.sqlite3): 
if not exist "%SOURCE%" (
  echo Backup file not found.
  pause
  exit /b 1
)
if not exist database mkdir database
if exist database\nexus.sqlite3 copy /y database\nexus.sqlite3 database\nexus-before-restore.sqlite3 >nul
copy /y "%SOURCE%" database\nexus.sqlite3 >nul
if errorlevel 1 (
  echo Restore failed.
  pause
  exit /b 1
)
echo Restore complete. A pre-restore copy was saved as database\nexus-before-restore.sqlite3 (if one existed).
pause
