@echo off
setlocal
cd /d "%~dp0"
if not exist database mkdir database
if not exist backups mkdir backups
for /f %%i in ('powershell -NoProfile -Command "Get-Date -Format yyyyMMdd-HHmmss"') do set STAMP=%%i
if exist database\nexus.sqlite3 (
  copy /y database\nexus.sqlite3 backups\nexus-backup-%STAMP%.sqlite3 >nul
  echo Backup created: backups\nexus-backup-%STAMP%.sqlite3
) else (
  echo No database exists yet. Start NEXUS once before creating the first backup.
)
pause
