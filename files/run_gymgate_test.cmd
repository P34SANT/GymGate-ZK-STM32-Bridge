@echo off
REM ---------------------------------------------------------------------------
REM Double-click launcher for run_gymgate_test.ps1 (the interactive menu).
REM %~dp0 is this file's folder, so the .ps1 next to it is always found.
REM ---------------------------------------------------------------------------
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0run_gymgate_test.ps1"
echo.
pause
