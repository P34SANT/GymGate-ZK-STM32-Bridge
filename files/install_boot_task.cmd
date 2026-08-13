@echo off
REM ===========================================================================
REM  install_boot_task.cmd — start GymGate automatically at Windows boot,
REM  hidden (no console window), running as SYSTEM so packet capture works.
REM
REM  MUST BE RUN AS ADMINISTRATOR (right-click -> "Run as administrator").
REM
REM  Usage:   install_boot_task.cmd            (install / overwrite the task)
REM           install_boot_task.cmd remove     (delete the task)
REM           install_boot_task.cmd status     (show the task)
REM
REM  Design notes:
REM    * /SC ONSTART      -> fires at boot, no logon required.
REM    * /RU SYSTEM       -> runs in session 0, which has no desktop, so nothing
REM                          is ever visible; also gives the Administrator rights
REM                          WinPcap needs, with no UAC prompt.
REM    * /RL HIGHEST      -> highest privileges available.
REM    * /DELAY 0001:00   -> waits 1 minute after boot so the network adapter has
REM                          an IP. GymGate exits immediately if no interface is
REM                          on the ZK device's subnet; gymgate_silent.vbs also
REM                          retries every 60s, so the delay is belt-and-braces.
REM    * the VBS wrapper  -> hides the window, pins the working directory to the
REM                          exe's folder (otherwise gym.db would be created in
REM                          C:\Windows\System32), logs to gymgate.log, restarts
REM                          the exe if it dies.
REM ===========================================================================

setlocal
set "TASKNAME=GymGate"
set "VBS=%~dp0gymgate_silent.vbs"

REM --- must be elevated ------------------------------------------------------
net session >nul 2>&1
if errorlevel 1 (
    echo ERROR: this must be run as Administrator.
    echo        Right-click install_boot_task.cmd -^> "Run as administrator".
    echo.
    pause
    exit /b 1
)

if /i "%~1"=="remove" goto :remove
if /i "%~1"=="status" goto :status

REM --- install ---------------------------------------------------------------
if not exist "%VBS%" (
    echo ERROR: launcher not found: "%VBS%"
    echo.
    pause
    exit /b 1
)

echo Installing scheduled task "%TASKNAME%"...
echo   launcher: %VBS%
echo.

schtasks /Create /F /TN "%TASKNAME%" ^
  /TR "wscript.exe //B \"%VBS%\"" ^
  /SC ONSTART /DELAY 0001:00 /RU SYSTEM /RL HIGHEST

if errorlevel 1 (
    echo.
    echo Task creation FAILED. Create it by hand instead - see the
    echo "Start at boot" section of README.md for the Task Scheduler GUI steps.
    echo.
    pause
    exit /b 1
)

echo.
echo Installed. GymGate will start hidden on every boot.
echo   start it now without rebooting :  schtasks /Run  /TN "%TASKNAME%"
echo   stop the running instance      :  schtasks /End  /TN "%TASKNAME%"
echo   remove it                      :  install_boot_task.cmd remove
echo   watch what it is doing         :  gymgate.log  (next to the exe)
echo.
echo NOTE: ending the task also leaves gymgate.exe stopped, but if you kill only
echo       gymgate.exe the wrapper restarts it after 60s - end the task instead.
echo.
pause
exit /b 0

REM --- remove ----------------------------------------------------------------
:remove
echo Removing scheduled task "%TASKNAME%"...
schtasks /End    /TN "%TASKNAME%" >nul 2>&1
schtasks /Delete /TN "%TASKNAME%" /F
echo.
echo Removed (any running gymgate.exe was stopped).
echo.
pause
exit /b 0

REM --- status ----------------------------------------------------------------
:status
schtasks /Query /TN "%TASKNAME%" /V /FO LIST
echo.
pause
exit /b 0
