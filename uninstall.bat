@echo off
setlocal EnableExtensions

set "TASKNAME=GymGate"
set "SHORTCUT=%PUBLIC%\Desktop\GymGate Dashboard.lnk"

net session >nul 2>&1
if errorlevel 1 (
    echo ERROR: Run uninstall.bat as Administrator.
    echo Right-click the file and choose "Run as administrator".
    pause
    exit /b 1
)

echo Stopping GymGate...
schtasks /End /TN "%TASKNAME%" >nul 2>&1

echo Removing startup task...
schtasks /Delete /TN "%TASKNAME%" /F >nul 2>&1
if errorlevel 1 (
    echo Startup task was not installed or could not be removed.
) else (
    echo Startup task removed.
)

if exist "%SHORTCUT%" (
    del /F /Q "%SHORTCUT%"
    if errorlevel 1 (
        echo WARNING: Could not remove the desktop shortcut.
    ) else (
        echo Desktop shortcut removed.
    )
) else (
    echo Desktop shortcut was not present.
)

echo.
echo GymGate was uninstalled from Windows startup.
echo The executable, gym.db, and log files were kept.
echo You may delete the installation folder manually if they are no longer needed.
echo.
pause
exit /b 0
