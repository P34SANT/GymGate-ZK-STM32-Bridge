@echo off
setlocal EnableExtensions

set "ROOT=%~dp0"
set "TASKNAME=GymGate"
set "VBS=%ROOT%files\gymgate_silent.vbs"
set "EXE=%ROOT%gymgate-win7.exe"
set "SHORTCUT=%PUBLIC%\Desktop\GymGate Dashboard.lnk"

if not exist "%EXE%" set "EXE=%ROOT%gymgate.exe"

net session >nul 2>&1
if errorlevel 1 (
    echo ERROR: Run install.bat as Administrator.
    echo Right-click the file and choose "Run as administrator".
    pause
    exit /b 1
)

if /i "%~1"=="remove" goto :remove
if /i "%~1"=="status" goto :status

if not exist "%EXE%" (
    echo ERROR: gymgate-win7.exe or gymgate.exe was not found beside install.bat.
    pause
    exit /b 1
)
if not exist "%VBS%" (
    echo ERROR: Required launcher was not found:
    echo %VBS%
    echo Keep the files folder beside install.bat and the executable.
    pause
    exit /b 1
)

echo Installing GymGate startup task...
schtasks /Create /F /TN "%TASKNAME%" /TR "wscript.exe //B \"%VBS%\"" /SC ONSTART /DELAY 0001:00 /RU SYSTEM /RL HIGHEST
if errorlevel 1 (
    echo ERROR: Could not create the startup task.
    pause
    exit /b 1
)

echo Creating desktop shortcut...
set "GYMGATE_SHORTCUT=%SHORTCUT%"
set "GYMGATE_ROOT=%ROOT%"
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "$s=(New-Object -ComObject WScript.Shell).CreateShortcut($env:GYMGATE_SHORTCUT);$s.TargetPath=$env:SystemRoot+'\explorer.exe';$s.Arguments='http://127.0.0.1:8787/';$s.WorkingDirectory=$env:GYMGATE_ROOT;$s.Description='Open GymGate Dashboard';$s.Save()"
if errorlevel 1 (
    echo WARNING: The startup task was installed, but the desktop shortcut failed.
) else (
    echo Desktop shortcut: "%SHORTCUT%"
)

schtasks /Run /TN "%TASKNAME%" >nul 2>&1
echo.
echo GymGate is installed and has been started.
echo Dashboard: http://127.0.0.1:8787/
echo Log file:  %ROOT%gymgate.log
echo.
pause
exit /b 0

:remove
echo Removing GymGate...
schtasks /End /TN "%TASKNAME%" >nul 2>&1
schtasks /Delete /TN "%TASKNAME%" /F >nul 2>&1
if exist "%SHORTCUT%" del /F /Q "%SHORTCUT%"
echo GymGate startup task and desktop shortcut were removed.
pause
exit /b 0

:status
schtasks /Query /TN "%TASKNAME%" /V /FO LIST
pause
exit /b %errorlevel%
