' ---------------------------------------------------------------------------
'  gymgate_silent.vbs — run GymGate with NO console window (Windows 7+)
' ---------------------------------------------------------------------------
'  Why this exists: gymgate.exe is a console program, so launching it normally
'  shows a black terminal window. This wrapper starts it with window style 0
'  (hidden) and redirects stdout+stderr into gymgate.log, so the app is silent
'  but you keep every diagnostic line it prints. NO CHANGE TO THE GO CODE IS
'  NEEDED — the exe is unmodified; only how it is launched changes.
'
'  It also:
'    * pins the working directory to the exe's folder, so gym.db and gymgate.log
'      are created NEXT TO THE EXE and not in C:\Windows\System32 (which is what
'      Task Scheduler would otherwise do — DatabaseFile is a relative path);
'    * restarts the exe if it exits. GymGate calls log.Fatal and quits when no
'      network interface shares the ZK device's subnet, which is exactly what
'      happens if it launches at boot before the NIC has an IP. Retrying every
'      RETRY_SECONDS rides out that race, and also recovers from a later crash;
'    * rotates gymgate.log at MAX_LOG_BYTES, keeping one .old copy, so an
'        unattended box can't fill its disk (with the STM32 unplugged GymGate
'        prints "No STM32 found; retrying..." twice a second).
'
'  Usage:
'      wscript.exe //B "C:\GymGate\files\gymgate_silent.vbs"
'
'  To stop it: end the gymgate.exe process (and wscript.exe, or it will restart
'  the exe) in Task Manager, or stop the scheduled task — see the README.
'  Note packet capture needs Administrator, so launch this elevated (the
'  scheduled task in install_boot_task.cmd runs as SYSTEM, which satisfies that).
' ---------------------------------------------------------------------------

Option Explicit

Const RETRY_SECONDS = 60
Const MAX_LOG_BYTES = 5242880          ' 5 MB

Dim fso, shell, scriptDir, rootDir, exePath, logPath, oldLogPath, cmdLine

Set fso   = CreateObject("Scripting.FileSystemObject")
Set shell = CreateObject("WScript.Shell")

' This script lives in files\; the exe sits one level up in the repo/install root.
scriptDir = fso.GetParentFolderName(WScript.ScriptFullName)
rootDir   = fso.GetParentFolderName(scriptDir)

' Prefer the Windows 7 build, fall back to the plain one.
exePath = fso.BuildPath(rootDir, "gymgate-win7.exe")
If Not fso.FileExists(exePath) Then
    exePath = fso.BuildPath(rootDir, "gymgate.exe")
End If

If Not fso.FileExists(exePath) Then
    ' Nothing to run; don't spin forever.
    WScript.Quit 1
End If

logPath    = fso.BuildPath(rootDir, "gymgate.log")
oldLogPath = fso.BuildPath(rootDir, "gymgate.log.old")

' gym.db is opened by relative path, so the working directory decides where it
' lands. Pin it to the exe's folder.
shell.CurrentDirectory = rootDir

Do
    RotateLog

    ' cmd /c ""<exe>" >> "<log>" 2>&1"   — the outer quotes are what let cmd
    ' handle an exe path containing spaces together with the redirection.
    cmdLine = "cmd /c " & Chr(34) & Chr(34) & exePath & Chr(34) & _
              " >> " & Chr(34) & logPath & Chr(34) & " 2>&1" & Chr(34)

    ' 0 = hidden window, True = block until the exe exits.
    shell.Run cmdLine, 0, True

    ' Exited (boot-time NIC race, crash, or manual kill). Pause, then retry.
    WScript.Sleep RETRY_SECONDS * 1000
Loop

' Keep gymgate.log bounded: once it passes MAX_LOG_BYTES it becomes .old
' (replacing any previous .old) and a fresh log starts.
Sub RotateLog
    On Error Resume Next
    If fso.FileExists(logPath) Then
        If fso.GetFile(logPath).Size > MAX_LOG_BYTES Then
            If fso.FileExists(oldLogPath) Then fso.DeleteFile oldLogPath, True
            fso.MoveFile logPath, oldLogPath
        End If
    End If
End Sub
