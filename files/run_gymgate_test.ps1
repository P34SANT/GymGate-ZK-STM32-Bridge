<#
  run_gymgate_test.ps1
  --------------------
  Windows test launcher for GymGate. This replaces the Linux-only
  setup_virtual_lan.sh network rig with the two things you actually want when
  bench-testing on a Windows box, both driven by REPLAYING recorded/synthetic
  attendance captures (.ssp) instead of sniffing a live network:

    [1] Replay - SIMULATED gate
        Feeds the events through the full parse -> SQLite -> gate pipeline with
        the gate auto-acknowledged in software. No hardware, no network, no
        Administrator needed. Use this to check the ENTER/CLOSE logic.

    [2] Replay - REAL STM32
        Same replayed events, but GymGate opens the COM port and drives the
        actual STM32, so you can watch the physical gate react. Plug the board
        in first; the COM port is auto-discovered (COM1..COM10).

  (Full LIVE mode - passively sniffing the real ZK terminal on the LAN - is just
   `gymgate-win7.exe` with no arguments, run as Administrator. It is not covered
   here because it needs the real device on the network plus WinPcap/Npcap.)

  USAGE
    Double-click run_gymgate_test.cmd, or from a shell:
      powershell -ExecutionPolicy Bypass -File run_gymgate_test.ps1
      powershell -ExecutionPolicy Bypass -File run_gymgate_test.ps1 -Mode sim    -Capture "entering ok.ssp"
      powershell -ExecutionPolicy Bypass -File run_gymgate_test.ps1 -Mode serial -Capture "exiting ok.ssp"

  Need test data? Generate a capture with the bundled Python tool:
      python zk_ssp_generator.py --type enter -o test_enter.ssp
      python zk_ssp_generator.py --type exit  -o test_exit.ssp
#>

param(
    [ValidateSet('sim', 'serial', 'menu')]
    [string]$Mode = 'menu',

    [string]$Capture,

    # Override which exe to run (default: prefer the Win7 build, else the dev build).
    [string]$Exe
)

$ErrorActionPreference = 'Stop'

# This script lives in files/; the exe and .ssp captures live one level up.
$root = Split-Path $PSScriptRoot -Parent

# --- locate the exe ----------------------------------------------------------
if (-not $Exe) {
    foreach ($name in 'gymgate-win7.exe', 'gymgate.exe') {
        $candidate = Join-Path $root $name
        if (Test-Path $candidate) { $Exe = $candidate; break }
    }
}
elseif (-not (Test-Path $Exe)) {
    $alt = Join-Path $root $Exe
    if (Test-Path $alt) { $Exe = $alt }
}
if (-not $Exe -or -not (Test-Path $Exe)) {
    Write-Host "ERROR: no gymgate exe found in $root" -ForegroundColor Red
    Write-Host "Build one first (see README), then re-run." -ForegroundColor Red
    exit 1
}

# --- pick the mode -----------------------------------------------------------
if ($Mode -eq 'menu') {
    Write-Host ""
    Write-Host "GymGate Windows test launcher" -ForegroundColor Cyan
    Write-Host "  exe: $Exe"
    Write-Host ""
    Write-Host "  [1] Replay test data  ->  SIMULATED gate (no hardware)"
    Write-Host "  [2] Replay test data  ->  REAL STM32 on the COM port"
    Write-Host ""
    switch (Read-Host "Choose 1 or 2") {
        '1' { $Mode = 'sim' }
        '2' { $Mode = 'serial' }
        default { Write-Host "Nothing chosen, exiting."; exit 0 }
    }
}

# --- pick the capture file ---------------------------------------------------
if (-not $Capture) {
    $ssps = @(Get-ChildItem -Path $root -Filter *.ssp | Sort-Object Name)
    if ($ssps.Count -eq 0) {
        Write-Host "ERROR: no .ssp capture files found in $root" -ForegroundColor Red
        Write-Host "Generate one with:  python zk_ssp_generator.py --type enter -o test_enter.ssp" -ForegroundColor Yellow
        exit 1
    }
    Write-Host ""
    Write-Host "Available capture files:"
    for ($i = 0; $i -lt $ssps.Count; $i++) {
        Write-Host ("  [{0}] {1}" -f ($i + 1), $ssps[$i].Name)
    }
    $sel = Read-Host "Pick a capture by number"
    $idx = 0
    if (-not [int]::TryParse($sel, [ref]$idx) -or $idx -lt 1 -or $idx -gt $ssps.Count) {
        Write-Host "Invalid selection, exiting." -ForegroundColor Red
        exit 1
    }
    $Capture = $ssps[$idx - 1].FullName
}
elseif (-not (Test-Path $Capture)) {
    # allow a bare filename relative to the repo root
    $alt = Join-Path $root $Capture
    if (Test-Path $alt) { $Capture = $alt }
    else {
        Write-Host "ERROR: capture not found: $Capture" -ForegroundColor Red
        exit 1
    }
}

# --- run ---------------------------------------------------------------------
# Run from the repo root so gym.db lands next to the exe (state persists between
# runs; the second run of the same capture shows the ENTER->CLOSE toggle).
Write-Host ""
Write-Host ("Capture : {0}" -f $Capture)
Push-Location $root
try {
    if ($Mode -eq 'serial') {
        Write-Host "Gate    : REAL STM32 - make sure the board is plugged in" -ForegroundColor Yellow
        Write-Host ""
        & $Exe -replay $Capture -real-serial
    }
    else {
        Write-Host "Gate    : SIMULATED (auto-ACK, no hardware)"
        Write-Host ""
        & $Exe -replay $Capture
    }
    $code = $LASTEXITCODE
}
finally {
    Pop-Location
}

Write-Host ""
Write-Host ("gymgate exited with code {0}" -f $code)
exit $code
