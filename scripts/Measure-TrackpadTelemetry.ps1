#Requires -RunAsAdministrator
#Requires -Version 5.1
<#
.SYNOPSIS
    Objective, zero-subjectivity Kernel ETW & hardware-clock telemetry runner for
    Apple Magic Trackpad 2 / 3 over Bluetooth on Windows 10 / 11.

.PARAMETER Mode
    'transport' (default): 100% hands-off, unattended kernel BTHUSB/BTHPORT/WPP
    latency & selective-suspend benchmark (requires zero user interaction).
    'frames': Captures Win32 WM_INPUT Raw Input PTP frames alongside Kernel ETW,
    comparing hardware 100us ScanTime deltas against host QPC timestamps.

.PARAMETER DurationSeconds
    Capture window in seconds when Mode is 'frames' (default: 12).

.PARAMETER PdbPath
    Optional path to AmtPtpHidFilter.pdb for decoding WPP kernel trace messages.

.PARAMETER OutputJson
    Optional path to write the structured JSON telemetry report.
#>
param(
    [ValidateSet("transport", "frames")]
    [string]$Mode = "transport",
    [int]$DurationSeconds = 12,
    [string]$PdbPath = "",
    [Alias("JsonOut")]
    [string]$OutputJson = ""
)

$ErrorActionPreference = "Stop"
$scriptPath = Join-Path $PSScriptRoot "trackpad_telemetry.py"

$pyArgs = @($scriptPath, "--mode", $Mode, "--duration", "$DurationSeconds")
if ($PdbPath -ne "" -and (Test-Path $PdbPath)) {
    $pyArgs += @("--pdb", $PdbPath)
}
if ($OutputJson -ne "") {
    $pyArgs += @("--out", $OutputJson)
}

Write-Host "Running Magic Trackpad Objective Telemetry (Mode=$Mode)..." -ForegroundColor Cyan
& python @pyArgs
if ($LASTEXITCODE -ne 0) {
    throw "trackpad_telemetry.py exited with code $LASTEXITCODE"
}
