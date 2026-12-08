#Requires -RunAsAdministrator
#Requires -Version 5.1
<#
.SYNOPSIS
    Backs up and cleanly removes legacy Apple Boot Camp trackpad drivers, automatically downloads and
    installs the latest signed MagicTrackpad2ForWindows release (Windows 10 & 11 x64), deploys the
    WinUI 3 Control Panel, and disables host-side Bluetooth HID / USB selective suspend.

.PARAMETER KeepBatteryUsbSuspend
    Leaves global USB Selective Suspend enabled on DC battery power, disabling it only on AC power
    and on the trackpad's dedicated HID/Bluetooth device nodes.

.PARAMETER OutputDir
    Local directory to store the extracted Control Panel executable and legacy driver backup.
    Defaults to .\MagicTrackpad_ControlPanel in the repository root.
#>
param(
    [switch]$KeepBatteryUsbSuspend,
    [string]$OutputDir = (Join-Path (Split-Path -Parent $PSScriptRoot) "MagicTrackpad_ControlPanel")
)

$ErrorActionPreference = "Stop"

$os = Get-CimInstance Win32_OperatingSystem
$build = [int]$os.BuildNumber
$isWin11 = ($build -ge 22000)
Write-Host ("Detected OS: {0} (Build {1}, Win11={2})" -f $os.Caption, $build, $isWin11) -ForegroundColor Cyan

$tempWork = Join-Path $env:TEMP "MagicTrackpad_Upgrade_$(Get-Date -Format 'yyyyMMdd_HHmmss')"
New-Item -ItemType Directory -Force -Path $tempWork | Out-Null
New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null

Write-Host "`n[1/6] Querying latest release from vitoplantamura/MagicTrackpad2ForWindows..." -ForegroundColor Cyan
$release = Invoke-RestMethod -Uri "https://api.github.com/repos/vitoplantamura/MagicTrackpad2ForWindows/releases/latest" -Headers @{"User-Agent"="MagicTrackpadFixScript"}
$pattern = if ($isWin11) { "MT2FW11-amd64-.*-MSSigned\.zip$" } else { "MT2FW10-amd64-.*-SelfSigned\.zip$" }
$asset = $release.assets | Where-Object { $_.name -match $pattern } | Select-Object -First 1
if (-not $asset) {
    throw "Could not find a matching x64 driver archive ($pattern) in release $($release.tag_name)."
}

$zipPath = Join-Path $tempWork $asset.name
$extractDir = Join-Path $tempWork "extracted"
Write-Host ("Downloading {0} ({1:N1} MB)..." -f $asset.name, ($asset.size / 1MB))
curl.exe -L -o $zipPath $asset.browser_download_url
Expand-Archive -Path $zipPath -DestinationPath $extractDir -Force

Write-Host "`n[2/6] Backing up and uninstalling legacy Apple Boot Camp drivers (ApplePrecisionTrackpad*.inf)..." -ForegroundColor Cyan
$oldBackups = Get-ChildItem "C:\Windows\System32\DriverStore\FileRepository\appleprecisiontrackpad*" -ErrorAction SilentlyContinue
if ($oldBackups) {
    $backupDest = Join-Path $OutputDir "backup_legacy_bootcamp_driver"
    New-Item -ItemType Directory -Force -Path $backupDest | Out-Null
    Copy-Item -Recurse -Force $oldBackups.FullName $backupDest
    Write-Host "Legacy driver backed up to: $backupDest" -ForegroundColor Green
}

$legacyOems = Get-ChildItem "C:\Windows\INF\oem*.inf" | Select-String -Pattern "ApplePrecisionTrackpadBluetooth\.inf|ApplePrecisionTrackpadUSB\.inf" -List
foreach ($item in $legacyOems) {
    $oemName = Split-Path -Leaf $item.Path
    Write-Host "Uninstalling legacy driver package: $oemName ..."
    pnputil /delete-driver $oemName /uninstall /force | Out-Host
}

Write-Host "`n[3/6] Cleaning stale LowerFilters on BTHENUM nodes and re-enumerating Bluetooth HID..." -ForegroundColor Cyan
$bthNodes = Get-PnpDevice | Where-Object { $_.InstanceId -match '^BTHENUM\\\{00001124-0000-1000-8000-00805F9B34FB\}_VID&0001004C_PID&(0324|0265)' }
foreach ($node in $bthNodes) {
    $regPath = "HKLM:\SYSTEM\CurrentControlSet\Enum\$($node.InstanceId)"
    if (Test-Path $regPath) {
        $lf = (Get-ItemProperty -Path $regPath -Name LowerFilters -ErrorAction SilentlyContinue).LowerFilters
        if ($lf -contains "ApplePrecisionTrackpadBluetooth") {
            Write-Host "Removing leftover LowerFilters entry on: $($node.InstanceId)"
            Remove-ItemProperty -Path $regPath -Name LowerFilters -ErrorAction SilentlyContinue
        }
    }
    pnputil /remove-device $node.InstanceId | Out-Null
}
sc.exe delete ApplePrecisionTrackpadBluetooth 2>$null | Out-Null
sc.exe delete ApplePrecisionTrackpadUSB 2>$null | Out-Null
Start-Sleep -Seconds 1
pnputil /scan-devices | Out-Null
Start-Sleep -Seconds 2

Write-Host "`n[4/6] Installing MagicTrackpad2ForWindows ($($release.tag_name))..." -ForegroundColor Cyan
if (-not $isWin11) {
    $cerFile = Get-ChildItem -Path $extractDir -Filter "*.cer" -Recurse | Select-Object -First 1
    if ($cerFile) {
        Write-Host "Windows 10 detected: importing catalog certificate to LocalMachine\Root & TrustedPublisher (kernel .sys binary carries official Microsoft WHQL signature; Test Signing is NOT required)..."
        Import-Certificate -FilePath $cerFile.FullName -CertStoreLocation "Cert:\LocalMachine\Root" | Out-Null
        Import-Certificate -FilePath $cerFile.FullName -CertStoreLocation "Cert:\LocalMachine\TrustedPublisher" | Out-Null
    }
}

$infFile = Get-ChildItem -Path $extractDir -Filter "AmtPtpDevice.inf" -Recurse | Select-Object -First 1
if (-not $infFile) {
    throw "AmtPtpDevice.inf not found in extracted archive."
}
pnputil /add-driver $infFile.FullName /install | Out-Host
Start-Sleep -Seconds 2
pnputil /scan-devices | Out-Null
Start-Sleep -Seconds 2

# Purge disconnected phantom child HID nodes from previous descriptor layout
Get-PnpDevice | Where-Object { $_.InstanceId -match '004C_PID&(0324|0265)' -and $_.Status -eq 'Unknown' } | ForEach-Object {
    pnputil /remove-device $_.InstanceId | Out-Null
}

$cpExe = Get-ChildItem -Path $extractDir -Filter "AmtPtpControlPanel*.exe" -Recurse | Select-Object -First 1
if ($cpExe) {
    Copy-Item -Force $cpExe.FullName (Join-Path $OutputDir $cpExe.Name)
    Write-Host "Control Panel deployed to: $(Join-Path $OutputDir $cpExe.Name)" -ForegroundColor Green
}

Write-Host "`n[5/6] Tuning host-side Bluetooth HID & parent USB Root Hub power management..." -ForegroundColor Cyan
$bthRadio = Get-PnpDevice -Class Bluetooth | Where-Object { $_.InstanceId -match '^USB\\' -and $_.Status -eq 'OK' } | Select-Object -First 1
$usbRootHubTail = $null
if ($bthRadio) {
    $parentHub = (Get-PnpDeviceProperty -InstanceId $bthRadio.InstanceId -KeyName "DEVPKEY_Device_Parent" -ErrorAction SilentlyContinue).Data
    if ($parentHub) { $usbRootHubTail = $parentHub.Split('\')[-1] }
}

Get-CimInstance -Namespace root\wmi -ClassName MSPower_DeviceEnable -ErrorAction SilentlyContinue | Where-Object {
    $_.InstanceName -match '004c_pid&(0324|0265)' -or
    ($usbRootHubTail -and $_.InstanceName -like "*$usbRootHubTail*")
} | ForEach-Object {
    Write-Host "Disabling host idle power-off on: $($_.InstanceName)"
    $_ | Set-CimInstance -Property @{Enable=$false}
}

Get-PnpDevice | Where-Object { $_.InstanceId -match '^BTHENUM\\\{00001124-0000-1000-8000-00805F9B34FB\}_VID&0001004C_PID&(0324|0265)' } | ForEach-Object {
    $devParamKey = "HKLM:\SYSTEM\CurrentControlSet\Enum\$($_.InstanceId)\Device Parameters"
    if (Test-Path $devParamKey) {
        Set-ItemProperty -Path $devParamKey -Name "EnhancedPowerManagementEnabled" -Value 0 -Type DWord
        Set-ItemProperty -Path $devParamKey -Name "SelectiveSuspendEnabled" -Value 0 -Type DWord
        Set-ItemProperty -Path $devParamKey -Name "DeviceResetNotificationEnabled" -Value 0 -Type DWord
    }
}

powercfg /setacvalueindex SCHEME_CURRENT 2a737441-1930-4402-8d77-b2bebba308a3 48e6b7a6-50f5-4782-a5d4-53bb8f07e226 0
if (-not $KeepBatteryUsbSuspend) {
    powercfg /setdcvalueindex SCHEME_CURRENT 2a737441-1930-4402-8d77-b2bebba308a3 48e6b7a6-50f5-4782-a5d4-53bb8f07e226 0
}
powercfg /setactive SCHEME_CURRENT

Remove-Item -Recurse -Force $tempWork -ErrorAction SilentlyContinue

Write-Host "`n[6/6] Upgrade and optimization complete! Running verification:" -ForegroundColor Green
& (Join-Path $PSScriptRoot "Diagnose-MagicTrackpad.ps1")
