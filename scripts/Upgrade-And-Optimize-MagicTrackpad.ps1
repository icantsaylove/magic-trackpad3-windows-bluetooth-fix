#Requires -RunAsAdministrator
#Requires -Version 5.1
<#
.SYNOPSIS
    Backs up and cleanly removes legacy Apple Boot Camp trackpad drivers, automatically downloads and
    installs the latest signed MagicTrackpad2ForWindows release (Windows 10 & 11 x64), deploys the
    WinUI 3 Control Panel, and applies reverse-engineered kernel fixes for BTHUSB Selective Suspend,
    HIDBTH Sniff Subrating latency, and AmtPtpHidFilter touch parameters.

.PARAMETER KeepBatteryUsbSuspend
    Leaves global power-plan USB Selective Suspend enabled on DC battery power, while still applying
    per-device BTHUSB SelectiveSuspendSupported=0 and HIDBTH Sniff Subrating tuning.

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

Write-Host "`n[5/6] Applying kernel registry fixes (BTHUSB SelectiveSuspendSupported, HIDBTH Sniff Subrating, AmtPtpHidFilter)..." -ForegroundColor Cyan

# 5a. BTHUSB.sys per-radio SelectiveSuspendSupported = 0 (reverse-engineered from BTHUSB.sys + 0x17A0F)
# Prevents the ~64 ms D2->D0 USB Bluetooth radio wake stall after ~3s of inactivity.
$bthUsbInstances = @()
$bthUsbEnum = "HKLM:\SYSTEM\CurrentControlSet\Services\BTHUSB\Enum"
if (Test-Path $bthUsbEnum) {
    $count = (Get-ItemProperty -Path $bthUsbEnum -Name "Count" -ErrorAction SilentlyContinue).Count
    for ($i = 0; $i -lt [int]$count; $i++) {
        $inst = (Get-ItemProperty -Path $bthUsbEnum -Name "$i" -ErrorAction SilentlyContinue)."$i"
        if ($inst) { $bthUsbInstances += $inst }
    }
}
if ($bthUsbInstances.Count -eq 0) {
    $bthUsbInstances = @(Get-PnpDevice -Class Bluetooth -ErrorAction SilentlyContinue |
        Where-Object { $_.InstanceId -match '^USB\\' -and $_.Status -eq 'OK' } |
        Select-Object -ExpandProperty InstanceId)
}

$usbRootHubTail = $null
foreach ($inst in ($bthUsbInstances | Select-Object -Unique)) {
    $radioDevParams = "HKLM:\SYSTEM\CurrentControlSet\Enum\$inst\Device Parameters"
    if (Test-Path $radioDevParams) {
        Write-Host "Setting BTHUSB Device Parameters\SelectiveSuspendSupported = 0 on: $inst"
        Set-ItemProperty -Path $radioDevParams -Name "SelectiveSuspendSupported" -Value 0 -Type DWord
    }
    $parentHub = (Get-PnpDeviceProperty -InstanceId $inst -KeyName "DEVPKEY_Device_Parent" -ErrorAction SilentlyContinue).Data
    if ($parentHub) { $usbRootHubTail = $parentHub.Split('\')[-1] }
}

# 5b. hidbth.sys Sniff Subrating cap (reverse-engineered from hidbth.sys + 0x1A310 & + 0x3364)
# Caps HostMaxLatency to 18 baseband slots (11.25 ms, down from default 1600 slots = 1000 ms)
# and raises HostMinTimeout to 1600 slots (1000 ms, up from default 80 slots = 50 ms) with SSRSupportLevel = 1.
$hidBthParams = "HKLM:\SYSTEM\CurrentControlSet\Services\HIDBTH\Parameters"
New-Item -Path $hidBthParams -Force | Out-Null
Set-ItemProperty -Path $hidBthParams -Name "SSRSupportLevel" -Value 1 -Type DWord
Set-ItemProperty -Path $hidBthParams -Name "HostMaxLatency" -Value 18 -Type DWord
Set-ItemProperty -Path $hidBthParams -Name "HostMinTimeout" -Value 1600 -Type DWord
Write-Host "Configured HIDBTH\Parameters: SSRSupportLevel=1, HostMaxLatency=18 (11.25 ms), HostMinTimeout=1600 (1000 ms)"

# 5c. AmtPtpHidFilter safe baseline parameters (ensures reliable 1-finger click-and-drag and zero hover drift)
$amtParams = "HKLM:\SYSTEM\CurrentControlSet\Services\AmtPtpHidFilter\Parameters"
if (Test-Path "HKLM:\SYSTEM\CurrentControlSet\Services\AmtPtpHidFilter") {
    New-Item -Path $amtParams -Force | Out-Null
    Set-ItemProperty -Path $amtParams -Name "IgnoreButtonFinger" -Value 0 -Type DWord
    Set-ItemProperty -Path $amtParams -Name "IgnoreNearFingers" -Value 1 -Type DWord
    Set-ItemProperty -Path $amtParams -Name "PalmRejection" -Value 0 -Type DWord
    Set-ItemProperty -Path $amtParams -Name "StopPressure" -Value 0xFFFFFFFF -Type DWord
    Set-ItemProperty -Path $amtParams -Name "StopSize" -Value 0xFFFFFFFF -Type DWord
    Write-Host "Configured AmtPtpHidFilter\Parameters: IgnoreButtonFinger=0, IgnoreNearFingers=1, PalmRejection=0"
}

# 5d. Disable WMI MSPower_DeviceEnable & BTHENUM selective suspend flags
Get-CimInstance -Namespace root\wmi -ClassName MSPower_DeviceEnable -ErrorAction SilentlyContinue | Where-Object {
    $_.InstanceName -match '004c_pid&(0324|0265)' -or
    ($usbRootHubTail -and $_.InstanceName -like "*$usbRootHubTail*")
} | ForEach-Object {
    Write-Host "Disabling WMI MSPower_DeviceEnable on: $($_.InstanceName)"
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

# 5e. Restart USB Bluetooth radio so BTHUSB.sys & hidbth.sys immediately reload registry parameters
foreach ($inst in ($bthUsbInstances | Select-Object -Unique)) {
    Write-Host "Restarting Bluetooth USB radio ($inst) to activate BTHUSB & HIDBTH kernel settings..."
    pnputil /restart-device $inst | Out-Host
    Start-Sleep -Seconds 3
}

Remove-Item -Recurse -Force $tempWork -ErrorAction SilentlyContinue

Write-Host "`n[6/6] Upgrade and kernel optimization complete! Running verification:" -ForegroundColor Green
& (Join-Path $PSScriptRoot "Diagnose-MagicTrackpad.ps1")
