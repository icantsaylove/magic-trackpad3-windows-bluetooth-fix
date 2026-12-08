#Requires -Version 5.1
<#
.SYNOPSIS
    Read-only diagnostic script for Apple Magic Trackpad (Gen 2 PID_0265 / Gen 3 USB-C PID_0324)
    on Windows 10/11: inspects PnP device tree, bound driver & signature, live Bluetooth battery level,
    host-side selective suspend settings, and concurrent Bluetooth devices.
#>

$ErrorActionPreference = "Continue"

Write-Host "=== 1. Apple Magic Trackpad PnP Device Tree ===" -ForegroundColor Cyan
$tpDevices = Get-PnpDevice | Where-Object {
    $_.InstanceId -match 'VID&0001004C_PID&(0324|0265)|VID_05AC&PID_(0324|0265)' -or
    $_.FriendlyName -match 'Magic Trackpad|Apple Bluetooth Precision Trackpad|Apple Multi-touch'
}

if (-not $tpDevices) {
    Write-Host "No paired or connected Apple Magic Trackpad (PID 0265 / 0324) detected." -ForegroundColor Yellow
    exit 0
}

$tpDevices | Select-Object Status, Class, FriendlyName, InstanceId | Format-Table -AutoSize -Wrap

Write-Host "=== 2. Active Driver Version & Signature ===" -ForegroundColor Cyan
Get-CimInstance Win32_PnPSignedDriver | Where-Object {
    $_.DeviceID -match '004C_PID&(0324|0265)|05AC&PID_(0324|0265)'
} | Select-Object DeviceName, DriverProviderName, DriverVersion, DriverDate, InfName, Signer | Format-Table -AutoSize -Wrap

Write-Host "=== 3. Live Bluetooth Battery Level ===" -ForegroundColor Cyan
$foundBattery = $false
foreach ($dev in $tpDevices) {
    $bat = (Get-PnpDeviceProperty -InstanceId $dev.InstanceId -KeyName "{104EA319-6EE2-4701-BD47-8DDBF425BBE5} 2" -ErrorAction SilentlyContinue).Data
    if ($null -ne $bat) {
        Write-Host ("[{0}] Battery Level: {1}%" -f $dev.FriendlyName, $bat) -ForegroundColor Green
        $foundBattery = $true
    }
}
if (-not $foundBattery) {
    Write-Host "No battery telemetry reported by current driver (expected on legacy 2022 Boot Camp 6.1.8000.6; supported on MagicTrackpad2ForWindows v2.3+)." -ForegroundColor Yellow
}

Write-Host "`n=== 4. Host Bluetooth HID & Parent USB Hub Power-Off State (MSPower_DeviceEnable) ===" -ForegroundColor Cyan
$bthRadio = Get-PnpDevice -Class Bluetooth | Where-Object { $_.InstanceId -match '^USB\\' -and $_.Status -eq 'OK' } | Select-Object -First 1
$usbRootHubId = $null
if ($bthRadio) {
    $usbRootHubId = (Get-PnpDeviceProperty -InstanceId $bthRadio.InstanceId -KeyName "DEVPKEY_Device_Parent" -ErrorAction SilentlyContinue).Data
    Write-Host ("Bluetooth Radio: {0} ({1}) -> Parent Hub: {2}" -f $bthRadio.FriendlyName, $bthRadio.InstanceId, $usbRootHubId)
}

$powerEntries = Get-CimInstance -Namespace root\wmi -ClassName MSPower_DeviceEnable -ErrorAction SilentlyContinue | Where-Object {
    $_.InstanceName -match '004c_pid&(0324|0265)' -or
    ($usbRootHubId -and $_.InstanceName -like "*$($usbRootHubId.Split('\')[-1])*")
}
if ($powerEntries) {
    $powerEntries | Select-Object InstanceName, Enable | Format-Table -AutoSize -Wrap
    if ($powerEntries.Enable -contains $true) {
        Write-Host "Notice: Enable=True means Windows is allowed to power off the node when idle, which can cause post-idle wake stutter." -ForegroundColor Yellow
    } else {
        Write-Host "Host-side power-off is disabled across the trackpad HID node and parent USB Root Hub (optimal)." -ForegroundColor Green
    }
}

Write-Host "=== 5. Active Power Plan — USB Selective Suspend ===" -ForegroundColor Cyan
powercfg /q SCHEME_CURRENT 2a737441-1930-4402-8d77-b2bebba308a3 48e6b7a6-50f5-4782-a5d4-53bb8f07e226 | Select-String -Pattern "Power Scheme|Power Setting|Current AC|Current DC"

Write-Host "`n=== 6. Concurrent Active Bluetooth Connections ===" -ForegroundColor Cyan
Get-PnpDevice -Class Bluetooth | Where-Object { $_.Status -eq 'OK' -and $_.InstanceId -match '^BTHENUM\\DEV_' } | ForEach-Object {
    $isConn = (Get-PnpDeviceProperty -InstanceId $_.InstanceId -KeyName "{83DA6326-97A6-4088-9453-A1923F573B29} 15" -ErrorAction SilentlyContinue).Data
    if ($isConn -eq $true) {
        [PSCustomObject]@{ FriendlyName = $_.FriendlyName; Connected = $isConn }
    }
} | Format-Table -AutoSize
