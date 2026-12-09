#Requires -Version 5.1
<#
.SYNOPSIS
    Read-only diagnostic script for Apple Magic Trackpad (Gen 2 PID_0265 / Gen 3 USB-C PID_0324)
    on Windows 10/11: inspects PnP device tree, bound driver & signature, live Bluetooth battery level,
    BTHUSB SelectiveSuspendSupported, HIDBTH Sniff Subrating parameters, AmtPtpHidFilter parameters,
    HidBth EventID 1/2 truncation warnings, and concurrent Bluetooth connections.

.PARAMETER RedactIdentifiers
    Redacts Bluetooth 12-hex MAC substrings from printed PnP InstanceIds for safe public sharing.
#>
param(
    [switch]$RedactIdentifiers
)

$ErrorActionPreference = "Continue"

function Format-SafeId([string]$Text) {
    if (-not $RedactIdentifiers -or [string]::IsNullOrEmpty($Text)) { return $Text }
    return ($Text -replace '[0-9A-Fa-f]{12}', '<REDACTED_MAC>')
}

Write-Host "=== 1. Apple Magic Trackpad PnP Device Tree ===" -ForegroundColor Cyan
$tpDevices = Get-PnpDevice | Where-Object {
    $_.InstanceId -match 'VID&0001004C_PID&(0324|0265)|VID_05AC&PID_(0324|0265)' -or
    $_.FriendlyName -match 'Magic Trackpad|Apple Bluetooth Precision Trackpad|Apple Multi-touch'
}

if (-not $tpDevices) {
    Write-Host "No paired or connected Apple Magic Trackpad (PID 0265 / 0324) detected." -ForegroundColor Yellow
    exit 0
}

$tpDevices | ForEach-Object {
    [PSCustomObject]@{
        Status       = $_.Status
        Class        = $_.Class
        FriendlyName = $_.FriendlyName
        InstanceId   = (Format-SafeId $_.InstanceId)
    }
} | Format-Table -AutoSize -Wrap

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

Write-Host "`n=== 4. Kernel BTHUSB Radio Selective Suspend & HIDBTH Sniff Subrating ===" -ForegroundColor Cyan
$bthRadio = Get-PnpDevice -Class Bluetooth -ErrorAction SilentlyContinue |
    Where-Object { $_.InstanceId -match '^USB\\' -and $_.Status -eq 'OK' } |
    Select-Object -First 1

$usbRootHubId = $null
if ($bthRadio) {
    $usbRootHubId = (Get-PnpDeviceProperty -InstanceId $bthRadio.InstanceId -KeyName "DEVPKEY_Device_Parent" -ErrorAction SilentlyContinue).Data
    $radioParams = "HKLM:\SYSTEM\CurrentControlSet\Enum\$($bthRadio.InstanceId)\Device Parameters"
    $ssSupported = (Get-ItemProperty -Path $radioParams -Name "SelectiveSuspendSupported" -ErrorAction SilentlyContinue).SelectiveSuspendSupported
    Write-Host ("Bluetooth USB Radio: {0} ({1})" -f $bthRadio.FriendlyName, (Format-SafeId $bthRadio.InstanceId))
    if ($ssSupported -eq 0) {
        Write-Host "  [OK] BTHUSB Device Parameters\SelectiveSuspendSupported = 0 (64 ms D2 USB wake stall disabled)" -ForegroundColor Green
    } else {
        Write-Host ("  [WARN] BTHUSB Device Parameters\SelectiveSuspendSupported = {0} (default allows ~64 ms USB D2 suspend after 3s idle!)" -f $(if ($null -eq $ssSupported) { "<not set>" } else { $ssSupported })) -ForegroundColor Yellow
    }
}

$hidBthKey = "HKLM:\SYSTEM\CurrentControlSet\Services\HIDBTH\Parameters"
if (Test-Path $hidBthKey) {
    $hb = Get-ItemProperty -Path $hidBthKey -ErrorAction SilentlyContinue
    Write-Host ("  HIDBTH\Parameters: SSRSupportLevel={0}, HostMaxLatency={1} slots ({2:N2} ms), HostMinTimeout={3} slots ({4:N1} ms)" -f `
        $hb.SSRSupportLevel, $hb.HostMaxLatency, ([double]$hb.HostMaxLatency * 0.625), $hb.HostMinTimeout, ([double]$hb.HostMinTimeout * 0.625)) -ForegroundColor Green
} else {
    Write-Host "  [WARN] HIDBTH\Parameters not tuned (default SSRSupportLevel=2 allows HostMaxLatency=1600 slots [1000 ms] & HostMinTimeout=80 slots [50 ms])" -ForegroundColor Yellow
}

$amtKey = "HKLM:\SYSTEM\CurrentControlSet\Services\AmtPtpHidFilter\Parameters"
if (Test-Path $amtKey) {
    $ap = Get-ItemProperty -Path $amtKey -ErrorAction SilentlyContinue
    Write-Host ("  AmtPtpHidFilter\Parameters: IgnoreButtonFinger={0}, IgnoreNearFingers={1}, PalmRejection={2}" -f `
        $ap.IgnoreButtonFinger, $ap.IgnoreNearFingers, $ap.PalmRejection)
}

Write-Host "`n=== 5. HidBth L2CAP DATC (0xB1) Oversized-Report Warnings (Last 24 Hours) ===" -ForegroundColor Cyan
$since = (Get-Date).AddHours(-24)
$ev1 = @(Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='HidBth'; Id=1; StartTime=$since} -ErrorAction SilentlyContinue)
$ev2 = @(Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='HidBth'; Id=2; StartTime=$since} -ErrorAction SilentlyContinue)
Write-Host ("  HidBth EventID 1 (0xB1 DATC truncation): {0} event(s) | EventID 2: {1} event(s)" -f $ev1.Count, $ev2.Count)
if ($ev1.Count -gt 0) {
    Write-Host "  Note: EventID 1 occurs when >OutMTU multi-contact frames split into 0xA1+0xB1; unpatched AmtPtpHidFilter v2.3 triggers a 3s delayed 0xF1 reset on truncated 0x31 payloads (see patches/AmtPtpHidFilter-v2.3-bluetooth-stutter-fix.patch)." -ForegroundColor Yellow
}

Write-Host "`n=== 6. WMI MSPower_DeviceEnable & Active Power Plan USB Selective Suspend ===" -ForegroundColor Cyan
$powerEntries = Get-CimInstance -Namespace root\wmi -ClassName MSPower_DeviceEnable -ErrorAction SilentlyContinue | Where-Object {
    $_.InstanceName -match '004c_pid&(0324|0265)' -or
    ($usbRootHubId -and $_.InstanceName -like "*$($usbRootHubId.Split('\')[-1])*")
}
if ($powerEntries) {
    $powerEntries | ForEach-Object {
        [PSCustomObject]@{
            InstanceName = (Format-SafeId $_.InstanceName)
            Enable       = $_.Enable
        }
    } | Format-Table -AutoSize -Wrap
}
powercfg /q SCHEME_CURRENT 2a737441-1930-4402-8d77-b2bebba308a3 48e6b7a6-50f5-4782-a5d4-53bb8f07e226 | Select-String -Pattern "Power Scheme|Power Setting|Current AC|Current DC"

Write-Host "`n=== 7. Concurrent Active Bluetooth Connections ===" -ForegroundColor Cyan
Get-PnpDevice -Class Bluetooth -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'OK' -and $_.InstanceId -match '^BTHENUM\\DEV_' } | ForEach-Object {
    $isConn = (Get-PnpDeviceProperty -InstanceId $_.InstanceId -KeyName "{83DA6326-97A6-4088-9453-A1923F573B29} 15" -ErrorAction SilentlyContinue).Data
    if ($isConn -eq $true) {
        [PSCustomObject]@{
            FriendlyName = if ($RedactIdentifiers -and $_.FriendlyName -notmatch 'Trackpad') { "<Connected_BT_Device>" } else { $_.FriendlyName }
            Connected    = $isConn
        }
    }
} | Format-Table -AutoSize
