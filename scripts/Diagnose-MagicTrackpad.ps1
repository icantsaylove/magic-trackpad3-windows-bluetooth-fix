#Requires -Version 5.1
<#
.SYNOPSIS
    只读检测 Apple Magic Trackpad (二代 PID_0265 / 三代 USB-C PID_0324) 在 Windows 下的蓝牙驱动、电量、省电挂起及潜在干扰状态。
#>

$ErrorActionPreference = "Continue"

Write-Host "=== 1. Apple Magic Trackpad 设备树与状态 ===" -ForegroundColor Cyan
$tpDevices = Get-PnpDevice | Where-Object {
    $_.InstanceId -match 'VID&0001004C_PID&(0324|0265)|VID_05AC&PID_(0324|0265)' -or
    $_.FriendlyName -match 'Magic Trackpad|Apple Bluetooth Precision Trackpad|Apple Multi-touch'
}

if (-not $tpDevices) {
    Write-Host "未检测到已配对或已连接的 Apple Magic Trackpad (PID 0265 / 0324)。" -ForegroundColor Yellow
    exit 0
}

$tpDevices | Select-Object Status, Class, FriendlyName, InstanceId | Format-Table -AutoSize -Wrap

Write-Host "=== 2. 当前绑定的驱动版本与签名信息 ===" -ForegroundColor Cyan
Get-CimInstance Win32_PnPSignedDriver | Where-Object {
    $_.DeviceID -match '004C_PID&(0324|0265)|05AC&PID_(0324|0265)'
} | Select-Object DeviceName, DriverProviderName, DriverVersion, DriverDate, InfName, Signer | Format-Table -AutoSize -Wrap

Write-Host "=== 3. 蓝牙实时电量读取 ===" -ForegroundColor Cyan
$foundBattery = $false
foreach ($dev in $tpDevices) {
    $bat = (Get-PnpDeviceProperty -InstanceId $dev.InstanceId -KeyName "{104EA319-6EE2-4701-BD47-8DDBF425BBE5} 2" -ErrorAction SilentlyContinue).Data
    if ($null -ne $bat) {
        Write-Host ("[{0}] 当前电量: {1}%" -f $dev.FriendlyName, $bat) -ForegroundColor Green
        $foundBattery = $true
    }
}
if (-not $foundBattery) {
    Write-Host "当前驱动未上报蓝牙电量（若使用旧版 2022 Boot Camp 6.1.8000.6 驱动属正常现象，升级至 MagicTrackpad2ForWindows v2.3+ 后支持显示）。" -ForegroundColor Yellow
}

Write-Host "`n=== 4. 蓝牙链路与父级 USB 控制器省电挂起状态 (MSPower_DeviceEnable) ===" -ForegroundColor Cyan
$bthRadio = Get-PnpDevice -Class Bluetooth | Where-Object { $_.InstanceId -match '^USB\\' -and $_.Status -eq 'OK' } | Select-Object -First 1
$usbRootHubId = $null
if ($bthRadio) {
    $usbRootHubId = (Get-PnpDeviceProperty -InstanceId $bthRadio.InstanceId -KeyName "DEVPKEY_Device_Parent" -ErrorAction SilentlyContinue).Data
    Write-Host ("检测到本机蓝牙适配器: {0} ({1}) -> 父级集线器: {2}" -f $bthRadio.FriendlyName, $bthRadio.InstanceId, $usbRootHubId)
}

$powerEntries = Get-CimInstance -Namespace root\wmi -ClassName MSPower_DeviceEnable -ErrorAction SilentlyContinue | Where-Object {
    $_.InstanceName -match '004c_pid&(0324|0265)' -or
    ($usbRootHubId -and $_.InstanceName -like "*$($usbRootHubId.Split('\')[-1])*")
}
if ($powerEntries) {
    $powerEntries | Select-Object InstanceName, Enable | Format-Table -AutoSize -Wrap
    if ($powerEntries.Enable -contains $true) {
        Write-Host "提示: Enable=True 表示开启了'允许计算机关闭此设备以节约电源'，可能导致闲置后唤醒掉帧。" -ForegroundColor Yellow
    } else {
        Write-Host "主机侧蓝牙 HID 与父级 USB Root Hub 省电自动关闭均已禁用 (最佳状态)。" -ForegroundColor Green
    }
}

Write-Host "=== 5. 当前电源计划 USB 选择性暂停设置 ===" -ForegroundColor Cyan
powercfg /q SCHEME_CURRENT 2a737441-1930-4402-8d77-b2bebba308a3 48e6b7a6-50f5-4782-a5d4-53bb8f07e226 | Select-String -Pattern "Power Scheme|Power Setting|Current AC|Current DC"

Write-Host "`n=== 6. 同频段并发蓝牙设备检测 ===" -ForegroundColor Cyan
Get-PnpDevice -Class Bluetooth | Where-Object { $_.Status -eq 'OK' -and $_.InstanceId -match '^BTHENUM\\DEV_' } | ForEach-Object {
    $isConn = (Get-PnpDeviceProperty -InstanceId $_.InstanceId -KeyName "{83DA6326-97A6-4088-9453-A1923F573B29} 15" -ErrorAction SilentlyContinue).Data
    if ($isConn -eq $true) {
        [PSCustomObject]@{ FriendlyName = $_.FriendlyName; Connected = $isConn }
    }
} | Format-Table -AutoSize
