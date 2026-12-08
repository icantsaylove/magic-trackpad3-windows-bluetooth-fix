#Requires -RunAsAdministrator
#Requires -Version 5.1
<#
.SYNOPSIS
    一键清理旧版 Boot Camp 触控板驱动残留、自动下载安装最新 MagicTrackpad2ForWindows 签名驱动（支持 Win10 / Win11 x64），并优化主机侧蓝牙省电挂起。

.PARAMETER KeepBatteryUsbSuspend
    保留笔记本在使用电池 (DC) 模式下的全局 USB 选择性暂停，仅在插电 (AC) 及触控板节点上禁用省电挂起。

.PARAMETER OutputDir
    存放控制面板 (AmtPtpControlPanel) 与旧驱动备份的本地目录，默认在仓库根目录下的 MagicTrackpad_ControlPanel。
#>
param(
    [switch]$KeepBatteryUsbSuspend,
    [string]$OutputDir = (Join-Path (Split-Path -Parent $PSScriptRoot) "MagicTrackpad_ControlPanel")
)

$ErrorActionPreference = "Stop"

$os = Get-CimInstance Win32_OperatingSystem
$build = [int]$os.BuildNumber
$isWin11 = ($build -ge 22000)
Write-Host ("检测到系统: {0} (Build {1}, Win11={2})" -f $os.Caption, $build, $isWin11) -ForegroundColor Cyan

$tempWork = Join-Path $env:TEMP "MagicTrackpad_Upgrade_$(Get-Date -Format 'yyyyMMdd_HHmmss')"
New-Item -ItemType Directory -Force -Path $tempWork | Out-Null
New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null

Write-Host "`n[1/6] 查询 GitHub 最新版 vitoplantamura/MagicTrackpad2ForWindows Release..." -ForegroundColor Cyan
$release = Invoke-RestMethod -Uri "https://api.github.com/repos/vitoplantamura/MagicTrackpad2ForWindows/releases/latest" -Headers @{"User-Agent"="MagicTrackpadFixScript"}
$pattern = if ($isWin11) { "MT2FW11-amd64-.*-MSSigned\.zip$" } else { "MT2FW10-amd64-.*-SelfSigned\.zip$" }
$asset = $release.assets | Where-Object { $_.name -match $pattern } | Select-Object -First 1
if (-not $asset) {
    throw "未能在最新版本 $($release.tag_name) 中找到匹配的驱动包 ($pattern)。"
}

$zipPath = Join-Path $tempWork $asset.name
$extractDir = Join-Path $tempWork "extracted"
Write-Host ("正在下载 {0} ({1:N1} MB)..." -f $asset.name, ($asset.size / 1MB))
curl.exe -L -o $zipPath $asset.browser_download_url
Expand-Archive -Path $zipPath -DestinationPath $extractDir -Force

Write-Host "`n[2/6] 备份并卸载旧版 Apple Boot Camp 驱动 (ApplePrecisionTrackpad*.inf)..." -ForegroundColor Cyan
$oldBackups = Get-ChildItem "C:\Windows\System32\DriverStore\FileRepository\appleprecisiontrackpad*" -ErrorAction SilentlyContinue
if ($oldBackups) {
    $backupDest = Join-Path $OutputDir "backup_legacy_bootcamp_driver"
    New-Item -ItemType Directory -Force -Path $backupDest | Out-Null
    Copy-Item -Recurse -Force $oldBackups.FullName $backupDest
    Write-Host "旧版驱动已备份至: $backupDest" -ForegroundColor Green
}

$legacyOems = Get-ChildItem "C:\Windows\INF\oem*.inf" | Select-String -Pattern "ApplePrecisionTrackpadBluetooth\.inf|ApplePrecisionTrackpadUSB\.inf" -List
foreach ($item in $legacyOems) {
    $oemName = Split-Path -Leaf $item.Path
    Write-Host "正在卸载旧驱动包: $oemName ..."
    pnputil /delete-driver $oemName /uninstall /force | Out-Host
}

Write-Host "`n[3/6] 清理 BTHENUM 节点上可能残留的 LowerFilters 过滤器与幽灵节点..." -ForegroundColor Cyan
$bthNodes = Get-PnpDevice | Where-Object { $_.InstanceId -match '^BTHENUM\\\{00001124-0000-1000-8000-00805F9B34FB\}_VID&0001004C_PID&(0324|0265)' }
foreach ($node in $bthNodes) {
    $regPath = "HKLM:\SYSTEM\CurrentControlSet\Enum\$($node.InstanceId)"
    if (Test-Path $regPath) {
        $lf = (Get-ItemProperty -Path $regPath -Name LowerFilters -ErrorAction SilentlyContinue).LowerFilters
        if ($lf -contains "ApplePrecisionTrackpadBluetooth") {
            Write-Host "移除残留 LowerFilters: $($node.InstanceId)"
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

Write-Host "`n[4/6] 安装新版 MagicTrackpad2ForWindows ($($release.tag_name)) 驱动..." -ForegroundColor Cyan
if (-not $isWin11) {
    $cerFile = Get-ChildItem -Path $extractDir -Filter "*.cer" -Recurse | Select-Object -First 1
    if ($cerFile) {
        Write-Host "Windows 10 环境：正在导入驱动目录签名证书到受信任根证书与发布者（内核 .sys 本身已带微软官方 WHQL 签名，无需开启测试模式）..."
        Import-Certificate -FilePath $cerFile.FullName -CertStoreLocation "Cert:\LocalMachine\Root" | Out-Null
        Import-Certificate -FilePath $cerFile.FullName -CertStoreLocation "Cert:\LocalMachine\TrustedPublisher" | Out-Null
    }
}

$infFile = Get-ChildItem -Path $extractDir -Filter "AmtPtpDevice.inf" -Recurse | Select-Object -First 1
if (-not $infFile) {
    throw "解压包中未找到 AmtPtpDevice.inf"
}
pnputil /add-driver $infFile.FullName /install | Out-Host
Start-Sleep -Seconds 2
pnputil /scan-devices | Out-Null
Start-Sleep -Seconds 2

# 清理断连的旧集合幽灵节点
Get-PnpDevice | Where-Object { $_.InstanceId -match '004C_PID&(0324|0265)' -and $_.Status -eq 'Unknown' } | ForEach-Object {
    pnputil /remove-device $_.InstanceId | Out-Null
}

$cpExe = Get-ChildItem -Path $extractDir -Filter "AmtPtpControlPanel*.exe" -Recurse | Select-Object -First 1
if ($cpExe) {
    Copy-Item -Force $cpExe.FullName (Join-Path $OutputDir $cpExe.Name)
    Write-Host "图形控制面板已部署至: $(Join-Path $OutputDir $cpExe.Name)" -ForegroundColor Green
}

Write-Host "`n[5/6] 优化主机侧蓝牙 HID 与父级 USB 集线器省电挂起策略..." -ForegroundColor Cyan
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
    Write-Host "禁用主机侧自动断电挂起: $($_.InstanceName)"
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

Write-Host "`n[6/6] 完成！当前触控板状态检验：" -ForegroundColor Green
& (Join-Path $PSScriptRoot "Diagnose-MagicTrackpad.ps1")
