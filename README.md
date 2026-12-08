# Apple Magic Trackpad 3 (USB-C / PID 0324) Windows 蓝牙掉帧与闲置卡顿拆解及一键修复工具

针对 **Apple Magic Trackpad 3（2021+ / 2024 USB-C 款，硬件 ID `VID_004C&PID_0324`）** 在 Windows 10 / Windows 11 下通过蓝牙连接时常见的痛点：

- 闲置一小会儿不碰再滑动时，**不是彻底断连，但指针明显掉帧、“一卡一卡的”**；
- **用力按压点击（Click）一次后**，顺滑度会明显恢复一部分；
- 即便恢复后，和 2.4GHz 高回报率无线鼠标相比依然感觉少了一点丝滑度；
- 网上流传的 Boot Camp `6.1.8000.6` 提取版驱动强行绑在三代 `PID 0324` 上无法显示蓝牙电量、也无法调节按压力度。

本仓库记录了对旧版 `ApplePrecisionTrackpadBluetooth.sys (v6.1.8000.6)` 的 **x86-64 反汇编级根因拆解**，并提供 **一键诊断、旧驱动无残留清理、新版微软签名开源驱动安装及蓝牙链路调优 PowerShell 脚本**。

---

## 一、核心根因总结（为什么卡、为什么按一下会好一点？）

详细汇编偏移与协议分析见：[docs/reverse-engineering-analysis.md](docs/reverse-engineering-analysis.md)。

### 1. 蓝牙 Sniff 子速率下的 `0xF7` 双帧合并包被旧驱动整包丢弃
- 触控板闲置几秒后，经典蓝牙链路不会断开，而是进入 **Sniff（呼吸低频子速率）模式**，无线发送窗口从活跃态的 **11.25 ms（~88.9 Hz）** 拉宽到 **22.5 ms ~ 45 ms**。
- 但触控板表面电容传感器仍以 ~90 Hz 采样，一个蓝牙窗口内会积攒 **2 帧** 触控包，苹果固件会将两帧合并封装成 **`Report ID = 0xF7`**（`0xF7, len1, pkt1, pkt2`）发出。
- 反汇编 `ApplePrecisionTrackpadBluetooth.sys (6.1.8000.6)` 的蓝牙中断读取完成回调（`+0x338F`）可见：它只实现了 `0x02`（基础鼠标包）与 `0x31`（单帧多指包）的分支，**未实现 `0xF7` 拆包逻辑**——收到 `0xF7` 直接返回 `STATUS_DATA_ERROR (0xC000003E)` 丢弃整包（两帧全丢）。结果只剩零星未合并的单帧 `0x31` 漏过，有效帧率暴跌至 **15~25 Hz**。
- **为什么按压点击一次就恢复？** 物理按压触发 Force Touch 按键状态跳变，会强制蓝牙基带退出 Sniff 子速率回到 11.25 ms 活跃轮询，触控板恢复发送单帧 `0x31`，掉帧随之消失。

### 2. 旧驱动对新触点硬编码了 `Pressure == 0` 死区过滤（`+0x1A4C`）
- 在旧驱动的触点处理函数（`+0x1A4C`）中，对新接触手指硬编码了两条过滤阈值：
  1. 转换后的接触椭圆长轴 `TouchMajor < 200 (0xC8)` 直接忽略；
  2. **电容压力值 `Pressure == 0` 直接忽略**。
- 三代 `PID 0324` 触控板传感器调校与二代 `PID 0265` 不同，手指轻抚表面滑动时常上报 `Pressure = 0`，导致旧驱动间歇性吞掉轻触帧；**按压点击一次**后压力与接触面积冲过阈值，触点 ID 被锁入活跃追踪槽，后续滑动便不再被吞。

### 3. 旧驱动缺乏后台模式自愈定时器（`+0x1000` / `+0x1C19`）
- 旧驱动仅在初始化收到 `SET_FEATURE (Report ID 0x04)` 时发送一次 `0xF1 02 01` 开启多指高精度模式，无后台恢复定时器；当设备深度休眠唤醒偶发回退到 `0x02`（8 字节基础鼠标包）时，旧驱动直接透传粗糙鼠标报告而不重新激活多指模式。

### 4. 硬件物理回报率上限（为什么仍不如 1000 Hz 电竞鼠标丝滑？）
| 连接设备 / 模式 | 硬件回报率上限 | 帧间隔 | 备注 |
| :--- | :--- | :--- | :--- |
| 2.4GHz 无线鼠标（如 Logi Bolt / GPW） | **1000 Hz** | 1.0 ms | 高刷屏下指针极度丝滑 |
| Magic Trackpad 3（**USB-C 有线模式**） | **~125 Hz** | 8.0 ms | 零无线抖动、最稳定 |
| Magic Trackpad 3（**经典蓝牙模式**） | **~88.9 Hz** | 11.25 ms | 苹果固件锁死上限（连 Mac 蓝牙同理） |

此外，若同一块蓝牙网卡同时连接**经典蓝牙耳机（A2DP/HFP）**，或笔记本紧邻多个 **2.4GHz 接收器 / USB 3.0 设备**，射频时隙争用也会触发合并包或微小抖动。

---

## 二、工具脚本与一键修复方案

本仓库脚本做三件事：
1. **彻底清理旧版 2022 Boot Camp 驱动**（卸载旧 `oem*.inf`、清除 `BTHENUM` 上残留的 `LowerFilters = ApplePrecisionTrackpadBluetooth` 及失效幽灵子节点，避免冲突或 Code 19）。
2. **自动拉取并安装新版开源驱动 [`vitoplantamura/MagicTrackpad2ForWindows`](https://github.com/vitoplantamura/MagicTrackpad2ForWindows)**（内核驱动 `AmtPtpHidFilter.sys` 带微软官方 `Microsoft Windows Hardware Compatibility Publisher` WHQL 签名，自动适配 Windows 11 与 Windows 10 x64，无需开启测试模式）：
   - 原生支持 `PID 0324`（三代 / USB-C）与 `PID 0265`（二代）；
   - 去除 `Pressure == 0` 轻触死区，自带 `HidTransportRecoveryTimer` 后台自愈定时器与丢包槽位释放；
   - 原生向 Windows 上报**蓝牙实时电量百分比**，并附带 WinUI 3 控制面板（可调按压力度、静音点击、防误触与实时触点热力图）。
3. **关闭电脑主机端的蓝牙 HID 与父级 USB Root Hub 省电挂起**（保持电脑侧随时待命接收，消除唤醒不同步）。

### 使用方法（以管理员身份打开 PowerShell）

1. **仅做只读检测诊断**（不修改任何系统设置）：
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\scripts\Diagnose-MagicTrackpad.ps1
   ```

2. **一键清理旧驱动 + 升级新版驱动 + 调优蓝牙电源策略**：
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\scripts\Upgrade-And-Optimize-MagicTrackpad.ps1
   ```
   *(可选参数：若笔记本在不插电外出时希望保留电池模式下的全局 USB 选择性暂停，可加上 `-KeepBatteryUsbSuspend`。)*

---

## 三、常见问题（FAQ）

### Q：关闭 Windows 里的“允许计算机关闭此设备以节约电源”，会导致触控板自己费电吗？
**完全不会。** 这里有两套独立的省电机制：
- **触控板自身的省电**由板子内部的苹果固件独立控制：手离开几秒不碰就会自动降低电容扫描频率待机，长时间不用或电脑睡眠时自动进入深度休眠，**手指再摸或按一下自动秒醒**，充一次电照样续航一个月以上。
- **脚本关闭的是电脑主板端的驱动挂起**（省的是电脑内部 USB 蓝牙通道不到 0.1W 的电）。关掉它只是防止“板子按一下已经醒了在发数据，电脑侧 Windows HID 驱动却还在装睡掉帧”。

---

## 致谢与上游项目

- 开源驱动上游：[`vitoplantamura/MagicTrackpad2ForWindows`](https://github.com/vitoplantamura/MagicTrackpad2ForWindows) 及 [`imbushuo/mac-precision-touchpad`](https://github.com/imbushuo/mac-precision-touchpad)
- Linux 协议参考：`drivers/hid/hid-magicmouse.c`
