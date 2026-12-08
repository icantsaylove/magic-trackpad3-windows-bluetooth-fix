# `ApplePrecisionTrackpadBluetooth.sys` (v6.1.8000.6) 蓝牙卡顿反汇编与协议分析

本文记录针对 Apple Boot Camp 提取版蓝牙精确式触控板驱动 `ApplePrecisionTrackpadBluetooth.sys`（版本 `6.1.8000.6`，时间戳 `2022-04-08`，映像大小 `41,896` 字节）在驱动 **Apple Magic Trackpad 3（`VID_004C&PID_0324`）** 时的逆向拆解对比。

---

## 1. 设备拓扑与 INF 绑定差异

### 旧版 Boot Camp 提取驱动 (`ApplePrecisionTrackpadBluetooth.inf`, `6.1.8000.6`)
- INF 中仅声明了二代硬件 ID：
  ```ini
  BTHENUM\{00001124-0000-1000-8000-00805f9b34fb}_VID&0001004c_PID&0265
  ```
- 在三代触控板（`PID&0324`）上通常通过设备管理器手动强制指定安装，作为 `LowerFilters` 挂载在父级 `BTHENUM` 蓝牙 HID 传输节点下方（位于 `HidBth` 之下）。
- 副作用：初次配对时尚未改写描述符，`Col02` 常残留匹配在 `HID_DEVICE_UPR:FF00-FFFF`（`HID-compliant vendor-defined device`），且无 `0x90` 电量属性上报。

### 新版开源签名驱动 (`AmtPtpDevice.inf`, `MagicTrackpad2ForWindows v2.3`)
- 父级 `BTHENUM` 保持 Windows 原生 `hidbth.inf`（`Bluetooth HID Device`）。
- INF 原生匹配 `PID&0324` 的子集合：
  ```ini
  HID\{00001124-0000-1000-8000-00805f9b34fb}_VID&0001004c_PID&0324&Col01 -> AmtPtpHidFilter.sys
  HID\{00001124-0000-1000-8000-00805f9b34fb}_VID&0001004c_PID&0324&Col02 -> NullDevice
  ```
- 在 `Col01` 下清晰枚举出标准 `HID-compliant touch pad`（`HID_DEVICE_UP:000D_U:0005`）与 `Microsoft Input Configuration Device`（`UP:000D_U:000E`），并定时轮询 `Report ID 0x90` 更新系统设备电量属性。

---

## 2. `ApplePrecisionTrackpadBluetooth.sys` 关键函数拆解

以默认 ImageBase `0x140000000` 为准：

| 函数地址 | 作用还原 | 发现的问题 |
| :--- | :--- | :--- |
| `0x140001000` | 读取并发送 `[0x53, 0xF1, 0x02, 0x01]` 切换触控板至多指模式 | 全驱动仅在 `0x1400041EF`（收到 `SET_FEATURE 0x04`）处调用一次，**无任何后台重试或休眠唤醒恢复定时器** |
| `0x140001818` | 解析 `Report ID 0x31` 蓝牙多点触控单帧（每指 9 字节压缩结构） | 仅接受单帧 `0x31`，不处理双帧合并包 |
| `0x140001A4C` | 单指状态过滤、接触面积与 `Confidence` 计算 | 硬编码新触点 `TouchMajor < 0xC8 (200)` 丢弃、**`Pressure == 0` 直接丢弃**；且在内核态逐指调用双精度浮点 `mulsd` + `sqrt` 计算椭圆面积 |
| `0x140001BB0` | 输入报告分发器（支持 `0x02`, `0x31`, `0x74`, `0x75`） | 收到独立 8 字节 `0x02` 基础鼠标包时直接原样拷贝透传，不触发多指模式重激活；其余未知 ID 一律返回 `0xC000003E` (`STATUS_DATA_ERROR`) |
| `0x140003230` | L2CAP 中断通道 (`0xA1`) 读取完成回调 | 在 `+0x338F` 处仅放行 `0x02` 与 `0x31`；`0x13`、`0x30`、`0x60`、`0x90` 及默认分支（含 **`0xF7` 双帧合并包**）全部被置零丢弃 |

---

## 3. 详细代码级机制还原

### 3.1 L2CAP 中断通道对 `0xF7` 合并包的丢弃（`0x14000338F`）

在 `0x14000338F` 处，`[rdi]` 指向蓝牙 HID 数据载荷（首字节 `0xA1` 为 BT HID `DATA | INPUT` 头，`[rdi+1]` 为 `Report ID`）：

```asm
movzx  edx, byte ptr [rdi+1]   ; edx = Report ID
mov    ecx, edx
sub    ecx, 2                  ; 0x02: Basic Mouse Report -> 透传 8 字节鼠标包
je     14000359Ch
sub    ecx, 11h                ; 0x13 -> 记录日志并丢弃
je     140003555h
sub    ecx, 1Dh                ; 0x30 -> 记录日志并丢弃
je     14000352Eh
sub    ecx, 1                  ; 0x31: 单帧 MT2 多指触控报告 -> 唯一正常解析分支
je     140003455h
sub    ecx, 2Fh                ; 0x60 -> 记录日志并丢弃
je     14000342Bh
mov    r9d, 30h                ; 0x90: 电量报告 -> 记录日志并丢弃
cmp    ecx, r9d
je     140003401h
; default (包括 0xF7 双帧合并包、0xFC/0xFE 分片包):
; 输出 WPP 错误日志后跳至 14000363Ah -> xor r8d, r8d (0 字节完成请求，两帧全丢)
```

**物理现象对应**：
当无操作数秒后，蓝牙基带进入 **Sniff Subrating**，无线传输间隔拉大到 `22.5 ms ~ 45 ms`，而触控板内部仍以 `~11.1 ms` 产生触控帧。此时每次蓝牙唤醒窗口内都会积压 2 帧，固件将其打包为 `0xF7` 发送；旧驱动将所有 `0xF7` 丢弃，导致指针有效刷新率骤降。用力按下微动（Click）时，按键状态跳变迫使链路退出 Sniff 回到 `11.25 ms` 活跃间隔，固件恢复发送单帧 `0x31`，卡顿随之缓解。

> **补充说明**：在开源驱动 `MagicTrackpad2ForWindows v2.3` (`AmtPtpHidFilter/Input.c`) 中，虽然 `0xF7` 目前同样尚未拆包成两帧（而是入队 `HidTransportRecoveryWorkItem` 维持传输读取队列深度），但结合关闭主机端 `HidBth` / `USB Root Hub` 选择性挂起后，可显著减少主机侧主动将链路压入深度挂起的概率。后续若进一步在 `AmtPtpHidFilter` 中补齐 `0xF7` 递归拆包（类似 Linux `hid-magicmouse.c`），还能进一步消除蓝牙干扰或音频并发时的偶发合并丢帧。

### 3.2 轻触吞帧阈值（`0x140001A4C`）

```asm
movzx  ebx, word ptr [rdx+0Ch]       ; 映射后的 TouchMajor
...
mov    r14d, 0C8h                    ; 阈值 = 200
...
; 若该手指不在上一帧已按下集合中（新触点）：
cmp    bx, r14w                      ; TouchMajor < 200 ?
jl     140001B94h                    ; -> 直接丢弃该触点
cmp    word ptr [r11+1Ah], 0         ; Pressure == 0 ?
je     140001B94h                    ; -> 直接丢弃该触点
```

相比之下，`AmtPtpHidFilter` 依据触点状态位 `(f->State & 0x4) != 0` 判定 `TipSwitch`，不强制要求 `Pressure > 0`，因此三代 `PID 0324` 上的轻触滑动响应明显更连贯。
