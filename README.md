# Apple Magic Trackpad 3 (USB-C / `PID 0324`) — Windows Bluetooth Stutter Telemetry & Fix Toolkit

An objective, kernel-level analysis, automated ETW telemetry suite, and fix toolkit for **Apple Magic Trackpad 3 (2021+ Lightning & 2024 USB-C Model A3120, Bluetooth ID `VID_004C&PID_0324`)** and **Magic Trackpad 2 (`PID_0265`)** over **Bluetooth** on Windows 10 and Windows 11 x64.

Instead of relying on subjective "hand-feel" guesswork or resident third-party background utilities, this project disassembles **all four kernel drivers** in the Windows Bluetooth HID data path (`BTHUSB.sys`, `hidbth.sys`, `AmtPtpHidFilter.sys`, and `ApplePrecisionTrackpadBluetooth.sys`) and provides an **autonomous 4-provider Kernel ETW + hardware-timestamp telemetry harness** (`Measure-TrackpadTelemetry.ps1`) to measure microsecond transport stalls and packet loss directly.

---

## 1. Controlled Kernel ETW Benchmark (Before vs. After)

Measured autonomously via [`scripts/Measure-TrackpadTelemetry.ps1`](scripts/Measure-TrackpadTelemetry.ps1) (`-Mode transport`, zero human touch required):

| Kernel Metric | Default Windows Stack | After Toolkit Tuning | Change |
| :--- | :--- | :--- | :--- |
| `BTHUSB` ETW `SelectiveSuspendEnabled` | `true` (enters USB `D2` after ~3s idle) | **`false`** (`SelectiveSuspendDisabledViaRegistry = true`) | Radio stays in `D0` |
| **Post-Idle (`>3.5s`) `BTHPORT -> BTHUSB` USB Wake Stall** | **`63.965 ms`** | **`0.0159 ms`** | **~4,020× faster (`-63.95 ms`)** |
| **Post-5.5s-Idle First-Packet Total Latency** | **`493.652 ms`** (`63.97 ms` USB + `429.68 ms` SSR) | **`22.905 ms`** (`0.016 ms` USB + `22.89 ms` OTA) | **21.5× faster (`-470.75 ms`)** |
| Active 1-Packet L2CAP RTT (`p50`) | `22.25 ms` | **`21.51 ms`** | Native `18`-slot (`11.25 ms`) Sniff |
| Post-5.5s-Idle Full `HidD_GetFeature` (`2×RTT`) | `247.36 ms` | **`103.27 ms`** | **2.40× faster** |

---

## 2. Four Reverse-Engineered Root Causes

Full x86-64 disassembly addresses, assembly listings, and protocol traces are documented in [`docs/reverse-engineering-analysis.md`](docs/reverse-engineering-analysis.md):

1. **`BTHUSB.sys` (`+0x179E4`) Hidden USB `D2` Selective Suspend (`63.97 ms` Stall After ~3s Idle)**
   - Unchecking *"Allow the computer to turn off this device to save power"* on the parent USB Hub (`MSPower_DeviceEnable`) **does not** stop `BTHUSB.sys` from suspending the Bluetooth USB radio into `D2`. Disassembly proves `BTHUSB.sys` opens the Bluetooth USB radio's own PnP `Device Parameters` registry key and checks **`SelectiveSuspendSupported` (`REG_DWORD`)**. Setting `SelectiveSuspendSupported = 0` eliminates the `63.97 ms` USB wake stall completely (`-> 0.016 ms`).
2. **`hidbth.sys` (`+0x1A310` & `+0x3364`) Aggressive Sniff Subrating (`429 ms` OTA Wake Stall)**
   - By default (`SSRSupportLevel = 2`), `hidbth.sys` initializes `HostMinTimeout = 80` slots (`50 ms`) and `HostMaxLatency = 1600` slots (`1000 ms`) because the Magic Trackpad 3's Bluetooth SDP record omits attributes `0x020F`/`0x0210`. Configuring `SSRSupportLevel = 1`, `HostMaxLatency = 18` (`11.25 ms`), and `HostMinTimeout = 1600` (`1000 ms`) under `Services\HIDBTH\Parameters` caps host Sniff Subrating to the trackpad's native `11.25 ms` active touch interval.
3. **`hidbth.sys` (`+0x638B`) `0xB1 DATC` Rejection + `AmtPtpHidFilter` (`Input.c:419`) Mid-Drag 3-Second Disconnect**
   - When multi-contact frames during long click-and-drags exceed the L2CAP `OutMTU`, the trackpad splits the report into `0xA1` (`DATA`) + `0xB1` (`DATC`). Inbox `hidbth.sys` rejects `0xB1` (`HidBth EventID 1`, `ErrorCode 0x80010001`) and passes a truncated `0x31` buffer (`(len - 4) % 9 != 0`) to `AmtPtpHidFilter`. Unpatched `AmtPtpHidFilter v2.3` treats this as mode loss, leaks the read request, and arms `HidTransportRecoveryTimer(3s)`—sending synchronous `SET_FEATURE 0xF1 02 01` 3 seconds later and severing active drags! Fixed in [`patches/AmtPtpHidFilter-v2.3-bluetooth-stutter-fix.patch`](patches/AmtPtpHidFilter-v2.3-bluetooth-stutter-fix.patch).
4. **`Report ID 0xF7` Coalesced Double-Frame Drops (`22.5 ms` Lost per RF Retry) & Legacy Boot Camp Deadzones**
   - Both legacy `ApplePrecisionTrackpadBluetooth.sys (v6.1.8000.6)` (`+0x338F`) and unpatched `AmtPtpHidFilter v2.3` (`Input.c:640`) drop `0xF7` coalesced double-frame packets (`0xF7, len1, pkt1, pkt2`), losing two consecutive `11.25 ms` frames whenever RF contention delays one slot. Legacy Boot Camp additionally drops light touches where `Pressure == 0` or `TouchMajor < 200` (`+0x1A4C`). Upgraded `AmtPtpHidFilter` removes the light-touch deadzone immediately, and [`patches/AmtPtpHidFilter-v2.3-bluetooth-stutter-fix.patch`](patches/AmtPtpHidFilter-v2.3-bluetooth-stutter-fix.patch) adds recursive `0xF7` unpacking + active-touch deferral for 60s `BatteryTick` (`0x90`) polls.

---

## 3. Repository Layout & Usage

| File | Purpose |
| :--- | :--- |
| [`scripts/Diagnose-MagicTrackpad.ps1`](scripts/Diagnose-MagicTrackpad.ps1) | Read-only audit of PnP topology, WHQL signature, Bluetooth battery %, `BTHUSB` `SelectiveSuspendSupported`, `HIDBTH` SSR caps, and 24h `HidBth EventID 1` counts. |
| [`scripts/Upgrade-And-Optimize-MagicTrackpad.ps1`](scripts/Upgrade-And-Optimize-MagicTrackpad.ps1) | Removes legacy Boot Camp drivers/filters, installs WHQL-signed [`MagicTrackpad2ForWindows`](https://github.com/vitoplantamura/MagicTrackpad2ForWindows), applies `BTHUSB` + `HIDBTH` + `AmtPtpHidFilter` kernel parameters, and restarts the Bluetooth USB radio. |
| [`scripts/Measure-TrackpadTelemetry.ps1`](scripts/Measure-TrackpadTelemetry.ps1) | Objective Kernel ETW & hardware-clock telemetry runner wrapping [`scripts/trackpad_telemetry.py`](scripts/trackpad_telemetry.py) (zero external Python packages required). |
| [`patches/AmtPtpHidFilter-v2.3-bluetooth-stutter-fix.patch`](patches/AmtPtpHidFilter-v2.3-bluetooth-stutter-fix.patch) | Upstream C patch for `AmtPtpHidFilter` (`Input.c`, `Battery.c`): recursive `0xF7` unpacking, `0xB1 DATC` truncation recovery without mid-drag `0xF1` resets, and `BatteryTick` active-touch deferral. |
| [`docs/reverse-engineering-analysis.md`](docs/reverse-engineering-analysis.md) | Complete x64 disassembly & Kernel ETW engineering report across `BTHUSB.sys`, `hidbth.sys`, `AmtPtpHidFilter.sys`, and `ApplePrecisionTrackpadBluetooth.sys`. |

### Quick Start (Run PowerShell as Administrator)

1. **Read-only system & registry audit**:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\scripts\Diagnose-MagicTrackpad.ps1
   ```

2. **Apply driver upgrade + `BTHUSB` / `HIDBTH` kernel latency fixes**:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\scripts\Upgrade-And-Optimize-MagicTrackpad.ps1
   ```

3. **Run 100% hands-off objective Kernel ETW transport benchmark** (verifies `BTHUSB` `0.016 ms` dispatch & post-idle wake latency without touching the trackpad):
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\scripts\Measure-TrackpadTelemetry.ps1 -Mode transport
   ```

4. **Run hardware `ScanTime` (100 µs) vs. Host `QPC` frame-loss & jitter capture** during continuous slides or drags:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\scripts\Measure-TrackpadTelemetry.ps1 -Mode frames -DurationSeconds 15
   ```

---

## 4. Hardware Polling Rate Ceiling & Trackpad Battery FAQ

| Device / Transport | Native Report Rate | Frame Interval | Notes |
| :--- | :--- | :--- | :--- |
| 2.4 GHz Wireless Mouse (e.g. Logi Bolt / Lightspeed) | **1000 Hz** | `1.00 ms` | Dedicated 2.4 GHz proprietary receiver |
| Magic Trackpad 3 (**USB-C Wired**) | **~125 Hz** | `8.00 ms` | Zero RF jitter; works concurrently while Bluetooth is paired |
| Magic Trackpad 3 (**Classic Bluetooth**) | **~88.9 Hz** (`18` slots) | `11.25 ms` | Apple firmware ceiling (identical over Bluetooth on macOS) |

- **Does setting `SelectiveSuspendSupported = 0` on `BTHUSB` drain the Magic Trackpad's battery?**
  **No.** `BTHUSB` Selective Suspend only governs the **PC motherboard's internal USB connection** to your Bluetooth adapter (`< 0.1 W` host bus power). The Magic Trackpad's own battery saving is controlled autonomously by Apple's internal trackpad firmware whenever no fingers touch the glass. Keeping the PC's USB Bluetooth controller in `D0` simply guarantees that the very first Bluetooth packet sent when your finger touches the pad is processed in **`0.016 ms`** instead of stalling for **`63.97 ms`**.

---

## Credits & References

- Upstream Windows Precision Touchpad driver: [`vitoplantamura/MagicTrackpad2ForWindows`](https://github.com/vitoplantamura/MagicTrackpad2ForWindows) (forked from [`imbushuo/mac-precision-touchpad`](https://github.com/imbushuo/mac-precision-touchpad))
- Apple multi-touch protocol (`0x31` / `0xF7`) reference: Linux kernel `drivers/hid/hid-magicmouse.c`
