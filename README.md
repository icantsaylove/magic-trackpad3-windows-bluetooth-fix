# Apple Magic Trackpad 3 (USB-C / PID 0324) — Windows Bluetooth Stutter Analysis & Fix Toolkit

If you use an **Apple Magic Trackpad 3 (2021+ Lightning or 2024 USB-C Model A3120, Bluetooth ID `VID_004C&PID_0324`)** over **Bluetooth** on Windows 10 or Windows 11, you have likely encountered these exact symptoms:

- After leaving the trackpad untouched for a few seconds or minutes, **cursor tracking becomes choppy / low-framerate** (not disconnected, just dropping frames).
- **Physically pressing / clicking once** temporarily restores noticeably smoother tracking.
- Even after recovering, Bluetooth tracking still feels slightly less fluid than a 1000 Hz 2.4 GHz wireless mouse.
- Force-installing the widely shared 2022 Apple Boot Camp `6.1.8000.6` driver (`PID_0265`) onto a `PID_0324` trackpad provides no Bluetooth battery indicator and no haptic/click pressure configuration.

This repository documents an **x86-64 disassembly root-cause analysis** of Apple's legacy `ApplePrecisionTrackpadBluetooth.sys (v6.1.8000.6)` driver and provides **one-click PowerShell scripts** to diagnose the stack, cleanly remove legacy Boot Camp filter remnants, install the latest Microsoft-signed open-source driver, and tune host-side Bluetooth power management.

---

## 1. Root-Cause Breakdown

For full x86-64 disassembly offsets and protocol details, see [`docs/reverse-engineering-analysis.md`](docs/reverse-engineering-analysis.md).

### A. Coalesced Double-Frame Packets (`Report ID 0xF7`) Are Dropped on the Floor
- When idle for a few seconds, Classic Bluetooth enters **Sniff / Sniff-Subrating mode**, widening the RF transmission interval from **11.25 ms (~88.9 Hz)** to **22.5 ms – 45 ms**.
- Meanwhile, the trackpad's capacitive touch controller continues scanning at ~90 Hz. Two touch frames accumulate per Bluetooth sniff window, so the trackpad firmware packs both frames into a single coalesced packet with **`Report ID = 0xF7`** (`0xF7, len1, pkt1, pkt2`).
- Disassembling the L2CAP interrupt read completion callback (`+0x338F`) of `ApplePrecisionTrackpadBluetooth.sys (v6.1.8000.6)` reveals that it **only handles `0x02` (basic mouse) and `0x31` (single multi-touch frame)**. Every `0xF7` double-frame packet hits the `default` error branch (`STATUS_DATA_ERROR`, `0xC000003E`) and **both frames are discarded**. Only occasional single `0x31` frames slip through, collapsing effective cursor frame rate to **15–25 Hz**.
- **Why does physically clicking once make it recover?** A physical Force Touch button click triggers a state transition that forces the Bluetooth baseband out of Sniff subrating back to the active 11.25 ms polling interval, so the firmware resumes sending single `0x31` packets.

### B. Hardcoded `Pressure == 0` & `TouchMajor < 200` Deadzone Filter (`+0x1A4C`)
- In the per-contact parser (`+0x1A4C`) of `ApplePrecisionTrackpadBluetooth.sys`, newly detected contacts are rejected if:
  1. Transformed `TouchMajor < 200 (0xC8)`, **or**
  2. Capacitive **`Pressure == 0`**.
- On newer `PID 0324` (Magic Trackpad 3 / USB-C) sensors, light gliding touches frequently report `Pressure = 0` on initial contact, causing intermittent dropped frames until you press harder or click—which spikes pressure/area above the threshold and locks the contact ID into the active tracking table.

### C. No Background Multi-Touch Mode Recovery Timer (`+0x1000` / `+0x1C19`)
- The legacy Apple driver sends the multi-touch activation feature report (`[0x53, 0xF1, 0x02, 0x01]`) only once at initial `SET_FEATURE (0x04)` startup, with no recovery timer. If the trackpad wakes from deep internal sleep in fallback 8-byte Mouse Mode (`Report ID 0x02`), the driver blindly passes coarse mouse packets through without re-arming multi-touch mode.

### D. Hardware Polling Rate Ceiling (Trackpad vs. 1000 Hz Mouse)
| Device / Connection Mode | Max Hardware Polling Rate | Frame Interval | Notes |
| :--- | :--- | :--- | :--- |
| 2.4 GHz Gaming / Office Mouse (e.g., Logi Bolt) | **1000 Hz** | 1.0 ms | Ultra-smooth on 120 Hz+ displays |
| Magic Trackpad 3 (**USB-C Wired**) | **~125 Hz** | 8.0 ms | Zero wireless jitter, lowest latency |
| Magic Trackpad 3 (**Classic Bluetooth**) | **~88.9 Hz** | 11.25 ms | Firmware ceiling (same over Bluetooth on macOS) |

Concurrent **Classic Bluetooth audio (A2DP/HFP)** on the same radio or nearby **2.4 GHz dongles / unshielded USB 3.0 ports** can also contend for airtime slots and trigger packet coalescing or jitter.

---

## 2. Quick Start (PowerShell)

What this toolkit automates:
1. **Cleanly removes legacy 2022 Boot Camp trackpad drivers** (backs up existing packages, uninstalls `ApplePrecisionTrackpad*.inf`, strips stale `LowerFilters = ApplePrecisionTrackpadBluetooth` on `BTHENUM` nodes to prevent Code 19, and purges disconnected phantom HID nodes).
2. **Downloads & installs the latest [`vitoplantamura/MagicTrackpad2ForWindows`](https://github.com/vitoplantamura/MagicTrackpad2ForWindows) release** (kernel filter `AmtPtpHidFilter.sys` carries an official `Microsoft Windows Hardware Compatibility Publisher` WHQL signature; works on both Windows 11 and Windows 10 x64 without Test Signing):
   - Native `PID 0324` (Magic Trackpad 3 / USB-C) & `PID 0265` support;
   - No `Pressure == 0` light-touch deadzone; includes `HidTransportRecoveryTimer` and dropped-slot pointer-lock recovery;
   - Reports **live Bluetooth battery percentage** natively to Windows Settings and deploys the WinUI 3 Control Panel (haptic click firmness, silent clicking, palm rejection, and live multi-touch contact visualizer).
3. **Disables host-side Windows power-off / selective suspend** on the trackpad Bluetooth HID node and the parent USB Root Hub carrying the Bluetooth adapter.

### Usage

Open **PowerShell as Administrator**:

1. **Read-only diagnostics** (makes zero changes to your system):
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\scripts\Diagnose-MagicTrackpad.ps1
   ```

2. **One-click legacy cleanup + driver upgrade + host Bluetooth power tuning**:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\scripts\Upgrade-And-Optimize-MagicTrackpad.ps1
   ```
   *(Optional flag: pass `-KeepBatteryUsbSuspend` if you want to keep global USB Selective Suspend enabled when your laptop is running on DC battery power, while still keeping the trackpad node awake.)*

---

## 3. FAQ

### Does disabling Windows' *"Allow the computer to turn off this device to save power"* drain the Magic Trackpad's battery?
**No.** There are two completely independent power-saving mechanisms:
- **Trackpad-side power saving** is managed autonomously by Apple's onboard firmware inside the trackpad. Within seconds of lifting your fingers, the trackpad lowers its capacitive scan rate; after prolonged inactivity (or when the PC sleeps/powers off), it enters deep sleep and **wakes instantly on touch or click**. Battery life remains 1+ month per charge.
- **Host-side Windows selective suspend** only powers down the PC's internal USB Bluetooth bus / Windows HID driver node (saving < 0.1 W on the PC motherboard). Leaving host-side suspend enabled causes state desynchronization where the trackpad wakes up immediately on touch while the Windows HID stack is still waking from D2/D3 suspend.

---

## Credits & Upstream Projects

- Open-source Windows Precision Touchpad driver: [`vitoplantamura/MagicTrackpad2ForWindows`](https://github.com/vitoplantamura/MagicTrackpad2ForWindows) (forked from [`imbushuo/mac-precision-touchpad`](https://github.com/imbushuo/mac-precision-touchpad))
- Protocol reference: Linux kernel `drivers/hid/hid-magicmouse.c`
