# Reverse-Engineering Analysis: `ApplePrecisionTrackpadBluetooth.sys` (v6.1.8000.6) Bluetooth Stutter on Magic Trackpad 3 (`PID 0324`)

This document details an x86-64 disassembly and HID protocol comparison between Apple's Boot Camp driver `ApplePrecisionTrackpadBluetooth.sys` (version `6.1.8000.6`, timestamp `2022-04-08`, `41,896` bytes) and the modern open-source filter `AmtPtpHidFilter.sys` (`MagicTrackpad2ForWindows v2.3`) when driving an **Apple Magic Trackpad 3 (`VID_004C&PID_0324`)** over Bluetooth.

---

## 1. Device Tree Topology & INF Binding Differences

### Legacy Boot Camp Driver (`ApplePrecisionTrackpadBluetooth.inf`, `6.1.8000.6`)
- The INF only declares the Magic Trackpad 2 hardware ID:
  ```ini
  BTHENUM\{00001124-0000-1000-8000-00805f9b34fb}_VID&0001004c_PID&0265
  ```
- Users with a Magic Trackpad 3 (`PID&0324`) typically force-install this INF manually via Device Manager (*Have Disk*), attaching `ApplePrecisionTrackpadBluetooth` as a `LowerFilters` driver directly on the parent `BTHENUM` Bluetooth HID transport node (underneath `HidBth`).
- Side effects:
  - During initial Bluetooth pairing before descriptor interception takes effect, `Col02` frequently caches `MatchingDeviceId = HID_DEVICE_UPR:FF00-FFFF` (`HID-compliant vendor-defined device`).
  - Uninstalling the INF without scrubbing `LowerFilters` on the `BTHENUM` registry key can leave a dangling filter reference (`Code 19`).
  - No battery telemetry (`Report ID 0x90` is explicitly discarded).

### Modern Open-Source Signed Driver (`AmtPtpDevice.inf`, `MagicTrackpad2ForWindows v2.3`)
- Leaves the parent `BTHENUM` transport node cleanly bound to Windows inbox `hidbth.inf` (`Bluetooth HID Device`).
- Natively matches `PID&0324` child HID collections in the INF:
  ```ini
  HID\{00001124-0000-1000-8000-00805f9b34fb}_VID&0001004c_PID&0324&Col01 -> AmtPtpHidFilter.sys
  HID\{00001124-0000-1000-8000-00805f9b34fb}_VID&0001004c_PID&0324&Col02 -> NullDevice
  ```
- Enumerates a clean child `HID-compliant touch pad` (`HID_DEVICE_UP:000D_U:0005`) and `Microsoft Input Configuration Device` (`UP:000D_U:000E`), while periodically polling `Report ID 0x90` to populate `DEVPKEY_Device_BatteryLife` in Windows.

---

## 2. Key Function Map in `ApplePrecisionTrackpadBluetooth.sys`

Addresses below use the PE default `ImageBase = 0x140000000`:

| Address | Reconstructed Role | Identified Defect |
| :--- | :--- | :--- |
| `0x140001000` | Queries Feature `0xF1` and sends `[0x53, 0xF1, 0x02, 0x01]` to enable multi-touch mode | Invoked from **only one callsite** (`0x1400041EF` on `SET_FEATURE 0x04`). Zero background retry or idle-wake recovery timer. |
| `0x140001818` | Parses single-frame Bluetooth MT2 reports (`Report ID 0x31`, 4-byte header + 9 bytes/finger) | Rejects anything other than single `0x31` frames. |
| `0x140001A4C` | Per-finger contact filtering, ellipse area calculation, and `Confidence` bit assignment | Hardcodes `TouchMajor < 0xC8 (200)` drop and **`Pressure == 0` drop** for new contacts; executes kernel-mode `mulsd` + `sqrt` per finger per frame. |
| `0x140001BB0` | Input report dispatcher (`0x02`, `0x31`, `0x74`, `0x75`) | Passes standalone 8-byte `0x02` basic mouse packets straight through without re-arming multi-touch mode; returns `0xC000003E` (`STATUS_DATA_ERROR`) for all other report IDs. |
| `0x140003230` | L2CAP Interrupt Channel (`0xA1`) read completion callback | At `+0x338F`, processes only `0x02` and `0x31`; drops `0x13`, `0x30`, `0x60`, `0x90`, and the `default` branch (including **`0xF7` coalesced double packets**). |

---

## 3. Disassembly Evidence

### 3.1 `Report ID 0xF7` Coalesced Double-Frame Drop (`0x14000338F`)

At `0x14000338F`, `rdi` points to the raw Bluetooth HID interrupt payload (`[rdi+0] == 0xA1` BT HID `DATA | INPUT` header, `[rdi+1] == Report ID`):

```asm
movzx  edx, byte ptr [rdi+1]   ; edx = Report ID
mov    ecx, edx
sub    ecx, 2                  ; 0x02: Basic Mouse Report -> pass through 8-byte mouse report
je     14000359Ch
sub    ecx, 11h                ; 0x13 -> log WPP event and drop
je     140003555h
sub    ecx, 1Dh                ; 0x30 -> log WPP event and drop
je     14000352Eh
sub    ecx, 1                  ; 0x31: Single MT2 multi-touch frame -> ONLY parsed multi-touch path
je     140003455h
sub    ecx, 2Fh                ; 0x60 -> log WPP event and drop
je     14000342Bh
mov    r9d, 30h                ; 0x90: Battery status report -> log WPP event and drop
cmp    ecx, r9d
je     140003401h
; default (includes 0xF7 coalesced two-in-one packet, 0xFC / 0xFE split packets):
; Logs WPP warning and jumps to 14000363Ah -> xor r8d, r8d (completes read with 0 bytes, discarding both frames)
```

**Why this causes post-idle choppy cursor movement and recovery on click:**
When untouched for a short window, the Bluetooth ACL link enters **Sniff Subrating**, stretching transmission slots to `22.5 ms – 45 ms` while the touch controller still samples every `~11.1 ms`. Two frames accumulate before the next transmit window and are encapsulated by the trackpad firmware into a single `0xF7` packet (`0xF7, pkt1_len, <pkt1>, <pkt2>`). Because `ApplePrecisionTrackpadBluetooth.sys` discards every `0xF7` packet, only occasional uncoalesced `0x31` frames reach Windows, slashing effective tracking rate to ~15–25 Hz. Depressing the physical click button forces an immediate exit from Sniff subrating back to the `11.25 ms` active interval, returning traffic to single `0x31` packets.

> **Note on `AmtPtpHidFilter` (`MagicTrackpad2ForWindows v2.3`)**: Inspection of `AmtPtpHidFilter/Input.c` shows that `case 0xF7:` currently also falls through to `HidTransportRecoveryWorkItem` rather than recursively unpacking the two sub-packets (unlike Linux's `hid-magicmouse.c`). Disabling host-side selective suspend on `HidBth` and the parent USB Root Hub remains important to minimize host-initiated suspend transitions, and adding recursive `0xF7` unpacking upstream in `AmtPtpHidFilter` is a promising future enhancement for congested 2.4 GHz environments.

### 3.2 Light-Touch Deadzone Threshold (`0x140001A4C`)

```asm
movzx  ebx, word ptr [rdx+0Ch]       ; Curve-mapped TouchMajor
...
mov    r14d, 0C8h                    ; Hardcoded threshold = 200
...
; For any contact ID not already active (TipSwitch=1) in the previous frame:
cmp    bx, r14w                      ; TouchMajor < 200 ?
jl     140001B94h                    ; -> Drop contact
cmp    word ptr [r11+1Ah], 0         ; Pressure == 0 ?
je     140001B94h                    ; -> Drop contact
```

By contrast, `AmtPtpHidFilter` derives `TipSwitch` directly from the touch state bitmask (`(f->State & 0x4) != 0`) without requiring non-zero pressure, preserving feather-light glides on `PID 0324` hardware.
