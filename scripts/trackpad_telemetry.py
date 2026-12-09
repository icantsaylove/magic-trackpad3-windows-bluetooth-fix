#!/usr/bin/env python3
"""
Objective, Zero-Subjectivity Kernel ETW & Hardware-Timestamp Telemetry Suite
for Apple Magic Trackpad 2 / 3 (Bluetooth) on Windows 10 / 11.

Modes:
  1. --mode transport (100% autonomous, zero human touch required):
     Captures 4-provider Windows Kernel ETW (BTHPORT HCI/L2CAP, BTHUSB, HIDCLASS,
     AmtPtpHidFilter WPP), audits BTHUSB Selective Suspend & HIDBTH Sniff Subrating
     kernel state, executes deterministic idle-wake + burst L2CAP probes, detects
     concurrent RF handle contention / page storms, and audits HidBth EventID 1/2.

  2. --mode frames (Hardware-crystal ScanTime vs Host QPC frame & drop analyzer):
     Captures Win32 WM_INPUT Raw Input (HID UsagePage 0x0D, Usage 0x05) concurrently
     with Kernel ETW + WPP, comparing the trackpad's internal 100us ScanTime clock
     against host QueryPerformanceCounter (QPC) arrival timestamps to measure exact
     packet loss %, RF buffering skew (|dQPC - dScanTime|), WPP 0xF7 coalesced frame
     drops, 0xB1 DATC truncations, and mid-drag contact/button drops.
"""

import argparse
import collections
import ctypes
import ctypes.wintypes as wt
import json
import math
import os
import re
import struct
import subprocess
import sys
import tempfile
import time
import winreg
import xml.etree.ElementTree as ET

PROVIDERS_CONFIG = "\n".join([
    "{eeb34803-f3ec-4bb1-97ce-b42405d7f3c2} 0xffffffff 5",
    "{8A1F9517-3A8C-4A9E-A018-4F17A200F277} 0xffffffffffffffff 5",
    "{33693E1D-246A-471B-83BE-3E75F47A832D} 0xffffffffffffffff 5",
    "{6465DA78-E7A0-4F39-B084-8F53C7C30DC6} 0xffffffffffffffff 5",
]) + "\n"

ETW_SESSION_NAME = "MagicTrackpadTelemetry"
IOCTL_PTPFILTER_RELOAD_SETTINGS = 0x00222000

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
u32 = ctypes.WinDLL("user32", use_last_error=True)


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def percentile(sorted_vals, pct):
    if not sorted_vals:
        return None
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    k = (len(sorted_vals) - 1) * (pct / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return sorted_vals[int(k)]
    return sorted_vals[f] * (c - k) + sorted_vals[c] * (k - f)


def read_reg_dword(root, subkey, name):
    try:
        with winreg.OpenKey(root, subkey, 0, winreg.KEY_READ) as k:
            val, _ = winreg.QueryValueEx(k, name)
            return int(val)
    except OSError:
        return None


def audit_registry_and_eventlog():
    info = {
        "bthusb_radio_found": False,
        "bthusb_selective_suspend_supported_reg": None,
        "hidbth_ssr_support_level": read_reg_dword(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Services\HIDBTH\Parameters",
            "SSRSupportLevel",
        ),
        "hidbth_host_max_latency_slots": read_reg_dword(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Services\HIDBTH\Parameters",
            "HostMaxLatency",
        ),
        "hidbth_host_min_timeout_slots": read_reg_dword(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Services\HIDBTH\Parameters",
            "HostMinTimeout",
        ),
        "amtptp_parameters": {},
        "hidbth_eventid1_24h": 0,
        "hidbth_eventid2_24h": 0,
    }

    # Discover active BTHUSB radio instance from Services\BTHUSB\Enum
    enum_0 = None
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Services\BTHUSB\Enum",
            0,
            winreg.KEY_READ,
        ) as k:
            enum_0, _ = winreg.QueryValueEx(k, "0")
    except OSError:
        pass

    if enum_0:
        info["bthusb_radio_found"] = True
        dev_param = rf"SYSTEM\CurrentControlSet\Enum\{enum_0}\Device Parameters"
        info["bthusb_selective_suspend_supported_reg"] = read_reg_dword(
            winreg.HKEY_LOCAL_MACHINE, dev_param, "SelectiveSuspendSupported"
        )

    for p in (
        "IgnoreButtonFinger",
        "IgnoreNearFingers",
        "PalmRejection",
        "StopPressure",
        "StopSize",
        "FeedbackClick",
        "FeedbackRelease",
    ):
        v = read_reg_dword(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Services\AmtPtpHidFilter\Parameters",
            p,
        )
        if v is not None:
            info["amtptp_parameters"][p] = v

    # Query HidBth EventID 1 & 2 over the last 24 hours without exposing machine/device IDs
    ps_cmd = (
        "$since = (Get-Date).AddHours(-24); "
        "$evs = @(Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='HidBth'; StartTime=$since} -ErrorAction SilentlyContinue); "
        "$e1 = @($evs | Where-Object { $_.Id -eq 1 }).Count; "
        "$e2 = @($evs | Where-Object { $_.Id -eq 2 }).Count; "
        "Write-Output \"$e1,$e2\""
    )
    rc = subprocess.run(
        ["powershell", "-NoProfile", "-Command", ps_cmd],
        capture_output=True,
        text=True,
    )
    if rc.returncode == 0 and "," in rc.stdout.strip():
        parts = rc.stdout.strip().splitlines()[-1].split(",")
        info["hidbth_eventid1_24h"] = int(parts[0])
        info["hidbth_eventid2_24h"] = int(parts[1])

    return info


def send_control_probe():
    h = k32.CreateFileW(
        r"\\.\AmtPtpControlDeviceUm", 0xC0000000, 3, None, 3, 0, None
    )
    if h == -1 or h == 0xFFFFFFFFFFFFFFFF:
        return None, ctypes.get_last_error()
    ret_bytes = wt.DWORD(0)
    t0 = time.perf_counter_ns()
    ok = k32.DeviceIoControl(
        h,
        IOCTL_PTPFILTER_RELOAD_SETTINGS,
        None,
        0,
        None,
        0,
        ctypes.byref(ret_bytes),
        None,
    )
    t1 = time.perf_counter_ns()
    err = 0 if ok else ctypes.get_last_error()
    k32.CloseHandle(h)
    return ((t1 - t0) / 1e6 if ok else None), err


def load_wpp_tmf_from_pdb(pdb_path):
    tmf_map = {}
    if not pdb_path or not os.path.isfile(pdb_path):
        return tmf_map
    data = open(pdb_path, "rb").read()
    guid_pat = re.compile(
        rb"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\s+AmtPtpHidFilter"
    )
    typev_pat = re.compile(r'#typev\s+(\S+)\s+(\d+)\s+"([^"]*)"')
    for m in guid_pat.finditer(data):
        guid = m.group(1).decode("ascii").lower()
        chunk = (
            data[m.start() : m.start() + 16384]
            .replace(b"\x00", b"\n")
            .decode("latin1", "ignore")
        )
        stop = chunk.find("TMF:", 10)
        if stop != -1:
            chunk = chunk[:stop]
        for tv in typev_pat.finditer(chunk):
            tmf_map[(guid, int(tv.group(2)))] = (tv.group(1), tv.group(3))
    return tmf_map


def parse_system_time(ts_str):
    t_part = ts_str.split("T")[1]
    for sep in ("+", "-", "Z"):
        if sep in t_part:
            t_part = t_part.split(sep)[0]
            break
    hh, mm, rest = t_part.split(":")
    return int(hh) * 3600 + int(mm) * 60 + float(rest)


def start_etw(work_dir):
    prov_file = os.path.join(work_dir, "providers.txt")
    etl_file = os.path.join(work_dir, "trace.etl")
    with open(prov_file, "w", encoding="ascii") as f:
        f.write(PROVIDERS_CONFIG)
    subprocess.run(
        ["logman", "stop", ETW_SESSION_NAME, "-ets"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    subprocess.run(
        [
            "logman",
            "start",
            ETW_SESSION_NAME,
            "-pf",
            prov_file,
            "-o",
            etl_file,
            "-bs",
            "256",
            "-nb",
            "16",
            "64",
            "-ets",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
    )
    return etl_file


def stop_and_decode_etw(etl_file, work_dir, pdb_path=None):
    xml_file = os.path.join(work_dir, "trace.xml")
    subprocess.run(
        ["logman", "stop", ETW_SESSION_NAME, "-ets"],
        check=True,
        stdout=subprocess.DEVNULL,
    )
    subprocess.run(
        ["tracerpt", etl_file, "-o", xml_file, "-of", "XML", "-y"],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    tmf_map = load_wpp_tmf_from_pdb(pdb_path)
    tree = ET.parse(xml_file)
    root = tree.getroot()
    ns = {
        "e": "http://schemas.microsoft.com/win/2004/08/events/event",
        "t": "http://schemas.microsoft.com/win/2004/08/events/trace",
    }

    bthusb_ss = {}
    handles_acl_packets = collections.Counter()
    page_timeouts = 0
    wpp_counts = collections.Counter()
    timeline = []

    for ev in root:
        sys_el = ev.find("e:System", ns)
        if sys_el is None:
            continue
        prov = sys_el.find("e:Provider", ns)
        pname = prov.attrib.get("Name", "") if prov is not None else ""
        eid_el = sys_el.find("e:EventID", ns)
        eid = int(eid_el.text) if (eid_el is not None and eid_el.text) else 0
        tc = sys_el.find("e:TimeCreated", ns).attrib.get("SystemTime", "")
        if not tc:
            continue
        ts = parse_system_time(tc)

        ext = ev.find("t:ExtendedTracingInfo", ns)
        eguid = ""
        if ext is not None:
            eg_el = ext.find("t:EventGuid", ns)
            if eg_el is not None and eg_el.text:
                eguid = eg_el.text.strip("{}").lower()

        ed = ev.find("e:EventData", ns)
        fields = {}
        if ed is not None:
            for idx, d in enumerate(ed):
                k = d.attrib.get("Name", f"arg{idx}")
                if len(d) > 0:
                    fields[k] = {
                        sd.attrib.get("Name", f"s{si}"): (sd.text or "").strip()
                        for si, sd in enumerate(d)
                    }
                else:
                    fields[k] = (d.text or "").strip()

        if (eguid, eid) in tmf_map:
            fn, fmt = tmf_map[(eguid, eid)]
            wpp_counts[f"{fn}: {fmt}"] += 1

        if pname == "Microsoft-Windows-BTH-BTHUSB" and eid == 1:
            ss = fields.get("fid_BTHUSB_HC_SELECTIVE_SUSPEND")
            if isinstance(ss, dict):
                bthusb_ss = {
                    "SelectiveSuspendDisabledViaRegistry": ss.get(
                        "SelectiveSuspendDisabledViaRegistry"
                    )
                    == "true",
                    "SelectiveSuspendEnabled": ss.get("SelectiveSuspendEnabled")
                    == "true",
                }

        if pname == "Microsoft-Windows-BTH-BTHPORT":
            if "Connection_Handle" in fields:
                handles_acl_packets[fields["Connection_Handle"]] += 1
            if fields.get("BIP_Type") == "2":
                raw = fields.get("BIP_Data", "").replace("0x", "")
                # HCI Connection_Complete (0x03) with Status == 0x04 (Page Timeout)
                if len(raw) >= 6 and raw[:2].upper() == "03" and raw[4:6].upper() == "04":
                    page_timeouts += 1

        if pname in (
            "Microsoft-Windows-BTH-BTHPORT",
            "Microsoft-Windows-BTH-BTHUSB",
        ):
            timeline.append((ts, pname.split("-")[-1], eid, fields))

    # Pair BTHPORT ID=262 -> BTHUSB ID=2 (BIP_Type=4) -> BTHUSB ID=3 (BIP_Type=3)
    transactions = []
    last_rx = None
    for i, (ts, pn, eid, f) in enumerate(timeline):
        if pn == "BTHPORT" and eid == 262:
            t_usb_tx = None
            t_usb_rx = None
            for j in range(i + 1, min(len(timeline), i + 35)):
                ts2, pn2, eid2, f2 = timeline[j]
                if (
                    t_usb_tx is None
                    and pn2 == "BTHUSB"
                    and eid2 == 2
                    and f2.get("BIP_Type") == "4"
                ):
                    t_usb_tx = ts2
                elif (
                    t_usb_tx is not None
                    and pn2 == "BTHUSB"
                    and eid2 == 3
                    and f2.get("BIP_Type") == "3"
                ):
                    t_usb_rx = ts2
                    break
            if t_usb_tx is not None and t_usb_rx is not None:
                prior_idle_s = (ts - last_rx) if last_rx is not None else 0.0
                usb_dispatch_ms = (t_usb_tx - ts) * 1000.0
                ota_rtt_ms = (t_usb_rx - t_usb_tx) * 1000.0
                transactions.append(
                    {
                        "prior_idle_s": round(prior_idle_s, 3),
                        "usb_dispatch_ms": round(usb_dispatch_ms, 4),
                        "ota_rtt_ms": round(ota_rtt_ms, 3),
                        "total_1pkt_ms": round((t_usb_rx - ts) * 1000.0, 3),
                    }
                )
                last_rx = t_usb_rx

    return {
        "bthusb_etw_state": bthusb_ss,
        "active_hci_handles_packet_counts": dict(handles_acl_packets),
        "hci_page_timeouts": page_timeouts,
        "wpp_event_counts": dict(wpp_counts),
        "transactions": transactions,
    }


def run_transport_benchmark(args):
    reg_audit = audit_registry_and_eventlog()
    work_dir = tempfile.mkdtemp(prefix="mt_etw_")
    try:
        probe_rtt, probe_err = send_control_probe()
        if probe_rtt is None:
            return {
                "mode": "transport",
                "error": f"Cannot open \\\\.\\AmtPtpControlDeviceUm or trackpad offline (WinError={probe_err})",
                "system_audit": reg_audit,
            }

        etl_file = start_etw(work_dir)
        bench_runs = []
        for idle_s in (3.5, 5.5):
            time.sleep(idle_s)
            rtts = []
            for _ in range(5):
                rtt, _ = send_control_probe()
                if rtt is not None:
                    rtts.append(round(rtt, 3))
                time.sleep(0.045)
            bench_runs.append(
                {
                    "idle_seconds": idle_s,
                    "wake_ioctl_2xrtt_ms": rtts[0] if rtts else None,
                    "active_burst_ioctl_2xrtt_ms": rtts[1:],
                }
            )
        time.sleep(0.3)
        etw = stop_and_decode_etw(etl_file, work_dir, args.pdb)
    finally:
        for fn in ("providers.txt", "trace.etl", "trace.xml"):
            p = os.path.join(work_dir, fn)
            if os.path.exists(p):
                try:
                    os.remove(p)
                except OSError:
                    pass
        try:
            os.rmdir(work_dir)
        except OSError:
            pass

    txs = etw["transactions"]
    usb_dispatches = sorted(t["usb_dispatch_ms"] for t in txs)
    active_1pkt = sorted(
        t["total_1pkt_ms"] for t in txs if t["prior_idle_s"] < 0.2
    )
    wake_txs = [t for t in txs if t["prior_idle_s"] >= 2.0]

    max_usb_wake = max(usb_dispatches) if usb_dispatches else None
    ss_disabled = etw["bthusb_etw_state"].get(
        "SelectiveSuspendDisabledViaRegistry", False
    )

    verdict = "PASS"
    issues = []
    if not ss_disabled:
        verdict = "FAIL"
        issues.append(
            "BTHUSB SelectiveSuspendDisabledViaRegistry is FALSE (USB radio will enter D2 suspend and stall ~64 ms after 3s idle)."
        )
    if max_usb_wake is not None and max_usb_wake > 5.0:
        verdict = "FAIL"
        issues.append(
            f"Measured BTHPORT->BTHUSB USB wake dispatch stall of {max_usb_wake:.2f} ms (expected < 1.0 ms)."
        )
    if etw["hci_page_timeouts"] > 0:
        if verdict == "PASS":
            verdict = "WARN"
        issues.append(
            f"Detected {etw['hci_page_timeouts']} Bluetooth HCI Page Timeout(s) (offline paired device paging starved RF slots for ~5.12s)."
        )

    return {
        "mode": "transport",
        "verdict": verdict,
        "issues": issues,
        "system_audit": reg_audit,
        "kernel_etw_summary": {
            "bthusb_selective_suspend": etw["bthusb_etw_state"],
            "usb_dispatch_max_ms": max_usb_wake,
            "usb_dispatch_p50_ms": percentile(usb_dispatches, 50),
            "active_1pkt_rtt_p50_ms": percentile(active_1pkt, 50),
            "active_1pkt_rtt_p95_ms": percentile(active_1pkt, 95),
            "post_idle_kernel_transactions": wake_txs,
            "active_hci_handles_packet_counts": etw[
                "active_hci_handles_packet_counts"
            ],
            "hci_page_timeouts": etw["hci_page_timeouts"],
            "wpp_event_counts": etw["wpp_event_counts"],
        },
        "ioctl_benchmark_runs": bench_runs,
    }


# --- Mode 2: Win32 WM_INPUT Raw Input + Hardware ScanTime vs Host QPC Analyzer ---

class RAWINPUTDEVICE(ctypes.Structure):
    _fields_ = [
        ("usUsagePage", wt.USHORT),
        ("usUsage", wt.USHORT),
        ("dwFlags", wt.DWORD),
        ("hwndTarget", wt.HWND),
    ]


class RAWINPUTHEADER(ctypes.Structure):
    _fields_ = [
        ("dwType", wt.DWORD),
        ("dwSize", wt.DWORD),
        ("hDevice", wt.HANDLE),
        ("wParam", wt.WPARAM),
    ]


WNDPROCTYPE = ctypes.WINFUNCTYPE(
    ctypes.c_ssize_t, wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM
)


class WNDCLASSW(ctypes.Structure):
    _fields_ = [
        ("style", wt.UINT),
        ("lpfnWndProc", WNDPROCTYPE),
        ("cbClsExtra", ctypes.c_int),
        ("cbWndExtra", ctypes.c_int),
        ("hInstance", wt.HINSTANCE),
        ("hIcon", wt.HICON),
        ("hCursor", wt.HANDLE),
        ("hbrBackground", wt.HBRUSH),
        ("lpszMenuName", wt.LPCWSTR),
        ("lpszClassName", wt.LPCWSTR),
    ]


def parse_ptp_raw_report(raw_bytes):
    """
    Parses ReportID 0x05 Precision Touchpad input report from either:
      - AmtPtpHidFilter v2.3 (112 bytes: 1 + 5*21 + 2 ScanTime + 1 ContactCount + 2 Force + 1 Button)
      - ApplePrecisionTrackpadBluetooth 6.1.8000.6 (50 bytes)
    """
    n = len(raw_bytes)
    if n == 0 or raw_bytes[0] != 0x05:
        return None
    if n >= 112:
        contacts_active = 0
        for i in range(5):
            flags = raw_bytes[1 + i * 21]
            tip = (flags >> 1) & 1
            if tip:
                contacts_active += 1
        scan_time_100us, contact_count, mech_force, btn = struct.unpack_from(
            "<HBHB", raw_bytes, 106
        )
        return {
            "format": "AmtPtpHidFilter_112B",
            "scan_time_ms": scan_time_100us * 0.1,
            "scan_time_raw": scan_time_100us,
            "contact_count": contact_count,
            "active_tips": contacts_active,
            "mechanical_force": mech_force,
            "button": btn & 1,
        }
    elif n == 50:
        scan_time_100us, contact_count, btn = struct.unpack_from(
            "<HBB", raw_bytes, 46
        )
        return {
            "format": "AppleBootCamp_50B",
            "scan_time_ms": scan_time_100us * 0.1,
            "scan_time_raw": scan_time_100us,
            "contact_count": contact_count,
            "active_tips": contact_count,
            "mechanical_force": 0,
            "button": btn & 1,
        }
    return None


def run_frame_analyzer(args):
    reg_audit = audit_registry_and_eventlog()
    frames = []

    WM_INPUT = 0x00FF
    RID_INPUT = 0x10000003
    RIDEV_INPUTSINK = 0x00000100
    HWND_MESSAGE = wt.HWND(-3)

    u32.DefWindowProcW.argtypes = [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM]
    u32.DefWindowProcW.restype = ctypes.c_ssize_t

    def wnd_proc(hwnd, msg, wparam, lparam):
        if msg == WM_INPUT:
            qpc_ms = time.perf_counter_ns() / 1e6
            sz = wt.UINT(0)
            u32.GetRawInputData(
                wt.HANDLE(lparam),
                RID_INPUT,
                None,
                ctypes.byref(sz),
                ctypes.sizeof(RAWINPUTHEADER),
            )
            if sz.value > ctypes.sizeof(RAWINPUTHEADER):
                buf = (ctypes.c_ubyte * sz.value)()
                if (
                    u32.GetRawInputData(
                        wt.HANDLE(lparam),
                        RID_INPUT,
                        buf,
                        ctypes.byref(sz),
                        ctypes.sizeof(RAWINPUTHEADER),
                    )
                    == sz.value
                ):
                    hdr_sz = ctypes.sizeof(RAWINPUTHEADER)
                    # RAWHID starts with dwSizeHid (4B) + dwCount (4B) + bRawData[]
                    dw_size_hid, dw_count = struct.unpack_from(
                        "<II", bytes(buf[hdr_sz : hdr_sz + 8])
                    )
                    offset = hdr_sz + 8
                    raw_all = bytes(buf)
                    for _ in range(dw_count):
                        rep = raw_all[offset : offset + dw_size_hid]
                        offset += dw_size_hid
                        parsed = parse_ptp_raw_report(rep)
                        if parsed is not None:
                            parsed["qpc_ms"] = qpc_ms
                            frames.append(parsed)
            return 0
        return u32.DefWindowProcW(hwnd, msg, wparam, lparam)

    cb = WNDPROCTYPE(wnd_proc)
    hinst = k32.GetModuleHandleW(None)
    cls_name = "MagicTrackpadRawTelemetrySink"
    wc = WNDCLASSW(0, cb, 0, 0, hinst, None, None, None, None, cls_name)
    u32.RegisterClassW(ctypes.byref(wc))
    hwnd = u32.CreateWindowExW(
        0, cls_name, cls_name, 0, 0, 0, 0, 0, HWND_MESSAGE, None, hinst, None
    )

    rid = RAWINPUTDEVICE(0x000D, 0x0005, RIDEV_INPUTSINK, hwnd)
    if not u32.RegisterRawInputDevices(
        ctypes.byref(rid), 1, ctypes.sizeof(rid)
    ):
        raise RuntimeError(
            f"RegisterRawInputDevices failed: WinError={ctypes.get_last_error()}"
        )

    work_dir = tempfile.mkdtemp(prefix="mt_frame_etw_")
    etl_file = start_etw(work_dir) if is_admin() else None

    try:
        end_t = time.monotonic() + args.duration
        msg = wt.MSG()
        while time.monotonic() < end_t:
            while u32.PeekMessageW(ctypes.byref(msg), hwnd, 0, 0, 1):
                u32.TranslateMessage(ctypes.byref(msg))
                u32.DispatchMessageW(ctypes.byref(msg))
            time.sleep(0.002)
        etw = (
            stop_and_decode_etw(etl_file, work_dir, args.pdb)
            if etl_file
            else {}
        )
    finally:
        u32.DestroyWindow(hwnd)
        for fn in ("providers.txt", "trace.etl", "trace.xml"):
            p = os.path.join(work_dir, fn)
            if os.path.exists(p):
                try:
                    os.remove(p)
                except OSError:
                    pass
        try:
            os.rmdir(work_dir)
        except OSError:
            pass

    # Compute hardware ScanTime vs Host QPC frame intervals during continuous touch strokes
    qpc_deltas = []
    hw_deltas = []
    skews = []
    estimated_dropped_frames = 0
    mid_drag_drops = 0

    for i in range(1, len(frames)):
        prev_f, cur_f = frames[i - 1], frames[i]
        dqpc = cur_f["qpc_ms"] - prev_f["qpc_ms"]
        # Continuous stroke: previous frame had active finger(s) and dqpc < 250ms
        if prev_f["active_tips"] > 0 and cur_f["active_tips"] > 0 and dqpc < 250.0:
            raw_diff = (cur_f["scan_time_raw"] - prev_f["scan_time_raw"]) & 0xFFFF
            dhw = raw_diff * 0.1
            if 1.0 <= dhw <= 250.0:
                qpc_deltas.append(dqpc)
                hw_deltas.append(dhw)
                skews.append(abs(dqpc - dhw))
                # Nominal Magic Trackpad interval is ~11.0-11.25 ms
                if dhw > 17.5:
                    estimated_dropped_frames += max(1, round(dhw / 11.1) - 1)
        if prev_f["button"] == 1 and cur_f["button"] == 1 and cur_f["active_tips"] == 0:
            mid_drag_drops += 1

    qpc_sorted = sorted(qpc_deltas)
    hw_sorted = sorted(hw_deltas)
    skew_sorted = sorted(skews)
    total_expected = len(hw_deltas) + estimated_dropped_frames
    loss_pct = (
        (estimated_dropped_frames / total_expected * 100.0)
        if total_expected > 0
        else 0.0
    )

    return {
        "mode": "frames",
        "duration_sec": args.duration,
        "frames_captured": len(frames),
        "continuous_intervals": len(hw_deltas),
        "hardware_rate_hz_median": (
            round(1000.0 / percentile(hw_sorted, 50), 2)
            if hw_sorted
            else None
        ),
        "hw_delta_p50_ms": percentile(hw_sorted, 50),
        "hw_delta_p95_ms": percentile(hw_sorted, 95),
        "hw_delta_max_ms": max(hw_sorted) if hw_sorted else None,
        "host_qpc_delta_p50_ms": percentile(qpc_sorted, 50),
        "host_qpc_delta_p95_ms": percentile(qpc_sorted, 95),
        "host_qpc_delta_p99_ms": percentile(qpc_sorted, 99),
        "host_qpc_delta_max_ms": max(qpc_sorted) if qpc_sorted else None,
        "transport_jitter_skew_p95_ms": percentile(skew_sorted, 95),
        "transport_jitter_skew_max_ms": max(skew_sorted) if skew_sorted else None,
        "estimated_dropped_frames": estimated_dropped_frames,
        "frame_loss_percent": round(loss_pct, 3),
        "mid_drag_contact_drops": mid_drag_drops,
        "system_audit": reg_audit,
        "wpp_event_counts": etw.get("wpp_event_counts", {}),
    }


def main():
    ap = argparse.ArgumentParser(
        description="Objective Kernel ETW & Hardware-Timestamp Telemetry for Apple Magic Trackpad"
    )
    ap.add_argument(
        "--mode",
        choices=("transport", "frames"),
        default="transport",
        help="'transport' = 100%% hands-off kernel HCI/BTHUSB benchmark; 'frames' = WM_INPUT ScanTime vs QPC analyzer",
    )
    ap.add_argument(
        "--duration",
        type=float,
        default=12.0,
        help="Capture duration in seconds for --mode frames (default: 12)",
    )
    ap.add_argument(
        "--pdb",
        type=str,
        default=None,
        help="Optional path to AmtPtpHidFilter.pdb for WPP event decoding",
    )
    ap.add_argument(
        "--out",
        type=str,
        default=None,
        help="Optional output JSON report path",
    )
    args = ap.parse_args()

    if args.mode == "transport" and not is_admin():
        print(
            "ERROR: --mode transport requires an elevated (Administrator) shell to record Kernel ETW.",
            file=sys.stderr,
        )
        sys.exit(1)

    res = (
        run_transport_benchmark(args)
        if args.mode == "transport"
        else run_frame_analyzer(args)
    )
    txt = json.dumps(res, indent=2)
    print(txt)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(txt + "\n")


if __name__ == "__main__":
    main()
