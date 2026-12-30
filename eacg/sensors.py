"""Read power, user activity, free memory and thermal state.

Every probe returns None when it cannot tell. The policy treats None as
"not safe to run" (fail closed), except for cpu_load and display_held, which
not every OS can report.
"""

import ctypes
import os
import platform
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Optional


@dataclass
class Snapshot:
    on_ac_power: Optional[bool]
    idle_seconds: Optional[float]
    free_ram_mb: Optional[int]
    thermal_ok: Optional[bool]
    cpu_load: Optional[float] = None      # 1.0 means every core is busy
    display_held: Optional[bool] = None   # call, presentation or video playing


def _load():
    try:
        return os.getloadavg()[0] / (os.cpu_count() or 1)
    except (OSError, AttributeError):
        return None


def _run(*cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=5, check=True).stdout
    except (OSError, subprocess.SubprocessError):
        return None


def _macos():
    batt = _run("pmset", "-g", "batt")
    ac = None if batt is None else "'AC Power'" in batt
    io = _run("ioreg", "-c", "IOHIDSystem")
    m = re.search(r'"HIDIdleTime" = (\d+)', io or "")
    idle = int(m.group(1)) / 1e9 if m else None
    vm = _run("vm_stat")
    free = None
    if vm:
        page = int(re.search(r"page size of (\d+)", vm).group(1))
        pages = sum(int(n) for n in re.findall(
            r"Pages (?:free|inactive|speculative):\s+(\d+)", vm))
        free = pages * page // 2**20
    therm = _run("pmset", "-g", "therm")
    thermal = None
    if therm is not None:
        limit = re.search(r"CPU_Speed_Limit\s*=\s*(\d+)", therm)
        thermal = int(limit.group(1)) >= 100 if limit else "No thermal warning" in therm
    held = _run("pmset", "-g", "assertions")
    m = re.search(r"PreventUserIdleDisplaySleep\s+(\d)", held or "")
    return Snapshot(ac, idle, free, thermal, _load(), m.group(1) == "1" if m else None)


def _linux():
    supplies = list(Path("/sys/class/power_supply").glob("*"))
    mains = [s / "online" for s in supplies
             if (s / "type").read_text().strip() == "Mains"]
    ac = any(p.read_text().strip() == "1" for p in mains) if mains else None
    m = re.search(r"MemAvailable:\s+(\d+)", Path("/proc/meminfo").read_text())
    free = int(m.group(1)) // 1024 if m else None
    out = _run("xprintidle")  # X11 only; Wayland/headless stays unknown
    idle = int(out) / 1000 if out else None
    temps = [int(p.read_text()) / 1000
             for p in Path("/sys/class/thermal").glob("thermal_zone*/temp")]
    return Snapshot(ac, idle, free, max(temps) < 80 if temps else None, _load())


def _windows():
    # Must run inside the user's session: a session-0 service cannot see input.
    from ctypes import wintypes

    class Power(ctypes.Structure):
        _fields_ = [("ac", ctypes.c_byte), ("flag", ctypes.c_byte),
                    ("pct", ctypes.c_byte), ("saver", ctypes.c_byte),
                    ("life", wintypes.DWORD), ("full", wintypes.DWORD)]

    class LastInput(ctypes.Structure):
        _fields_ = [("size", wintypes.UINT), ("time", wintypes.DWORD)]

    class Memory(ctypes.Structure):
        _fields_ = [("length", wintypes.DWORD), ("load", wintypes.DWORD)] + [
            (n, ctypes.c_ulonglong) for n in
            ("total", "avail", "tpage", "apage", "tvirt", "avirt", "ext")]

    power, last, mem = Power(), LastInput(), Memory()
    last.size, mem.length = ctypes.sizeof(last), ctypes.sizeof(mem)
    k, u = ctypes.windll.kernel32, ctypes.windll.user32
    ac = {0: False, 1: True}.get(power.ac) if k.GetSystemPowerStatus(ctypes.byref(power)) else None
    idle = None
    if u.GetLastInputInfo(ctypes.byref(last)):
        idle = ((k.GetTickCount() - last.time) & 0xFFFFFFFF) / 1000
    free = mem.avail // 2**20 if k.GlobalMemoryStatusEx(ctypes.byref(mem)) else None
    state = ctypes.c_int()
    held = None
    if ctypes.windll.shell32.SHQueryUserNotificationState(ctypes.byref(state)) == 0:
        held = state.value in (2, 3, 4)  # full-screen app, 3D app, presentation mode
    return Snapshot(ac, idle, free, None, None, held)  # no dependable thermal API


def read() -> Snapshot:
    probe = {"Darwin": _macos, "Linux": _linux, "Windows": _windows}.get(platform.system())
    try:
        return probe() if probe else Snapshot(None, None, None, None)
    except (OSError, ValueError, AttributeError):
        return Snapshot(None, None, None, None)


def hardware() -> dict:
    """What this computer could offer. Contains no personal data."""
    system = platform.system()
    info = {"os": system, "arch": platform.machine(), "cores": os.cpu_count(),
            "cpu": platform.processor(), "ram_mb": None, "gpu": None, "backend": "cpu"}
    try:
        if system == "Darwin":
            info["cpu"] = (_run("sysctl", "-n", "machdep.cpu.brand_string") or "").strip()
            info["ram_mb"] = int(_run("sysctl", "-n", "hw.memsize") or 0) // 2**20
            if info["arch"] == "arm64":
                info.update(gpu=info["cpu"] + " GPU (shared memory)", backend="metal")
        elif system == "Linux":
            m = re.search(r"MemTotal:\s+(\d+)", Path("/proc/meminfo").read_text())
            info["ram_mb"] = int(m.group(1)) // 1024
        elif system == "Windows":
            kb = ctypes.c_ulonglong()
            if ctypes.windll.kernel32.GetPhysicallyInstalledSystemMemory(ctypes.byref(kb)):
                info["ram_mb"] = kb.value // 1024
        if shutil.which("nvidia-smi"):
            out = _run("nvidia-smi", "--query-gpu=name,memory.total", "--format=csv,noheader")
            if out:
                info.update(gpu=out.splitlines()[0].strip(), backend="cuda")
    except (OSError, ValueError, AttributeError):
        pass
    return info
