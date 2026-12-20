"""Handoff to the optional stock observer, without changing Core's entry point."""
from __future__ import annotations

import json
import logging
import math
import os
from pathlib import Path
import re
import stat
import tempfile
import time

LOG = logging.getLogger(__name__)
SUBDIR = "stock-attribution"
OFFSET_KEYS = (
    "runtime_interpreters", "interpreter_threads", "thread_next", "thread_frame",
    "thread_native_id", "frame_previous", "frame_code", "code_filename",
    "ob_type", "unicode_state", "unicode_length", "ascii_size",
)
NAME = re.compile(r"[A-Za-z0-9_]{1,80}")
ID = re.compile(r"[0-9a-f]{32}")


def _read(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as file:
            st = os.fstat(file.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_size > 65536:
                return None
            data = file.read(65537)
        value = json.loads(data) if len(data) <= 65536 else None
        return value if isinstance(value, dict) else None
    except (OSError, ValueError):
        return None


def publish(directory: Path, identity) -> None:
    """Register the process that is actually calling; fail open for HA."""
    if identity is None or not identity.exact or identity.pid != os.getpid():
        return
    root = directory / SUBDIR
    if root.is_symlink():
        return
    if (_read(root / "ready.json") or {}).get("boot_id") != identity.boot_id:
        return
    try:
        import ctypes as c
        import types

        from . import fault_kernel

        if not fault_kernel.supported():
            return
        pointers = fault_kernel.debug_offsets()
        state = c.pythonapi.PyThreadState_Get
        state.restype = c.c_void_p
        fault_kernel.validate_layout(state(), pointers)
        ns = os.stat("/proc/self/ns/pid")
        if identity.pid_namespace != f"pid:[{ns.st_ino}]":
            return
        message = {
            "session_id": identity.session_id, "boot_id": identity.boot_id,
            "container_id": identity.container_id, "host_pid": identity.host_pid,
            "pid": identity.pid, "pid_dev": ns.st_dev, "pid_ns": ns.st_ino,
            "start_ticks": identity.start_ticks, "boot_wall": identity.boot_wall,
            "registered_ns": time.clock_gettime_ns(time.CLOCK_BOOTTIME),
            "addresses": [c.addressof((c.c_char * 8).in_dll(c.pythonapi, "_PyRuntime")), id(types.CodeType), id(str)],
            "offsets": [pointers[key] for key in OFFSET_KEYS] + [31410],
        }
        fd, name = tempfile.mkstemp(prefix=".core-", dir=root)
        path = Path(name)
        try:
            with os.fdopen(fd, "w") as file:
                json.dump(message, file, separators=(",", ":"))
            path.replace(root / "core.json")
        finally:
            path.unlink(missing_ok=True)
    except (OSError, ValueError, AttributeError, RuntimeError) as error:
        LOG.debug("Stock observer registration unavailable: %s", type(error).__name__)


def confirmed_summary(root: Path, event):
    """Enrich only kernel-confirmed archives, never decide what killed Core."""
    session = event.get("session_id", "")
    if (event.get("classification") != "confirmed_oom" or not isinstance(session, str)
            or not ID.fullmatch(session) or root.is_symlink()):
        return None
    data = _read(root / f"capture-{session}.json")
    keys = ("session_id", "boot_id", "container_id", "host_pid")
    if not data or any(data.get(key) != event.get(key) or event.get(key) is None for key in keys):
        return None
    boot_wall, registered, through, end = (
        data.get("boot_wall"), data.get("registered_ns"), data.get("through_ns"), event.get("timestamp")
    )
    if not all(type(i) in (int, float) and math.isfinite(i) and i > 0 for i in (boot_wall, registered, through, end)):
        return None
    age = end - boot_wall - through / 1e9
    if not registered <= through or not -60 <= age <= 10 or end - boot_wall < registered / 1e9 - 1:
        return None
    counts = {}
    pairs = data.get("pairs")
    gaps = data.get("mapping_gaps")
    if not isinstance(pairs, list) or len(pairs) > 480 or type(gaps) is not int or not 0 <= gaps <= 1_000_000_000:
        return None
    kernel_second = end - boot_wall
    for row in pairs:
        if not isinstance(row, list) or len(row) != 5:
            return None
        start, stop, reserver, toucher, count = row
        if not (type(start) is int and type(stop) is int and stop == start + 1 and 0 <= start < 10**9
                and type(count) is int and 0 < count < 1_000_000 and isinstance(toucher, str)
                and NAME.fullmatch(toucher)
                and (reserver is None or (isinstance(reserver, str) and NAME.fullmatch(reserver)))):
            return None
        # Include only completed time buckets preceding the victim timestamp.
        if kernel_second - 30 <= start <= kernel_second and stop <= kernel_second + 1:
            key = (reserver, toucher)
            counts[key] = counts.get(key, 0) + count
    if not counts:
        return None
    return {"basis": "sampled_page_touches_not_bytes", "mapping_gaps": gaps,
            "pairs": [{"reserver": a, "page_toucher": c, "samples": n}
                      for (a, c), n in sorted(counts.items(), key=lambda item: -item[1])[:8]]}


def withdraw(directory, identity):
    """Stop a cleanly unloaded session without overwriting its evidence."""
    if identity is None:
        return
    root = directory / SUBDIR
    if not root.is_symlink():
        try:
            path = root / "core.json"
            if (_read(path) or {}).get("session_id") == identity.session_id:
                path.unlink(missing_ok=True)
        except OSError:
            pass


def status_for(directory):
    root = directory / SUBDIR
    if root.is_symlink():
        return {"state": "unavailable"}
    current = _read(root / "core.json") or {}
    session = current.get("session_id", "")
    if not isinstance(session, str) or not ID.fullmatch(session):
        return {"state": "not_registered"}
    report = _read(root / f"capture-{session}.json") or {}
    tick = report.get("through_ns")
    current_boot = None
    try:
        current_boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip().replace("-", "")
    except OSError:
        pass
    if (not current_boot or report.get("boot_id") != current_boot
            or type(tick) is not int or not 0 <= time.clock_gettime_ns(time.CLOCK_BOOTTIME) - tick <= 5_000_000_000):
        return {"state": "registered_waiting_for_probe", "session_id": session}
    return {"state": "recording", "session_id": session, "tracked_ranges": report.get("tracked_ranges"),
            "mapping_gaps": report.get("mapping_gaps")}
