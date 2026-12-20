"""Verify that this container, not a previous one, published readiness."""
import os
from pathlib import Path
import time

from .protocol import read_snapshot

ROOT = Path("/share/Logs/hass-profiler/stock-attribution")


def ready_for_process(root: Path, proc: Path, now_ns: int) -> bool:
    data = read_snapshot(root / "ready.json") or {}
    ready_ns = data.get("ready_ns")
    if type(ready_ns) is not int or not 0 < ready_ns <= now_ns:
        return False
    try:
        boot_id = (proc / "sys/kernel/random/boot_id").read_text().strip().replace("-", "")
        # /proc/PID/stat field 22 is the start time in boot-clock ticks.
        start_ticks = int((proc / "1/stat").read_text().rsplit(")", 1)[1].split()[19])
    except (OSError, ValueError, IndexError):
        return False
    return (
        data.get("boot_id") == boot_id
        and ready_ns * os.sysconf("SC_CLK_TCK") >= start_ticks * 1_000_000_000
    )


if __name__ == "__main__":
    raise SystemExit(not ready_for_process(ROOT, Path("/proc"), time.clock_gettime_ns(time.CLOCK_BOOTTIME)))
