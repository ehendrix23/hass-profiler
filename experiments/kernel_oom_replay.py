"""Real kernel OOM recovery test, ONLY in a disposable constrained cgroup.

Run in a network-isolated test container with --memory 192m --memory-swap
192m. Refuse to create a workload unless these independent kernel-enforced
limits are present. This is not a production kill classifier.
"""
import json
import mmap
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import threading
import time
from unittest.mock import patch

from custom_components.hass_profiler import profiler
from custom_components.hass_profiler.telemetry import memory_headroom

MIB = 1024 * 1024
CGROUP = Path("/sys/fs/cgroup")


def verify_isolation():
    # These are safety conditions, not test assertions: they must remain
    # effective even when Python is invoked with optimization enabled.
    if (not sys.platform.startswith("linux") or not Path("/.dockerenv").is_file()
            or Path("/proc/self/cgroup").read_text().strip() != "0::/"
            or int((CGROUP / "memory.max").read_text()) > 192*MIB
            or int((CGROUP / "memory.swap.max").read_text()) != 0):
        raise RuntimeError("OOM replay requires an isolated Docker cgroup limited to 192 MiB with no swap")


def kernel_events():
    return {name: int(value) for name, value in
            (line.split() for line in (CGROUP / "memory.events").read_text().splitlines())}


def lab_headroom():
    return {**memory_headroom(), "available_kib": 3000*1024, "swap_free_kib": 1000*1024}


def victim(directory):
    verify_isolation()
    source = {"mmap": mmap, "MIB": MIB}
    exec(compile("def allocate():\n return mmap.mmap(-1, 320*MIB, flags=mmap.MAP_PRIVATE|mmap.MAP_ANONYMOUS)\n"
                 "def touch(buffer):\n for offset in range(0,len(buffer),mmap.PAGESIZE): buffer[offset]=1\n",
                 "/tmp/custom_components/kernel_oom_owner/fixture.py", "exec"), source)
    started = threading.Event()
    with patch.object(profiler, "memory_headroom", side_effect=lab_headroom):
        worker = threading.Thread(target=lambda: profiler.capture_profile(
            60, False, directory, threading.Event(), automatic=True,
            on_checkpoint=lambda _: started.set()))
        worker.start()
        assert started.wait(5)
        allocation = source["allocate"]()
        # Persist the allocation in the live trace before faulting in pages.
        time.sleep(.5)
        (directory / "ready").touch()
        source["touch"](allocation)
        raise AssertionError("test allocation unexpectedly survived the cgroup limit")


def replay():
    verify_isolation()
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        before = kernel_events()
        child = subprocess.Popen([sys.executable, __file__, "--victim", str(directory)])
        try:
            rc = child.wait(timeout=25)
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=5)
        after = kernel_events()
        assert (directory / "ready").exists(), "victim died before the known allocation"
        assert rc == -signal.SIGKILL, rc
        assert after["oom_kill"] - before["oom_kill"] == 1, (before, after)
        markers = list((directory / "memray").glob("capture-*.json"))
        assert len(markers) == 1
        marker = json.loads(markers[0].read_text())
        assert marker["pid"] == child.pid and marker["phase"] == "recording"
        with patch.object(profiler, "memory_headroom", side_effect=lab_headroom):
            recovered, = profiler.recover_pending(directory, threading.Event())
        assert recovered["interrupted"] is True, recovered
        assert recovered["status"] == "partial_interrupted", recovered
        owner = next(row for row in recovered["peak"]["integrations"]
                     if row["integration"] == "custom:kernel_oom_owner")
        assert owner["bytes"] >= 320*MIB, owner
        assert json.loads((directory / recovered["file"]).read_text()) == recovered
        assert (directory / "memray" / recovered["raw_file"]).is_file()
        print(json.dumps({"kernel_oom_kill_delta": after["oom_kill"]-before["oom_kill"],
                          "victim_exit": rc, "recovered_status": recovered["status"],
                          "known_allocation_owner": owner,
                          "rss_peak_allocations_status": (recovered.get("rss_peak_allocations") or {}).get("status")}))


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--victim":
        victim(Path(sys.argv[2]))
    else:
        replay()
