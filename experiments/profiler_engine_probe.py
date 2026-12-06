"""Isolated HA Core experiment. Never imports or modifies a live HA config.

Run via the pinned test command documented in experiments/README.md.
All captures and HA storage are temporary and belong to disposable children.
"""
from __future__ import annotations

import argparse
import asyncio
from collections import defaultdict
from contextlib import ExitStack, asynccontextmanager, nullcontext
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time

import psutil

MIB = 1024 * 1024
FIXTURES = Path(__file__).parent / "engine_fixtures" / "custom_components"
DOMAINS = ("probe_alpha", "probe_beta")
MAX_CAPTURE = 256 * MIB
MAX_CHILD_RSS = 800 * MIB
WORKER_MODES = {"worker", "worker-pressure", "worker-file", "worker-kill", "sustained-worker"}
KILL_MODES = {"kill", "worker-kill"}
MODES = {"baseline", "heap", "native", "python", "startup", "heap-stress", "sustained-baseline"} | WORKER_MODES | KILL_MODES


def owner(stack):
    """Nearest recognized integration frame, not a package-name guess."""
    for _, filename, _ in stack:
        normalized = filename.replace("\\", "/")
        for marker, prefix in (("/custom_components/", "custom:"), ("/homeassistant/components/", "")):
            if marker in normalized:
                name = normalized.split(marker, 1)[1].split("/", 1)[0]
                if name.isidentifier():
                    return prefix + name
    return "unattributed"


def summarize_capture(path):
    import memray

    with memray.FileReader(path) as reader:
        def group(records):
            rows = defaultdict(int)
            for rec in records:
                rows[owner(rec.stack_trace())] += rec.size
            return dict(sorted(rows.items(), key=lambda x: -x[1]))

        leaked = group(reader.get_leaked_allocation_records())
        peak = group(reader.get_high_watermark_allocation_records())
        return {"retained_bytes": leaked, "peak_bytes": peak,
                "total_retained": sum(leaked.values()), "total_peak": sum(peak.values()),
                "file_bytes": path.stat().st_size,
                "native_traces": reader.metadata.has_native_traces}


def heap_census(hass):
    """Absolute Heapy census; exclusive/dominated sizes are NOT total RSS."""
    from guppy import hpy

    start = time.perf_counter()
    proc = psutil.Process()
    before = proc.memory_info().rss
    hp = hpy()
    heap = hp.heap()
    total, count = heap.size, heap.count
    del heap
    rows = {name: hp.iso(hass.data[name]).domisize for name in DOMAINS}
    combined = hp.iso(*(hass.data[name] for name in DOMAINS)).domisize
    return {"heap_bytes": total, "objects": count, "dominated_bytes": rows,
            "combined_dominated_bytes": combined,
            "joint_only_bytes": combined - sum(rows.values()),
            "rss_before": before, "rss_after": proc.memory_info().rss,
            "seconds": time.perf_counter() - start}


async def call(hass, domain, service, data):
    return await hass.services.async_call(domain, service, data, blocking=True, return_response=True)


@asynccontextmanager
async def worker_capture(path, mode):
    """Exercise the controller's off-loop capture design against real HA calls."""
    import memray

    ready = threading.Event()
    stop = threading.Event()
    finished = threading.Event()
    outcome = {}

    def worker():
        proc = psutil.Process()
        before = proc.memory_info().rss
        file_limit = 1 if mode == "worker-file" else MAX_CAPTURE
        if psutil.virtual_memory().available < 1024 * MIB or before >= MAX_CHILD_RSS:
            raise RuntimeError("unsafe test host headroom")
        try:
            # Preserve the standard file as written; do not create a second
            # compressed copy on stop, particularly while memory is rising.
            with memray.Tracker(destination=memray.FileDestination(path, compress_on_exit=False),
                                native_traces=True, file_format=memray.FileFormat.ALL_ALLOCATIONS):
                ready.set()
                deadline = time.monotonic() + 10
                while True:
                    rss = proc.memory_info().rss
                    if mode == "worker-pressure" and rss - before >= 16 * MIB:
                        reason = "rss_growth_budget"
                        break
                    if rss >= MAX_CHILD_RSS or psutil.virtual_memory().available < 1024 * MIB:
                        reason = "headroom_budget"
                        break
                    if path.stat().st_size > file_limit:
                        reason = "file_budget"
                        break
                    if time.monotonic() >= deadline:
                        reason = "duration_budget"
                        break
                    if stop.wait(.025):
                        reason = "requested_stop"
                        break
            outcome.update(reason=reason, trace_stopped=True, baseline_rss=before,
                           end_rss=proc.memory_info().rss, file_limit=file_limit)
        finally:
            finished.set()

    future = asyncio.get_running_loop().run_in_executor(None, worker)
    try:
        while not ready.is_set():
            if future.done():
                await future
                raise RuntimeError("worker did not start tracking")
            await asyncio.sleep(.005)
        yield outcome, finished
    finally:
        stop.set()
        await asyncio.wait_for(future, timeout=15)


@asynccontextmanager
async def sync_capture(ctx):
    with ctx:
        yield None


async def wait_stopped(event):
    deadline = time.monotonic() + 3
    while not event.is_set():
        if time.monotonic() >= deadline:
            raise RuntimeError("capture failed to stop within the test budget")
        await asyncio.sleep(.01)


async def run_ha(mode, directory):
    # The startup case deliberately begins tracking before importing HA.
    with ExitStack() as early:
        if mode == "startup":
            import memray
            early.enter_context(memray.Tracker(directory / "capture.bin", native_traces=True,
                                                 file_format=memray.FileFormat.ALL_ALLOCATIONS))
        return await run_ha_body(mode, directory, early)


async def run_ha_body(mode, directory, early):
    from homeassistant import loader
    from homeassistant.bootstrap import async_load_base_functionality
    from homeassistant.config_entries import ConfigEntries
    from homeassistant.core import HomeAssistant
    from homeassistant.setup import async_setup_component

    config = directory / "config"
    config.mkdir()
    shutil.copytree(FIXTURES, config / "custom_components")
    # Avoid importing any unrelated custom_components namespace or discovery.
    sys.path.insert(0, str(config))
    hass = HomeAssistant(str(config))
    loader.async_setup(hass)
    hass.config_entries = ConfigEntries(hass, {})
    assert await async_load_base_functionality(hass)
    assert await async_setup_component(hass, "input_boolean", {"input_boolean": {"probe_switch": {"name": "Probe switch", "initial": False}}})
    for domain in DOMAINS:
        assert await async_setup_component(hass, domain, {})
    await hass.async_start()
    assert hass.states.get("input_boolean.probe_switch").state == "off"
    proc = psutil.Process()
    start_rss = proc.memory_info().rss
    results = {"mode": mode, "pid": os.getpid(), "start_rss": start_rss}
    jitter = []
    finished = asyncio.Event()

    async def heartbeat():
        interval = .01
        deadline = time.perf_counter() + interval
        while not finished.is_set():
            await asyncio.sleep(max(0, deadline - time.perf_counter()))
            now = time.perf_counter()
            jitter.append(max(0, now - deadline))
            deadline = now + interval

    pulse = asyncio.create_task(heartbeat())
    try:
        assert (await call(hass, "probe_alpha", "allocate", {"key": "before", "mib": 24}))["bytes"] == 24 * MIB
        assert (await call(hass, "probe_beta", "allocate", {"key": "before", "mib": 12}))["bytes"] == 12 * MIB
        await asyncio.sleep(.05)
        results["existing_rss"] = proc.memory_info().rss
        if mode in {"heap", "heap-stress"}:
            hass.data["probe_alpha"]["shared"] = hass.data["probe_beta"]["shared"] = bytearray(8 * MIB)
            results["before_heap"] = await hass.async_add_executor_job(heap_census, hass)
        path = directory / "capture.bin"
        ctx = nullcontext()
        if mode in {"native", "python", "kill"}:
            import memray
            ctx = memray.Tracker(path, native_traces=True, trace_python_allocators=mode == "python",
                                 file_format=memray.FileFormat.ALL_ALLOCATIONS, memory_interval_ms=50)
        start = time.perf_counter()
        cpu_start = time.process_time()
        async with (worker_capture(path, mode) if mode in WORKER_MODES else sync_capture(ctx)) as worker:
            if mode == "worker-file":
                await wait_stopped(worker[1])
            assert (await call(hass, "probe_alpha", "allocate", {"key": "retained", "mib": 32}))["bytes"] == 32 * MIB
            if mode == "worker-pressure":
                await wait_stopped(worker[1])
            assert (await call(hass, "probe_beta", "allocate", {"key": "retained", "mib": 20}))["bytes"] == 20 * MIB
            assert (await call(hass, "probe_alpha", "small_objects", {"count": 30000}))["count"] == 30000
            if mode == "heap-stress":
                assert (await call(hass, "probe_alpha", "structured_objects", {"count": 300000}))["count"] == 300000
            # Real HA service dispatch and state updates; no external devices.
            iterations = 6000 if mode.startswith("sustained-") else 1000
            for i in range(iterations):
                await hass.services.async_call("input_boolean", "toggle", {"entity_id": "input_boolean.probe_switch"}, blocking=True)
                hass.states.async_set(f"sensor.probe_{i % 200}", str(i), {"sample": i, "payload": "x" * 64})
                if i % 25 == 0:
                    await asyncio.sleep(0)
                if mode.startswith("sustained-") and i % 100 == 0:
                    await asyncio.sleep(.08)
            assert hass.states.get("sensor.probe_199").state == str(iterations - 1)
            assert hass.states.get("input_boolean.probe_switch").state == "off"
            assert (await call(hass, "probe_alpha", "allocate", {"key": "temporary", "mib": 48}))["bytes"] == 48 * MIB
            await asyncio.sleep(.15)
            assert (await call(hass, "probe_alpha", "release", {"key": "temporary"}))["bytes"] == 48 * MIB
            await asyncio.sleep(.15)
            if mode in KILL_MODES:
                # Parent kills only this disposable child, never a live HA.
                print("KILL_READY", flush=True)
                await asyncio.sleep(60)
            results["workload_seconds"] = time.perf_counter() - start
        results["workload_cpu_seconds"] = time.process_time() - cpu_start
        if worker is not None:
            results["worker"] = worker[0]
        results["retained_rss"] = proc.memory_info().rss
        early.close()
        if mode in {"heap", "heap-stress"}:
            results["after_heap"] = await hass.async_add_executor_job(heap_census, hass)
        if path.exists():
            results["memray"] = await hass.async_add_executor_job(summarize_capture, path)
        await call(hass, "probe_alpha", "release", {"key": "retained"})
        await call(hass, "probe_beta", "release", {"key": "retained"})
        await call(hass, "probe_alpha", "release", {"key": "before"})
        await call(hass, "probe_beta", "release", {"key": "before"})
        results["released_rss"] = proc.memory_info().rss
        return results
    finally:
        finished.set()
        await pulse
        results["heartbeat_max_ms"] = round(1000 * max(jitter, default=0), 2)
        results["heartbeat_samples"] = len(jitter)
        await hass.async_stop(force=True)


def supervise(mode):
    # A separate temporary directory and process for every measurement. Child
    # must never use the running test HA instance's actual config directory.
    with tempfile.TemporaryDirectory(prefix="hass-profiler-engine-") as tmp:
        directory = Path(tmp)
        out = directory / "stdout.log"
        err = directory / "stderr.log"
        start = time.monotonic()
        maximum = 0
        capture_maximum = 0
        kill_requested = False
        with out.open("w") as stdout, err.open("w") as stderr:
            child = subprocess.Popen([sys.executable, __file__, "--child", mode, str(directory)], stdout=stdout, stderr=stderr)
            try:
                proc = psutil.Process(child.pid)
                while child.poll() is None:
                    try:
                        maximum = max(maximum, proc.memory_info().rss)
                    except psutil.NoSuchProcess:
                        break
                    capture = directory / "capture.bin"
                    if capture.exists():
                        capture_maximum = max(capture_maximum, capture.stat().st_size)
                    if maximum > MAX_CHILD_RSS or (capture.exists() and capture.stat().st_size > MAX_CAPTURE) or time.monotonic() - start > 60:
                        child.kill()
                        child.wait(timeout=5)
                        return {"mode": mode, "status": "budget_exceeded", "peak_rss": maximum, "capture_bytes": capture.stat().st_size if capture.exists() else 0}
                    if mode in KILL_MODES and "KILL_READY" in out.read_text():
                        kill_requested = True
                        child.kill()
                        break
                    time.sleep(.025)
                code = child.wait(timeout=5)
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait(timeout=5)
        if mode in KILL_MODES and kill_requested and code == -signal.SIGKILL:
            try:
                result = {"mode": mode, "status": "recovered", "exit_code": code, "partial_capture": True,
                          "memray": summarize_capture(directory / "capture.bin")}
            except Exception as exc:
                result = {"mode": mode, "status": "unreadable", "exit_code": code, "error": f"{type(exc).__name__}: {exc}"}
        elif code == 0:
            result = json.loads((directory / "result.json").read_text())
            result["status"] = "complete"
        else:
            result = {"mode": mode, "status": "failed", "exit_code": code, "stderr": err.read_text()[-5000:], "stdout": out.read_text()[-2000:]}
        result["peak_rss"] = maximum
        result["sampled_capture_peak_bytes"] = capture_maximum
        result["wall_seconds"] = time.monotonic() - start
        return result


def validate(result):
    """Never confuse a readable file or a successful service with attribution."""
    mode = result["mode"]
    if result["status"] != ("recovered" if mode in KILL_MODES else "complete"):
        return ["process or capture did not complete as expected"]
    failures = []
    if mode in {"heap", "heap-stress"}:
        for key, minimum in (("before_heap", 24), ("after_heap", 56)):
            heap = result[key]
            if heap["dominated_bytes"]["probe_alpha"] < minimum * MIB:
                failures.append(f"{key} missed retained Python allocation")
            if heap["dominated_bytes"]["probe_beta"] > MIB:
                failures.append(f"{key} incorrectly counted native mapping as Python heap")
            if not 8 * MIB <= heap["joint_only_bytes"] < 9 * MIB:
                failures.append(f"{key} failed shared-object accounting")
        if result["after_heap"]["heap_bytes"] <= result["before_heap"]["heap_bytes"]:
            failures.append("absolute heap did not grow")
    if mode in {"worker-pressure", "worker-file"}:
        expected = "rss_growth_budget" if mode == "worker-pressure" else "file_budget"
        if result["worker"]["reason"] != expected or not result["worker"]["trace_stopped"]:
            failures.append("worker failed to stop at expected guard")
        retained = result["memray"]["retained_bytes"]
        if retained.get("custom:probe_beta", 0) >= 20 * MIB:
            failures.append("worker continued to record after stopping")
        if mode == "worker-pressure" and retained.get("custom:probe_alpha", 0) < 32 * MIB:
            failures.append("pressure-stop capture missed triggering allocation")
    if mode in {"native", "python", "startup", "worker", "sustained-worker"} | KILL_MODES:
        report = result["memray"]
        retained, peak = report["retained_bytes"], report["peak_bytes"]
        alpha, beta = "custom:probe_alpha", "custom:probe_beta"
        expected_alpha = (56 if mode == "startup" else 32) * MIB
        expected_beta = (32 if mode == "startup" else 20) * MIB
        if not expected_alpha <= retained.get(alpha, 0) < expected_alpha + 16 * MIB:
            failures.append("retained Python allocation outside expected range")
        if not expected_beta <= retained.get(beta, 0) < expected_beta + MIB:
            failures.append("native mapping attribution outside expected range")
        if peak.get(alpha, 0) - retained.get(alpha, 0) < 45 * MIB:
            failures.append("released 48 MiB peak allocation not captured")
        if not report["native_traces"]:
            failures.append("native stack collection disabled")
        if mode in WORKER_MODES - KILL_MODES and result["worker"]["reason"] != "requested_stop":
            failures.append("normal worker capture stopped unexpectedly")
    return failures


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--child", action="store_true")
    parser.add_argument("modes", nargs="+", choices=None)
    args = parser.parse_args()
    if args.child:
        mode, location = args.modes
        directory = Path(location)
        result = asyncio.run(run_ha(mode, directory))
        (directory / "result.json").write_text(json.dumps(result))
    else:
        failed = False
        for mode in args.modes:
            if mode not in MODES:
                parser.error(f"Unknown mode {mode}")
            result = supervise(mode)
            result["acceptance_failures"] = validate(result)
            failed |= bool(result["acceptance_failures"])
            print(json.dumps(result, sort_keys=True), flush=True)
        raise SystemExit(1 if failed else 0)
