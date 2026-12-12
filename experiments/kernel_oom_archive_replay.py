"""Real kernel kill -> host identity -> Supervisor client -> startup archive.

Only a disposable 192 MiB Docker cgroup with no swap may run this test.
The separate lab D-Bus daemon runs in the Docker VM's host PID namespace.
The lab reads its own victim's kernel records and serves those records over
a test Unix socket using the real pinned Supervisor client. It does not
connect to a production HAOS host or change host settings.
"""
import asyncio
from dataclasses import asdict, replace
from datetime import UTC, datetime
import json
import mmap
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

from kernel_oom_replay import MIB, kernel_events, lab_headroom, verify_isolation
from custom_components.hass_profiler import profiler
from custom_components.hass_profiler.detector import Sample
from custom_components.hass_profiler.oom_evidence import local_identity, resolve_host_pid
from custom_components.hass_profiler.oom_startup import OomRecovery, make_retriever
from custom_components.hass_profiler.runtime import Runtime, Settings


async def identity(bus):
    value = replace(local_identity(), host_pid=await resolve_host_pid(bus))
    assert value.exact, value
    return value


def victim(directory, bus):
    verify_isolation()
    process = asyncio.run(identity(bus))
    recovery = OomRecovery(directory, process, lambda *_: [])
    runtime = Runtime(directory, Settings(), oom_recovery=recovery)
    with patch.object(profiler, "memory_headroom", side_effect=lab_headroom):
        now = time.time()
        rss = lab_headroom()["rss_kib"]/1024
        future = runtime.observe(Sample(now, rss, available=3000, swap=0,
                                        swap_free=1000, process_rss=rss, process_swap=0), now)
        assert future is not None
        deadline = time.monotonic()+8
        while not runtime.status()["profile_last"].get("raw_file"):
            assert not future.done() and time.monotonic()<deadline
            time.sleep(.02)
        source = {"mmap":mmap, "MIB":MIB}
        exec(compile("def allocate():\n return mmap.mmap(-1,320*MIB,flags=mmap.MAP_PRIVATE|mmap.MAP_ANONYMOUS)\n"
                     "def touch(buffer):\n for offset in range(0,len(buffer),mmap.PAGESIZE): buffer[offset]=1\n",
                     "/tmp/custom_components/actual_oom_owner/fixture.py", "exec"), source)
        allocation = source["allocate"]()
        time.sleep(.5)
        (directory/"victim-ready.json").write_text(json.dumps(asdict(process)))
        source["touch"](allocation)
        raise AssertionError("disposable workload exceeded cgroup without kernel kill")


def own_kernel_records(identity_value):
    # Read only in the disposable Docker VM. Never clear the kernel buffer.
    text = subprocess.check_output(["dmesg", "-s", "1048576"], timeout=5, text=True)
    records = []
    pid, container = identity_value["host_pid"], identity_value["container_id"]
    for line in text.splitlines():
        match = re.match(r"^\[\s*(\d+(?:\.\d+)?)\]\s*(.*)$", line)
        if not match:
            continue
        message = match[2]
        victim_line = message.startswith("oom-kill:") and container in message and re.search(fr"(?:^|,)pid={pid}(?:,|$)",message)
        killed_line = re.match(fr"(?:Out of memory|Memory cgroup out of memory): Killed process {pid} \(", message)
        if victim_line or killed_line:
            timestamp = identity_value["boot_wall"]+float(match[1])
            if timestamp >= identity_value["observed_at"]:
                stamp = datetime.fromtimestamp(timestamp, UTC).isoformat(sep=" ",timespec="milliseconds")
                records.append(stamp+" "+message)
    return records


async def successor(directory, bus):
    verify_isolation()
    from aiohasupervisor import SupervisorClient
    from aiohttp import web

    current = await identity(bus)
    records = (directory/"kernel-records.txt").read_text()
    requests = []

    async def logs(request):
        requests.append((request.path, dict(request.query), request.headers.get("Range")))
        assert request.path.endswith(f"/host/logs/boots/{current.boot_id}/identifiers/kernel"), request.path
        assert request.query.get("format") == "timestamp", request.query
        assert request.headers["Range"].startswith("realtime=")
        return web.Response(text=records)

    app = web.Application()
    app.router.add_get("/{path:.*}", logs)
    runner = web.AppRunner(app)
    await runner.setup()
    socket = directory/"supervisor-lab.sock"
    await web.UnixSite(runner, str(socket)).start()
    client = SupervisorClient("http://localhost", unix_socket=socket)
    runtime = None
    try:
        recovery = OomRecovery(directory, current, make_retriever(client, asyncio.get_running_loop()))
        runtime = await asyncio.to_thread(Runtime, directory, Settings(automatic_memory_profiling=False),
                                          oom_recovery=recovery)
        status = runtime.status()["oom_evidence"]
        assert status["previous_termination"] == "confirmed_oom", (status, requests, records)
        assert len(requests)==1, requests
        assert status["protected_incidents"]==1 and status["protected_recordings"]==1, status
        archive, = (directory/"oom-evidence").glob("oom-*")
        manifest = json.loads((archive/"manifest.json").read_text())
        raw, = archive.glob("capture-*.bin")
        with patch.object(profiler,"MAX_RAW_FILES",0):
            await asyncio.to_thread(profiler.prune_recordings,directory)
        assert not (directory/"memray"/raw.name).exists() and raw.exists()
        with patch.object(profiler,"memory_headroom",side_effect=lab_headroom):
            await asyncio.to_thread(runtime._recover)
        report, = archive.glob("core-profile-*.json")
        decoded = json.loads(report.read_text())
        assert decoded["status"] == "partial_interrupted", decoded
        assert decoded["stop_reason"] == "kernel_oom", decoded
        owner = next(row for row in decoded["peak"]["integrations"] if row["integration"]=="custom:actual_oom_owner")
        assert owner["bytes"]>=320*MIB, owner
        assert raw.is_file()
        return {"kernel_scope":manifest["scope"],"kernel_victim_host_pid":manifest["host_pid"],
                "protected_raw_bytes":raw.stat().st_size,"allocation_owner":owner,
                "ordinary_raw_removed":True,"supervisor_transport":"real client, captured kernel response",
                "status":decoded["status"],"archive_id":manifest["event_id"]}
    finally:
        if runtime is not None:
            await asyncio.to_thread(runtime.stop)
        await client.close()
        await runner.cleanup()


def replay(bus):
    verify_isolation()
    with tempfile.TemporaryDirectory(prefix="oom-archive-replay-") as tmp:
        directory = Path(tmp)
        before = kernel_events()
        child = subprocess.Popen([sys.executable,__file__,"--victim",str(directory),bus])
        try:
            rc = child.wait(timeout=25)
        finally:
            if child.poll() is None:
                child.kill(); child.wait(timeout=5)
        after = kernel_events()
        assert rc == -signal.SIGKILL, rc
        assert after["oom_kill"]-before["oom_kill"]==1, (before,after)
        old = json.loads((directory/"victim-ready.json").read_text())
        assert old["pid"]==child.pid, old
        records = own_kernel_records(old)
        assert len(records)==2, records
        (directory/"kernel-records.txt").write_text("\n".join(records)+"\n")
        output = subprocess.check_output([sys.executable,__file__,"--successor",str(directory),bus],timeout=30,text=True)
        result = json.loads(output)
        result["kernel_oom_kill_delta"]=1
        print(json.dumps(result))


if __name__=="__main__":
    if len(sys.argv)==4 and sys.argv[1]=="--victim":
        victim(Path(sys.argv[2]),sys.argv[3])
    elif len(sys.argv)==4 and sys.argv[1]=="--successor":
        print(json.dumps(asyncio.run(successor(Path(sys.argv[2]),sys.argv[3]))))
    else:
        replay(sys.argv[1])
