"""Native, disposable collector lifecycle and representative HA workload.

Run only in an isolated <=768 MiB Docker container, with the matching Core
image and its own /share lab volume. No production state or external devices.
"""
import asyncio
from dataclasses import replace
import ctypes
import json
import mmap
import os
from pathlib import Path
import resource
import statistics
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

from homeassistant import loader
from homeassistant.config_entries import ConfigEntries
from homeassistant.core import HomeAssistant

from custom_components.hass_profiler import profiler,fault_evidence
from custom_components.hass_profiler.fault_collector import FaultStore,FaultCollector
from custom_components.hass_profiler.fault_queues import drain_live,read_counter
from custom_components.hass_profiler.fault_native import mapped_catalog
from custom_components.hass_profiler.oom_evidence import local_identity,resolve_host_pid
from custom_components.hass_profiler.telemetry import memory_headroom
from fault_bpf_probe import check_lab

MIB=1024**2
ROOT=Path("/share/Logs/hass-profiler")


def headroom():
    return {**memory_headroom(),"available_kib":3000*1024,"swap_free_kib":1000*1024}


def start_keeper():
    process=subprocess.Popen([sys.executable,str(Path(__file__).resolve().parents[1]/"fault_custodian/server.py")])
    deadline=time.monotonic()+3
    path=ROOT/"fault-custody/custody.sock"
    while not path.is_socket():
        assert process.poll() is None and time.monotonic()<deadline
        time.sleep(.02)
    return process


def stop_keeper(process):
    process.terminate();process.wait(timeout=3)


async def workload(hass,collector,seconds):
    # Fixed-rate HA state updates and service dispatch, plus bounded bursts
    # of actual resident growth. Same operations in baseline and armed run.
    g={"mmap":mmap,"MIB":MIB}
    exec(compile("def fault():\n with mmap.mmap(-1,8*MIB,flags=mmap.MAP_PRIVATE|mmap.MAP_ANONYMOUS) as m:\n  for i in range(0,len(m),mmap.PAGESIZE):m[i]=1", "/tmp/custom_components/lifecycle_owner/fixture.py","exec"),g)
    calls=0
    async def noop(call):
        nonlocal calls
        calls+=1
    hass.services.async_register("fault_probe","noop",noop)
    delays=[];started=time.monotonic();cpu=time.process_time();rss_start=memory_headroom()["rss_kib"]
    peak=rss_start;contexts=0;next_poll=started+5
    count=int(seconds*20)
    try:
        for i in range(count):
            planned=started+i*.05
            await asyncio.sleep(max(0,planned-time.monotonic()))
            delays.append(max(0,time.monotonic()-planned)*1000)
            hass.states.async_set(f"sensor.fault_probe_{i%128}",str(i),{"n":i,"payload":"x"*64})
            await hass.services.async_call("fault_probe","noop",{},blocking=True)
            if i%20==0:g["fault"]()
            if time.monotonic()>=next_poll:
                next_poll+=5
                if collector:
                    result=await asyncio.to_thread(collector.tick)
                    if result:contexts+=result["samples"]
                peak=max(peak,memory_headroom()["rss_kib"])
        return {"service_calls":calls,"state_updates":count,"cpu_seconds":round(time.process_time()-cpu,4),
                "elapsed_seconds":round(time.monotonic()-started,3),"max_event_delay_ms":round(max(delays),3),
                "median_event_delay_ms":round(statistics.median(delays),3),"peak_rss_growth_kib":peak-rss_start,
                "checkpointed_samples":contexts}
    finally:hass.services.async_remove("fault_probe","noop")


def native_only(collector):
    # Real native pthread executes libc independently of Python thread state.
    # File-backed pages are faulted in after fadvise; exact counts vary.
    lib=ctypes.CDLL(None)
    lib.pthread_create.argtypes=[ctypes.POINTER(ctypes.c_ulong),ctypes.c_void_p,ctypes.c_void_p,ctypes.c_void_p]
    lib.pthread_join.argtypes=[ctypes.c_ulong,ctypes.POINTER(ctypes.c_void_p)]
    with tempfile.TemporaryFile(dir=Path("/share")) as f:
        for _ in range(16):f.write(b"a"*MIB)
        f.seek(-1,2);f.write(bytes(1));f.flush();os.fsync(f.fileno())
        os.posix_fadvise(f.fileno(),0,0,os.POSIX_FADV_DONTNEED)
        with mmap.mmap(f.fileno(),0,flags=mmap.MAP_PRIVATE,prot=mmap.PROT_READ|mmap.PROT_WRITE) as m:
            m.madvise(mmap.MADV_RANDOM)
            addr=ctypes.addressof(ctypes.c_char.from_buffer(m));tid=ctypes.c_ulong();ret=ctypes.c_void_p()
            before=resource.getrusage(resource.RUSAGE_SELF).ru_majflt
            assert lib.pthread_create(ctypes.byref(tid),None,ctypes.cast(lib.strlen,ctypes.c_void_p),ctypes.c_void_p(addr))==0
            assert lib.pthread_join(tid,ctypes.byref(ret))==0 and ret.value==len(m)-1
            major=resource.getrusage(resource.RUSAGE_SELF).ru_majflt-before
    rows=[fault_evidence.decode_record(raw) for raw in drain_live(collector.queues.live)]
    catalog=mapped_catalog()
    native=[s for s in rows if not any(s.frames) and s.native_build_id in catalog]
    assert major>0 and native,(major,len(rows),catalog)
    return {"real_major_faults":major,"native_only_samples":len(native),
            "identified_libraries":sorted({catalog[s.native_build_id] for s in native})}


async def main(bus,seconds):
    check_lab()
    identity=replace(local_identity(),host_pid=await resolve_host_pid(bus))
    assert identity.exact
    store=FaultStore(ROOT)
    keeper=start_keeper();collector=None
    try:
        with tempfile.TemporaryDirectory() as tmp:
            hass=HomeAssistant(tmp);loader.async_setup(hass);hass.config_entries=ConfigEntries(hass,{})
            await hass.config_entries.async_initialize();await hass.async_start()
            try:
                baseline=await workload(hass,None,seconds)
                collector=FaultCollector(store,identity,True)
                with patch.object(profiler,"memory_headroom",side_effect=headroom):
                    await asyncio.to_thread(collector.tick)
                    assert collector.state["status"]=="active",collector.state
                    armed=await workload(hass,collector,seconds)
                    assert armed["checkpointed_samples"]>0,armed
                    # Restart the actual custodian and re-register the same
                    # still-owned maps. Never discard them merely due to restart.
                    ids=list(collector.value["map_ids"])
                    stop_keeper(keeper);keeper=start_keeper()
                    collector.next_refresh=0;collector.next_poll=0
                    await asyncio.to_thread(collector.tick)
                    assert collector.state["custody"]=="registered" and collector.value["map_ids"]==ids
                    native=await asyncio.to_thread(native_only,collector)
                    await asyncio.to_thread(collector.stop)
                    assert store.load(identity.session_id)["sampling_stopped"]
                    assert store.release(identity.session_id)
                print(json.dumps({"baseline":baseline,"armed":armed,"cpu_delta_pct":round(100*(armed["cpu_seconds"]/baseline["cpu_seconds"]-1),2),
                                  "custodian_restart_reregistered":True,"native_only":native,"clean_release":True}))
            finally:
                if collector:await asyncio.to_thread(collector.stop)
                await hass.async_stop(force=True)
    finally:stop_keeper(keeper)


if __name__=="__main__":
    asyncio.run(main(sys.argv[1],int(sys.argv[2])))
