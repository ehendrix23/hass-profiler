"""Exercise the experimental fault sampler across a real profiler safety stop.

The crash case runs only in a <=192 MiB no-swap disposable Docker cgroup.
The map pin is in a private lab bpffs mount; it survives the victim process,
not a host reboot. This does not wire fault sampling into HA production.
"""
import json
import mmap
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import threading
import time
from unittest.mock import patch

from collections import Counter
from fault_bpf_probe import MIB, check_lab, open_pinned_map, read_samples, sampler
from kernel_oom_replay import kernel_events, verify_isolation
from custom_components.hass_profiler import profiler
from custom_components.hass_profiler.telemetry import memory_headroom

ALLOCATOR = "/tmp/custom_components/reservation_owner/fixture.py"
TOUCHER = "/tmp/custom_components/post_stop_owner/fixture.py"
LIBRARY = "/tmp/site-packages/faulting_library/touch.py"
DECOY = "/tmp/custom_components/decoy_owner/fixture.py"


def fixture(size):
    allocate = {"mmap":mmap,"size":size}
    exec(compile("def reserve():\n return mmap.mmap(-1,size,flags=mmap.MAP_PRIVATE|mmap.MAP_ANONYMOUS)",
                 ALLOCATOR,"exec"),allocate)
    lib = {"mmap":mmap}
    exec(compile("def touch(m):\n for i in range(0,len(m),mmap.PAGESIZE): m[i]=1",LIBRARY,"exec"),lib)
    touch = {"touch":lib["touch"]}
    exec(compile("def run(m):\n touch(m)",TOUCHER,"exec"),touch)
    other = {}
    exec(compile("def run():\n return sum(i%13 for i in range(100000))",DECOY,"exec"),other)
    return allocate["reserve"](),touch["run"],other["run"]


def stop_recording(directory, *, session_id=None):
    started = threading.Event()
    cancel = threading.Event()
    pressure = threading.Event()
    reports = []

    def sample():
        result = memory_headroom()
        # Lab has no swap. Preserve the actual RSS measurements and all real
        # continuation conditions, except controllable host availability/swap.
        return {**result,"available_kib":(1100 if pressure.is_set() else 3000)*1024,
                "swap_free_kib":1000*1024}

    def record():
        reports.append(profiler.capture_profile(60,False,directory,cancel,automatic=True,
                                                on_checkpoint=lambda _:started.set(),session_id=session_id))

    with patch.object(profiler,"memory_headroom",side_effect=sample):
        worker = threading.Thread(target=record)
        worker.start()
        try:
            assert started.wait(8),"real Memray recording did not start"
            pressure.set()
            worker.join(12)
            assert not worker.is_alive(),"recording did not obey continuation guard"
            report,=reports
            assert report["stop_reason"]=="headroom", report
            assert report["headroom_stop"]["guards"]==["available"], report
            assert report["trace_stopped"] is True
            assert report["status"]=="analysis_deferred", report
            return report
        finally:
            cancel.set()
            worker.join(10)


def summarize(counts, tid=None):
    results = {"faulting_library":0,"touching_integration":0,"allocation_integration":0,"decoy":0,
               "sample_count":sum(counts.values())}
    for (sample_tid,frames),count in counts.items():
        if tid is not None and sample_tid!=tid:
            continue
        for key,name in (("faulting_library",LIBRARY),("touching_integration",TOUCHER),
                         ("allocation_integration",ALLOCATOR),("decoy",DECOY)):
            if name in frames:
                results[key]+=count
    return results


def work(directory, crash=False, pin=None):
    check_lab()
    if crash:
        verify_isolation()
    size = (320 if crash else 128)*MIB
    mapping,touch,decoy=fixture(size)
    try:
        with sampler(pin) as fd:
            stopped=stop_recording(directory)
            prior,_,_=read_samples(fd)
            stopped_ns=time.monotonic_ns()
            baseline=memory_headroom()["rss_kib"]
            # Execute the known resident-growth actor only AFTER the actual
            # recording has stopped; no new Memray tracker may be admitted.
            if crash:
                (directory/"ready.json").write_text(json.dumps({"pid":os.getpid(),
                    "tid":threading.get_native_id(),"raw_file":stopped["raw_file"],
                    "stop_reason":stopped["stop_reason"],"prior_sequence":prior,
                    "after_stop_monotonic_ns":stopped_ns}))
                touch(mapping)
                raise AssertionError("disposable workload survived its OOM budget")
            worker=threading.Thread(target=touch,args=(mapping,))
            unrelated=threading.Thread(target=decoy)
            unrelated.start();worker.start();worker.join(5);unrelated.join(5)
            assert not worker.is_alive() and not unrelated.is_alive()
            head,samples,missing=read_samples(fd,since=prior)
            assert all(timestamp>=stopped_ns for _,timestamp,_,_ in samples),(stopped_ns,samples)
            delta=Counter((tid,frames) for _,_,tid,frames in samples)
            results=summarize(delta,worker.native_id)
            results["rss_growth_kib"]=memory_headroom()["rss_kib"]-baseline
            results["memray_stop_reason"]=stopped["stop_reason"]
            results["missing_samples"]=missing
            assert results["rss_growth_kib"]>=100*1024,results
            assert results["touching_integration"]>0 and results["faulting_library"]>0, (results,delta)
            assert results["allocation_integration"]==0 and results["decoy"]==0,results
            assert len(list((directory/"memray").glob("capture-*.bin")))==1
            return results
    finally:
        mapping.close()


def crash_replay():
    verify_isolation()
    with tempfile.TemporaryDirectory(prefix="fault-bpf-oom-") as folder:
        directory=Path(folder)
        pin=Path("/tmp/isolated-bpf/lab_fault_map")
        assert not pin.exists()
        before=kernel_events()
        try:
            child=subprocess.Popen([sys.executable,__file__,"--victim",str(directory),str(pin)])
            try:
                rc=child.wait(timeout=35)
            finally:
                if child.poll() is None:
                    child.kill();child.wait(timeout=5)
            after=kernel_events()
            assert rc==-signal.SIGKILL,rc
            assert after["oom_kill"]-before["oom_kill"]==1,(before,after)
            ready=json.loads((directory/"ready.json").read_text())
            assert ready["pid"]==child.pid and ready["stop_reason"]=="headroom",ready
            # All victim-owned descriptors died with it. Reopen the bounded
            # kernel map by its private pin, not by a surviving Python object.
            fd=open_pinned_map(pin)
            try:
                head,samples,missing=read_samples(fd,since=ready["prior_sequence"])
            finally:
                os.close(fd)
            assert all(timestamp>=ready["after_stop_monotonic_ns"] for _,timestamp,_,_ in samples)
            counts=Counter((tid,frames) for _,_,tid,frames in samples)
            results=summarize(counts,ready["tid"])
            results.update(kernel_oom_kill_delta=1,victim_exit=rc,
                           memray_stop_reason=ready["stop_reason"],map_reopened_after_death=True,
                           missing_samples=missing)
            assert results["touching_integration"]>0 and results["faulting_library"]>0,(results,counts)
            assert results["allocation_integration"]==0,results
            print(json.dumps(results))
        finally:
            pin.unlink(missing_ok=True)


if __name__=="__main__":
    if len(sys.argv)==4 and sys.argv[1]=="--victim":
        work(Path(sys.argv[2]),True,Path(sys.argv[3]))
    elif sys.argv[1:]==["--oom"]:
        crash_replay()
    else:
        with tempfile.TemporaryDirectory(prefix="fault-bpf-stop-") as folder:
            print(json.dumps(work(Path(folder))))
