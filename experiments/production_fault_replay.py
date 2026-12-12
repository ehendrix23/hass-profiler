"""Disposable native production Runtime -> custodian -> OOM archive replay.

Requires a dedicated <=192 MiB no-swap victim, its own shared lab volume,
an independent custodian and host-PID D-Bus lab daemon. No production config.
"""
import asyncio
from dataclasses import asdict,replace
import json
import os
from pathlib import Path
import sys
import threading
import time
from unittest.mock import patch

from custom_components.hass_profiler import profiler,fault_evidence
from custom_components.hass_profiler.detector import Sample
from custom_components.hass_profiler.fault_collector import FaultStore
from custom_components.hass_profiler.oom_evidence import local_identity,resolve_host_pid,prune_archives
from custom_components.hass_profiler.oom_startup import OomRecovery
from custom_components.hass_profiler.runtime import Runtime,Settings
from custom_components.hass_profiler.telemetry import memory_headroom
from fault_bpf_replay import fixture
from fault_bpf_probe import check_lab
from kernel_oom_replay import verify_isolation
from kernel_oom_archive_replay import own_kernel_records

DIRECTORY=Path("/share/Logs/hass-profiler")


def exact_identity(bus):
    result=replace(local_identity(),host_pid=asyncio.run(resolve_host_pid(bus)))
    assert result.exact,result
    return result


def victim(bus):
    verify_isolation()
    identity=exact_identity(bus)
    mapping,touch,_=fixture(320*1024**2)
    pressure=threading.Event()
    def headroom():
        return {**memory_headroom(),"available_kib":(1100 if pressure.is_set() else 3000)*1024,
                "swap_free_kib":1000*1024}
    def sample():
        h=headroom();rss=h["rss_kib"]/1024
        return Sample(time.time(),rss,available=h["available_kib"]/1024,swap=0,swap_free=1000,
                      process_rss=rss,process_swap=0)
    store=FaultStore(DIRECTORY)
    recovery=OomRecovery(DIRECTORY,identity,lambda *_:[],fault_store=store)
    runtime=Runtime(DIRECTORY,Settings(),oom_recovery=recovery)
    with patch.object(profiler,"memory_headroom",side_effect=headroom),patch.object(runtime.sampler,"read",side_effect=sample):
        runtime.start()
        deadline=time.monotonic()+12
        while True:
            status=runtime.status()
            if status.get("fault_sampler",{}).get("status")=="active" and status["profile_last"].get("raw_file"):
                break
            assert time.monotonic()<deadline,status
            time.sleep(.02)
        future=runtime.active
        pressure.set()
        report=future.result(timeout=15)
        assert report["stop_reason"]=="headroom" and report["trace_stopped"] is True,report
        assert runtime.fault_collector.queues.enabled
        with runtime.lock:runtime._write_status_locked(force=True)
        profiler._atomic_json(DIRECTORY/"lab-victim.json",{"identity":asdict(identity),"raw_file":report["raw_file"]})
        touch(mapping)
        raise AssertionError("victim survived the disposable cgroup limit")


def successor(bus, *, delayed=False, require_native=True):
    check_lab()
    current=exact_identity(bus)
    ready=json.loads((DIRECTORY/"lab-victim.json").read_text())
    old=ready["identity"]
    assert old["container_id"]!=current.container_id
    captured=DIRECTORY/"lab-kernel.txt"
    lines=captured.read_text().splitlines() if captured.is_file() else own_kernel_records(old)
    assert len(lines)==2,lines
    store=FaultStore(DIRECTORY)
    recovery=OomRecovery(DIRECTORY,current,lambda boot,*_:lines if boot==old["boot_id"] else [],fault_store=store)
    runtime=Runtime(DIRECTORY,Settings(automatic_memory_profiling=False),oom_recovery=recovery)
    try:
        if delayed:
            # Lab controller pauses the independent custodian while keeping
            # its kernel FDs alive. Normal startup must protect the raw
            # trace before the controller makes fault retrieval available.
            archive,=(DIRECTORY/"oom-evidence").glob("oom-*")
            pending=json.loads((archive/"manifest.json").read_text())
            assert pending["fault_recovery_status"]=="pending",pending
            assert recovery.status()["pending_terminations"]==1
            assert store.load(pending["session_id"]) is not None
            with patch.object(profiler,"MAX_RAW_FILES",0):profiler.prune_recordings(DIRECTORY)
            assert not (DIRECTORY/"memray"/ready["raw_file"]).exists()
            assert (archive/ready["raw_file"]).is_file()
            (DIRECTORY/"lab-raw-protected").touch()
            deadline=time.monotonic()+15
            while not (DIRECTORY/"lab-custody-resumed").is_file():
                assert time.monotonic()<deadline,"lab controller did not resume custodian"
                time.sleep(.05)
        for _ in range(4):
            if recovery.status()["previous_termination"]=="confirmed_oom":break
            recovery.reconcile()
        assert recovery.status()["previous_termination"]=="confirmed_oom",recovery.status()
        archive,=(DIRECTORY/"oom-evidence").glob("oom-*")
        manifest=json.loads((archive/"manifest.json").read_text())
        context=manifest["fault_context"]
        assert manifest["fault_recovery_status"]=="complete",manifest
        assert context["basis"]=="after_memray_safety_stop",context
        assert any(x["name"]=="custom:post_stop_owner" and x["samples"]>0 for x in context["integration_contexts"]),context
        assert any(x["name"]=="faulting_library" for x in context["library_contexts"]),context
        if require_native:
            assert context["native_build_id_contexts"],context
        assert store.load(manifest["session_id"]) is None
        assert fault_evidence.pending_artifact(DIRECTORY,manifest) is None
        with patch.object(profiler,"MAX_RAW_FILES",0):profiler.prune_recordings(DIRECTORY)
        assert not (DIRECTORY/"memray"/ready["raw_file"]).exists()
        assert (archive/ready["raw_file"]).is_file()
        assert prune_archives(DIRECTORY)["protected_incidents"]==1
        print(json.dumps({"classification":manifest["classification"],"fault_evidence":manifest["fault_evidence"],
                          "context":context,"new_container":True,"custody_released":True,"raw_rotation_survived":True,
                          "delayed_custody":delayed,"native_build_id_required":require_native}))
    finally:runtime.stop()


if __name__=="__main__":
    if len(sys.argv)==3 and sys.argv[1]=="--victim":victim(sys.argv[2])
    elif len(sys.argv)==3 and sys.argv[1]=="--successor":successor(sys.argv[2])
    elif len(sys.argv)==3 and sys.argv[1]=="--delayed-successor":successor(sys.argv[2],delayed=True)
    elif len(sys.argv)==3 and sys.argv[1]=="--emulated-delayed-successor":successor(sys.argv[2],delayed=True,require_native=False)
    else:raise SystemExit("isolated victim/successor required")
