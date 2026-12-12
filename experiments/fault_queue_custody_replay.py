"""Producer/successor entrypoints for a disposable cross-container OOM replay.

The controlling Docker command verifies kernel OOMKilled and deletes the old
container before starting the successor. An independent restricted lab
custodian holds only BPF map FDs. Nothing here deploys on HAOS.
"""
from collections import Counter
import asyncio
from dataclasses import asdict,replace
import json
import os
from pathlib import Path
import secrets
import sys
import time

import fault_custody_lab as custody
import fault_queue_probe as queue
from fault_bpf_replay import fixture, stop_recording, ALLOCATOR, TOUCHER, LIBRARY
from kernel_oom_replay import verify_isolation
from custom_components.hass_profiler import fault_evidence,profiler
from custom_components.hass_profiler.oom_evidence import (ProcessIdentity,local_identity,resolve_host_pid,
    classify_kernel_oom,prune_archives)
from custom_components.hass_profiler.oom_startup import OomRecovery
from kernel_oom_archive_replay import own_kernel_records

DIRECTORY=Path("/custody")
READY=DIRECTORY/"ready.json"
RESULT=DIRECTORY/"result.json"


def durable(path,value):
    temp=path.with_suffix(".tmp")
    with temp.open("x",encoding="utf-8") as file:
        os.chmod(temp,0o600)
        json.dump(value,file,separators=(",",":"));file.flush();os.fsync(file.fileno())
    os.replace(temp,path)
    fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)


def exact_identity(bus):
    result=replace(local_identity(),host_pid=asyncio.run(resolve_host_pid(bus)))
    assert result.exact,result
    return result


def victim(bus):
    verify_isolation()
    custody.check_lab(DIRECTORY)
    process=exact_identity(bus)
    OomRecovery(DIRECTORY,process,lambda *_: []).startup()
    token=secrets.token_hex(32)
    map_ids=None
    def register(crash,counter):
        nonlocal map_ids
        map_ids=custody.map_ids((crash,counter))
        custody.request(DIRECTORY,"register",process.session_id,token,fds=(crash,counter))
    mapping,touch,_=fixture(320*1024**2)
    try:
        with queue.arm(custody=register) as maps:
            report=stop_recording(DIRECTORY,session_id=process.session_id)
            seq,_,_=queue.read_counter(maps.counter)
            # Draining live samples must not consume the crash buffer.
            queue.drain_live(maps.live)
            last_alive=time.time()
            durable(DIRECTORY/"status.json",{"ts":last_alive,"pid":process.pid,
                    "oom_evidence":{"session_id":process.session_id,"shutdown_observed":False}})
            durable(READY,{"session":process.session_id,"identity":asdict(process),"token":token,
                           "map_ids":map_ids,"after_stop_sequence":seq,
                           "after_stop_ns":time.clock_gettime_ns(time.CLOCK_BOOTTIME),
                           "stop_reason":report["stop_reason"],"raw_file":report["raw_file"],
                           "last_alive":last_alive})
            touch(mapping)
            raise AssertionError("victim survived its OOM budget")
    finally:
        mapping.close()


def successor(bus):
    custody.check_lab(DIRECTORY)
    ready=json.loads(READY.read_text())
    current=exact_identity(bus)
    old=ready["identity"]
    assert current.boot_id==old["boot_id"] and current.session_id!=ready["session"]
    assert current.container_id!=old["container_id"],"same container is not a recreation"
    lines=own_kernel_records(old)
    victim=ProcessIdentity(**old)
    event=classify_kernel_oom(victim,victim.boot_id,ready["last_alive"],current.process_started_at,lines)
    assert event is not None,(lines,ready["last_alive"],current.process_started_at)
    fds=custody.request(DIRECTORY,"get",ready["session"],ready["token"],expected_ids=ready["map_ids"])
    try:
        crash,counter=fds
        queue.validate_maps(crash,counter)
        total,crash_errors,live_errors=queue.read_counter(counter)
        # Exercise the retained kernel queue through the actual production
        # spool owner, including interruption immediately after durable append.
        def recover(pop):
            return fault_evidence.recover_fault_queue(DIRECTORY,event,ready["map_ids"],victim.boot_wall,
                peek=lambda:queue.queue_read(crash,pop=False),pop=pop,counters=lambda:queue.read_counter(counter))
        def interrupted_pop():raise OSError("injected failure after durable sample append")
        try:recover(interrupted_pop)
        except OSError:pass
        else:raise AssertionError("write-before-pop interruption not exercised")
        source=recover(lambda:queue.queue_read(crash,pop=True))
        assert source is not None
        info,header,rows=fault_evidence.archived_samples(source,event)
        after=[r for r in rows if r.sequence>ready["after_stop_sequence"] and r.boot_ns>=ready["after_stop_ns"]]
        owners=Counter(path for row in after for path in row.frames if path)
        assert owners[TOUCHER]>0 and owners[LIBRARY]>0 and owners[ALLOCATOR]==0,(owners,rows)
        result={"old_session":ready["session"],"new_session":current.session_id,
                "different_containers":True,"kernel_sample_attempts":total,
                "crash_publication_failures":crash_errors,"live_publication_failures":live_errors,
                "retained_samples":len(rows),"post_stop_samples":len(after),
                "calling_integration_samples":owners[TOUCHER],"faulting_library_samples":owners[LIBRARY],
                "old_reservation_owner_samples":owners[ALLOCATOR],"stop_reason":ready["stop_reason"]}
        # Normal startup consumes the durable source before ordinary pruning.
        recovery=OomRecovery(DIRECTORY,current,lambda boot,*_:lines if boot==victim.boot_id else [])
        recovery.startup()
        assert recovery.status()["previous_termination"]=="confirmed_oom",recovery.status()
        archive=DIRECTORY/"oom-evidence"/("oom-"+event["event_id"])
        manifest=json.loads((archive/"manifest.json").read_text())
        assert manifest["fault_evidence"]==info,manifest
        context=manifest["fault_context"]
        assert context["basis"]=="after_memray_safety_stop",context
        assert any(row["name"]=="custom:post_stop_owner" and row["samples"]>=owners[TOUCHER]
                   for row in context["integration_contexts"]),context
        assert any(row["name"]=="faulting_library" and row["samples"]>=owners[LIBRARY]
                   for row in context["library_contexts"]),context
        assert fault_evidence.release_pending_artifact(DIRECTORY,event,archive)
        assert not source.exists()
        from unittest.mock import patch
        with patch.object(profiler,"MAX_RAW_FILES",0):profiler.prune_recordings(DIRECTORY)
        assert not (DIRECTORY/"memray"/ready["raw_file"]).exists()
        assert (archive/ready["raw_file"]).is_file()
        assert fault_evidence.archived_samples(archive/fault_evidence.ARTIFACT_NAME,event)[2]==rows
        assert prune_archives(DIRECTORY)["protected_incidents"]==1
        result.update(confirmed_kernel_oom=True,archive_fault_samples=info["retained"],
                      write_before_pop_retry=True,ordinary_raw_removed=True,protected_raw_retained=True,
                      archived_fault_context=context)
        durable(RESULT,result)
        custody.request(DIRECTORY,"release",ready["session"],ready["token"])
        print(json.dumps(result))
    finally:
        for fd in fds:os.close(fd)


if __name__=="__main__":
    if len(sys.argv)==3 and sys.argv[1]=="--victim":victim(sys.argv[2])
    elif len(sys.argv)==3 and sys.argv[1]=="--successor":successor(sys.argv[2])
    else:raise SystemExit("requires --victim or --successor")
