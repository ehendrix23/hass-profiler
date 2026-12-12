"""Real concurrent queue, major-fault and lifecycle validation in Docker."""
from collections import Counter
import json
import mmap
import os
from pathlib import Path
import resource
import tempfile
import threading
import time

import fault_queue_probe as queue
import fault_bpf_validation as fixtures


def concurrency():
    ready=threading.Barrier(5);start=threading.Event();errors=[]
    workers=[];expected={}
    for i in range(4):
        path,work=fixtures.workload(f"concurrent_owner_{i}",size=96*1024**2,native=i%2==1)
        def run(work=work):
            try:
                ready.wait(10);assert start.wait(10);work()
            except BaseException as exc:errors.append(repr(exc))
        thread=threading.Thread(target=run);thread.start();workers.append(thread)
        expected[thread.native_id]=path
    try:
        ready.wait(10)
        with queue.arm(minor_period=1) as maps:
            start.set();observed=[];deadline=time.monotonic()+15
            while any(t.is_alive() for t in workers):
                observed.extend(queue.drain_live(maps.live))
                assert time.monotonic()<deadline,"worker deadline exceeded"
                time.sleep(.001)
            for thread in workers:thread.join(1)
            assert not errors,errors
            # Stop all events, including the inherited workers, before reading
            # the independent crash queue. The live reader never popped it.
            maps.stop_sampling()
            observed.extend(queue.drain_live(maps.live))
            total,crash_failed,live_failed=queue.read_counter(maps.counter)
            crash=queue.drain_live(maps.crash)
            assert total>queue.CAPACITY and len(crash)<=queue.CAPACITY,(total,len(crash))
            assert len({row.sequence for row in crash})==len(crash)
            assert total-len(crash)>=crash_failed
            actors=Counter()
            for row in observed+crash:
                matches=[path for path in row.frames if path in expected.values()]
                if matches:
                    assert row.tid in expected and matches==[expected[row.tid]],(row,matches,expected)
                    actors[matches[0]]+=1
            assert all(actors[p]>0 for p in expected.values()),actors
            # Events are disabled; subsequent faults cannot enter either queue.
            _,work=fixtures.workload("after_disable",size=32*1024**2);work()
            assert queue.read_counter(maps.counter)==(total,crash_failed,live_failed)
            assert queue.queue_read(maps.crash,pop=False) is None
            return {"attempted":total,"retained_crash":len(crash),"not_retained":total-len(crash),
                    "publication_failures":crash_failed,"live_samples":len(observed),
                    "worker_actors":len(actors),"post_disable_events":0}
    finally:
        start.set()
        for thread in workers:thread.join(10)


def major_faults():
    # Use a disposable Docker volume on the Linux VM filesystem, not tmpfs.
    root=Path("/labfiles")
    if not root.is_dir() or root.is_symlink():raise RuntimeError("isolated /labfiles volume required")
    path="/tmp/custom_components/file_fault_owner/fixture.py"
    namespace={"mmap":mmap}
    exec(compile("def touch(m):\n return sum(m[i] for i in range(0,len(m),mmap.PAGESIZE))",path,"exec"),namespace)
    with tempfile.TemporaryFile(dir=root) as file:
        block=b"a"*(1024**2)
        for _ in range(16):file.write(block)
        file.flush();os.fsync(file.fileno())
        os.posix_fadvise(file.fileno(),0,0,os.POSIX_FADV_DONTNEED)
        with mmap.mmap(file.fileno(),0,flags=mmap.MAP_PRIVATE,prot=mmap.PROT_READ) as mapping:
            mapping.madvise(mmap.MADV_RANDOM)
            with queue.arm() as maps:
                start=resource.getrusage(resource.RUSAGE_SELF).ru_majflt
                assert namespace["touch"](mapping)==97*len(mapping)//mmap.PAGESIZE
                major=resource.getrusage(resource.RUSAGE_SELF).ru_majflt-start
                maps.stop_sampling()
                total,failed,_=queue.read_counter(maps.counter)
                samples=queue.drain_live(maps.crash)
                attributed=sum(row.kind==queue.MAJOR and path in row.frames for row in samples)
                assert major>0 and attributed>0,(major,total,samples)
                return {"actual_major_faults":major,"retained_major_actor_samples":attributed,
                        "all_sample_attempts":total,"publication_failures":failed}


if __name__=="__main__":
    queue.engine.check_lab()
    print(json.dumps({"concurrency":concurrency(),"major_faults":major_faults()},sort_keys=True))
