"""Real-engine regression and bounded-overhead checks for the lab prototype."""
from contextlib import nullcontext
import ctypes
import json
import mmap
import os
import statistics
import threading
import time
from unittest.mock import patch

import fault_bpf_probe as bpf

MIB=bpf.MIB


def workload(owner, size=128*MIB, native=False):
    namespace={"mmap":mmap,"size":size,"ctypes":ctypes}
    body="def touch(m):\n for i in range(0,len(m),mmap.PAGESIZE):m[i]=1"
    if native:
        body="def touch(m):\n ctypes.memset(ctypes.addressof(ctypes.c_char.from_buffer(m)),1,len(m))"
    path=f"/tmp/custom_components/{owner}/fixture.py"
    exec(compile(body,path,"exec"),namespace)
    def run():
        with mmap.mmap(-1,size,flags=mmap.MAP_PRIVATE|mmap.MAP_ANONYMOUS) as mapping:
            namespace["touch"](mapping)
    return path,run


def contexts(samples, path, tid=None):
    return sum(path in frames and (tid is None or sample_tid==tid)
               for _,_,sample_tid,frames in samples)


def verify_threads():
    path,run=workload("existing_worker")
    later_path,later_run=workload("new_worker",native=True)
    ready=threading.Event();release=threading.Event()
    def existing():
        ready.set();assert release.wait(10);run()
    thread=threading.Thread(target=existing)
    thread.start()
    try:
        assert ready.wait(5)
        with bpf.sampler() as fd:
            release.set();thread.join(10)
            assert not thread.is_alive()
            new=threading.Thread(target=later_run)
            new.start();new.join(10)
            assert not new.is_alive()
            head,samples,missing=bpf.read_samples(fd)
            assert contexts(samples,path,thread.native_id)>0,(head,samples,missing)
            assert contexts(samples,later_path,new.native_id)>0,(head,samples,missing)
            assert not contexts(samples,path,new.native_id)
            assert not contexts(samples,later_path,thread.native_id)
            return {"existing_worker_samples":contexts(samples,path,thread.native_id),
                    "new_native_call_worker_samples":contexts(samples,later_path,new.native_id),
                    "total_samples":head,"missing_samples":missing}
    finally:
        release.set();thread.join(10)


def verify_rotation():
    old,old_work=workload("old_window")
    current,current_work=workload("latest_window")
    with patch.object(bpf,"SAMPLE_PERIOD",1),bpf.sampler() as fd:
        old_work()
        first,_,_=bpf.read_samples(fd)
        for _ in range(8):
            current_work()
            head,samples,missing=bpf.read_samples(fd)
            if head-first>bpf.RING_SLOTS:
                break
        assert head-first>bpf.RING_SLOTS,(head,first)
        assert missing==head-len(samples), (head,missing,len(samples))
        assert len(samples)<=bpf.RING_SLOTS
        assert contexts(samples,current)>0 and contexts(samples,old)==0
        assert all(a[0]<z[0] and a[1]<=z[1] for a,z in zip(samples,samples[1:]))
        return {"kernel_samples":head,"retained":len(samples),"explicitly_overwritten_or_missing":missing,
                "latest_actor_samples":contexts(samples,current)}


def verify_process_isolation():
    path,work=workload("other_process")
    own_path,own_work=workload("own_process")
    # Fork is deliberately isolated to this disposable, single-thread test.
    with bpf.sampler() as fd:
        pid=os.fork()
        if pid==0:
            try:
                work();os._exit(0)
            except BaseException:
                os._exit(1)
        _,status=os.waitpid(pid,0)
        assert os.WIFEXITED(status) and os.WEXITSTATUS(status)==0
        own_work()
        head,samples,missing=bpf.read_samples(fd)
        assert contexts(samples,path)==0 and contexts(samples,own_path)>0,samples
        return {"other_process_samples":contexts(samples,path),"own_process_samples":contexts(samples,own_path)}


def benchmark():
    # Same callback-heavy workload previously used to reject Python tracing.
    g={}
    exec(compile("def f(x):\n return x+1", "/tmp/custom_components/callbacks/fixture.py","exec"),g)
    f=g["f"]
    _,touch=workload("fault_burst")
    def callbacks():
        x=0
        for _ in range(450000):x=f(x)
        assert x==450000
    timings={}
    for name,run in (("callbacks",callbacks),("128MiB_fault_burst",touch)):
        results={"baseline":[],"armed":[]}
        for repetition in range(8):
            for variant in ("baseline","armed") if repetition%2==0 else ("armed","baseline"):
                context=bpf.sampler() if variant=="armed" else nullcontext()
                with context:
                    started=time.monotonic();cpu=time.process_time()
                    run()
                    results[variant].append((time.monotonic()-started,time.process_time()-cpu))
        timings[name]={variant:{"median_wall_ms":round(1000*statistics.median(row[0] for row in values),3),
                                "median_process_cpu_ms":round(1000*statistics.median(row[1] for row in values),3)}
                       for variant,values in results.items()}
    return timings


if __name__=="__main__":
    bpf.check_lab()
    print(json.dumps({"threads":verify_threads(),"rotation":verify_rotation(),
                      "isolation":verify_process_isolation(),"benchmark":benchmark()},sort_keys=True))
