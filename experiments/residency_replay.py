"""Disposable Linux replay for Memray allocation vs resident-page attribution.

Run with the integration-pinned Memray: python experiments/residency_replay.py preexisting
This handles synthetic allocations only. Never run it on the Home Assistant host.
"""
import ctypes, json, mmap, re, subprocess, sys, tempfile, time
from pathlib import Path
import memray
MIB = 1024**2
N = 128*MIB
PAGE = mmap.PAGESIZE

def smaps():
    mappings = {}
    with open('/proc/self/smaps') as f:
        for l in f:
            if re.match(r'^[0-9a-f]+-[0-9a-f]+ ', l):
                lo,hi=(int(x,16) for x in l.split()[0].split('-'))
                mappings[lo,hi] = [l.strip(),0,0]
            elif l.startswith('Rss:'):
                mappings[lo,hi][1]=int(l.split()[1])*1024
            elif l.startswith('Anonymous:'):
                mappings[lo,hi][2]=int(l.split()[1])*1024
    return mappings

def stats(a,b):
    rises=sorted([(v[1]-a.get(k,['',0,0])[1],v[2]-a.get(k,['',0,0])[2],k in a,v[0].split(maxsplit=5)[-1]) for k,v in b.items()],reverse=True)
    return [sum(v[1] for v in b.values())-sum(v[1] for v in a.values()), rises[:2]]

scope={'mmap':mmap,'N':N,'PAGE':PAGE}
exec(compile("""def reserve():
    return mmap.mmap(-1, N+2*PAGE, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS)
def touch(m):
    for i in range(0, len(m), PAGE):
        m[i] = 1
def new_allocation():
    b = bytearray(N)
    touch(b)
    return b
""","/tmp/custom_components/replay_allocator/workload.py","exec"),scope)
kind=sys.argv[1]
with tempfile.TemporaryDirectory() as d:
    origin=Path(d)/"origin.bin"
    if kind=="preexisting":
        with memray.Tracker(origin,native_traces=True):
            pre=scope["reserve"]()
    else:
        pre=None
    analyzer=Path(__file__).resolve().parents[1]/'custom_components/hass_profiler/memray_analysis.py'
    trace=Path(d)/'trace.bin'
    if kind == 'preexisting':
        addr=ctypes.addressof(ctypes.c_char.from_buffer(pre))
        libc=ctypes.CDLL(None,use_errno=True)
        for guard in (addr,addr+N+PAGE):
            assert libc.mprotect(ctypes.c_void_p(guard),ctypes.c_size_t(PAGE),ctypes.c_int(0))==0, ctypes.get_errno()
    a=smaps()
    with memray.Tracker(destination=memray.FileDestination(trace,compress_on_exit=False),native_traces=True,trace_python_allocators=False,file_format=memray.FileFormat.ALL_ALLOCATIONS,memory_interval_ms=100):
        if kind=='preexisting':
            view=memoryview(pre)[PAGE:PAGE+N]
            scope['touch'](view)
            view.release()
        elif kind=='new': pre=scope['new_allocation']()
        time.sleep(.20)
        b=smaps()
        if hasattr(pre,'close'): pre.close()
        pre=None
        time.sleep(.20)
    r=json.loads(subprocess.check_output([sys.executable,str(analyzer),str(trace)]))
    with memray.FileReader(trace) as rd:
        ss=list(rd.get_memory_snapshots())
    origin_sites=[]
    if kind=="preexisting":
        with memray.FileReader(origin) as prev:
            for row in prev.get_allocation_records():
                if row.address<=addr and row.address+row.size>=addr+N+2*PAGE:
                    origin_sites.extend([x for x in row.stack_trace() if "replay_allocator" in x[1]])
        assert origin_sites, "reservation stack missing"
        assert b[addr+PAGE,addr+PAGE+N][1] - a[addr+PAGE,addr+PAGE+N][1] == N
    print(json.dumps({'case':kind,'prior_mapping_owner':origin_sites,'smaps_rss_delta':stats(a,b),'trace_rss_max':max(i.rss for i in ss),'trace_heap_max':max(i.heap for i in ss),'peak_total':r['peak']['total_bytes'],'peak_owner':r['peak']['integrations'][:3],'retained_total':r['allocation']['total_bytes']}))
