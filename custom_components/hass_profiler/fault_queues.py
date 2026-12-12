"""Lifecycle of the bounded kernel queues for the current Core incarnation."""
from __future__ import annotations
import ctypes as C
import errno
import fcntl
import os
from pathlib import Path
import struct

from . import fault_kernel as engine
from .fault_evidence import CAPACITY,NATIVE_RECORD_BYTES,decode_record


MINOR = 1
MAJOR = 2
COUNTER_BYTES = 24
MINOR_PERIOD = 128
MAJOR_PERIOD = 32


def map_create(kind, key_bytes, value_bytes, max_entries):
    attr = bytearray(72)
    struct.pack_into("=IIIII", attr, 0, kind, key_bytes, value_bytes, max_entries, 0)
    return engine.bpf(0, attr)


def map_info(fd):
    info = C.create_string_buffer(128)
    attr = bytearray(16)
    struct.pack_into("=IIQ",attr,0,fd,len(info),C.addressof(info))
    engine.bpf(15,attr)
    return struct.unpack_from("=IIIIII",info)


def validate_maps(crash_fd, counter_fd):
    kind, _, key, size, entries, _ = map_info(crash_fd)
    if (kind,key,size,entries) != (22,0,NATIVE_RECORD_BYTES,CAPACITY):
        raise ValueError("unexpected fault queue schema")
    kind, _, key, size, entries, _ = map_info(counter_fd)
    if (kind,key,size,entries) != (2,4,COUNTER_BYTES,1):
        raise ValueError("unexpected fault counter schema")


def publish_records(crash, live, counter):
    """The BPF verifier validates the generated program before it can run."""
    def publish(p):
        # Counter value contains attempted sequence and both failure counts.
        p.emit(0x62,10,off=engine.INDEX,imm=0)
        p.immediate64(1,counter,1);p.move(2,10);p.add(2,engine.INDEX)
        p.emit(0x85,imm=1)
        p.exit_if(0x15,0,imm=0)
        p.move(9,0)  # keep the counter pointer across queue helper calls
        p.set(1,1);p.emit(0xdb,9,1,imm=1)  # fetch/add
        p.add(1,1);p.emit(0x7b,10,1,engine.RECORD)
        for name, fd, offset in (("crash",crash,8),("live",live,16)):
            p.immediate64(1,fd,1)
            p.move(2,10);p.add(2,engine.RECORD)
            p.set(3,2)  # BPF_EXIST: overwrite oldest if full
            p.emit(0x85,imm=87)  # bpf_map_push_elem; whole-record copy under lock
            p.jump("published_"+name,0x15,0,imm=0)
            p.set(1,1);p.emit(0xdb,9,1,off=offset)  # explicit failed publication
            p.label("published_"+name)
    return publish


def read_counter(fd):
    key=C.c_uint32(0);value=C.create_string_buffer(COUNTER_BYTES)
    attr=bytearray(32)
    struct.pack_into("=I4xQQQ",attr,0,fd,C.addressof(key),C.addressof(value),0)
    engine.bpf(1,attr)
    return struct.unpack("=QQQ",value.raw)


def queue_read(fd, *, pop):
    value=C.create_string_buffer(NATIVE_RECORD_BYTES)
    attr=bytearray(32)
    struct.pack_into("=I4xQQQ",attr,0,fd,0,C.addressof(value),0)
    try:
        engine.bpf(21 if pop else 1,attr)
    except OSError as exc:
        if exc.errno==errno.ENOENT:
            return None
        raise
    return value.raw


def drain_live(fd):
    """Bound one drain even if a producer is generating more records."""
    result=[]
    for _ in range(CAPACITY):
        raw=queue_read(fd,pop=True)
        if raw is None:
            break
        decode_record(raw)
        result.append(raw)
    return result


def task_snapshot():
    tasks={}
    for entry in Path("/proc/self/task").iterdir():
        if not entry.name.isdecimal():
            continue
        if len(tasks)>=128:
            raise RuntimeError("fault sampler thread limit exceeded")
        line=(entry/"stat").read_text()
        tasks[int(entry.name)]=int(line[line.rfind(")")+2:].split()[19])
    return tasks



class FaultQueues:
    """Own all perf and map FDs. Register crash custody before enabling."""
    def __init__(self, register):
        self.register=register
        self.fds=[]
        self.events=[]
        self.crash=self.live=self.counter=None
        self.enabled=False

    def start(self):
        if self.fds or not engine.supported():
            raise RuntimeError("unsupported or already active fault sampler")
        try:
            offsets=engine.debug_offsets()
            get_state=C.pythonapi.PyThreadState_Get
            get_state.restype=C.c_void_p
            engine.validate_layout(get_state(),offsets)
            self.crash=map_create(22,0,NATIVE_RECORD_BYTES,CAPACITY);self.fds.append(self.crash)
            self.live=map_create(22,0,NATIVE_RECORD_BYTES,CAPACITY);self.fds.append(self.live)
            self.counter=map_create(2,4,COUNTER_BYTES,1);self.fds.append(self.counter)
            validate_maps(self.crash,self.counter)
            runtime=C.addressof((C.c_char*8).in_dll(C.pythonapi,"_PyRuntime"))
            publish=publish_records(self.crash,self.live,self.counter)
            programs=[]
            for kind,event,period in ((MINOR,5,MINOR_PERIOD),(MAJOR,6,MAJOR_PERIOD)):
                prog=engine.load_program(runtime,offsets,publish,kind)
                self.fds.append(prog);programs.append((prog,event,period))
            initial=task_snapshot()
            for tid in initial:
                for prog,event,period in programs:
                    perf=engine.open_perf(tid,True,fault_event=event,period=period)
                    self.fds.append(perf);self.events.append(perf)
                    fcntl.ioctl(perf,engine.PERF_SET_BPF,prog)
            if task_snapshot()!=initial:
                raise RuntimeError("thread inventory changed during attach")
            self.register(self.crash,self.counter)
            for perf in self.events:fcntl.ioctl(perf,engine.PERF_ENABLE,0)
            self.enabled=True
        except BaseException:
            self.close()
            raise

    def stop_sampling(self):
        self.enabled=False
        for perf in self.events:
            try:fcntl.ioctl(perf,engine.PERF_DISABLE,0)
            except OSError:pass

    def close(self):
        self.stop_sampling()
        for fd in reversed(self.fds):
            try:os.close(fd)
            except OSError:pass
        self.fds.clear();self.events.clear()
        self.crash=self.live=self.counter=None
