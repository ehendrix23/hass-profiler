"""Lab-only atomic page-fault publication, with independent crash custody.

Uses preallocated Linux BPF queues, not an array whose individual words may
be copied concurrently. The live queue is disposable; the crash queue is
never drained while the producer can still write. No production imports.
"""
from contextlib import contextmanager
from dataclasses import dataclass
import ctypes as C
import errno
import fcntl
import os
from pathlib import Path
import struct
import time

import fault_bpf_probe as engine

CAPACITY = 1024
MINOR = 1
MAJOR = 2
COUNTER_BYTES = 24
MINOR_PERIOD = 128
MAJOR_PERIOD = 1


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
    if (kind,key,size,entries) != (22,0,engine.RECORD_BYTES,CAPACITY):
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


@dataclass(frozen=True)
class FaultSample:
    sequence: int
    boot_ns: int
    tid: int
    kind: int
    frames: tuple[str,...]


def decode_record(raw):
    if len(raw)!=engine.RECORD_BYTES:
        raise ValueError("fault record length")
    sequence, timestamp, tid, kind=struct.unpack_from("=QQII",raw)
    if not sequence or not timestamp or not tid or kind not in (MINOR,MAJOR):
        raise ValueError("invalid fault record")
    frames=[]
    for i in range(engine.FRAME_COUNT):
        block=raw[24+i*engine.PATH_BYTES:24+(i+1)*engine.PATH_BYTES]
        value, sep, _=block.partition(b"\0")
        if not sep:
            raise ValueError("unterminated fault frame")
        frames.append(value.decode("ascii",errors="strict"))
    return FaultSample(sequence,timestamp,tid,kind,tuple(frames))


def read_counter(fd):
    key=C.c_uint32(0);value=C.create_string_buffer(COUNTER_BYTES)
    attr=bytearray(32)
    struct.pack_into("=I4xQQQ",attr,0,fd,C.addressof(key),C.addressof(value),0)
    engine.bpf(1,attr)
    return struct.unpack("=QQQ",value.raw)


def queue_read(fd, *, pop):
    value=C.create_string_buffer(engine.RECORD_BYTES)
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
        result.append(decode_record(raw))
    return result


def task_snapshot():
    tasks={}
    for entry in Path("/proc/self/task").iterdir():
        if not entry.name.isdecimal():
            continue
        if len(tasks)>=128:
            raise RuntimeError("lab thread limit exceeded")
        line=(entry/"stat").read_text()
        tasks[int(entry.name)]=int(line[line.rfind(")")+2:].split()[19])
    return tasks


@dataclass(frozen=True)
class Queues:
    crash: int
    live: int
    counter: int
    events: tuple[int,...]

    def stop_sampling(self):
        for perf in self.events:fcntl.ioctl(perf,engine.PERF_DISABLE,0)


@contextmanager
def arm(*, custody=None, minor_period=MINOR_PERIOD, major_period=MAJOR_PERIOD):
    engine.check_lab()
    offsets=engine.debug_offsets()
    get_state=C.pythonapi.PyThreadState_Get
    get_state.restype=C.c_void_p
    engine.validate_layout(get_state(),offsets)
    fds=[]; events=[]
    try:
        crash=map_create(22,0,engine.RECORD_BYTES,CAPACITY);fds.append(crash)
        live=map_create(22,0,engine.RECORD_BYTES,CAPACITY);fds.append(live)
        counter=map_create(2,4,COUNTER_BYTES,1);fds.append(counter)
        validate_maps(crash,counter)
        runtime=C.addressof((C.c_char*8).in_dll(C.pythonapi,"_PyRuntime"))
        publish=publish_records(crash,live,counter)
        programs=[]
        for kind,event,period in ((MINOR,5,minor_period),(MAJOR,6,major_period)):
            program=engine.load_program(runtime,offsets,0,publish=publish,fault_kind=kind,boot_clock=True)
            fds.append(program);programs.append((program,event,period))
        initial=task_snapshot()
        for tid in initial:
            for program,event,period in programs:
                perf=engine.open_perf(tid,True,fault_event=event,period=period)
                fds.append(perf);events.append(perf)
                fcntl.ioctl(perf,engine.PERF_SET_BPF,program)
        if task_snapshot()!=initial:
            raise RuntimeError("thread inventory changed during attach")
        # All custody must be acknowledged before recording can begin.
        if custody is not None:
            custody(crash,counter)
        for perf in events:
            fcntl.ioctl(perf,engine.PERF_ENABLE,0)
        try:
            yield Queues(crash,live,counter,tuple(events))
        finally:
            for perf in events:
                fcntl.ioctl(perf,engine.PERF_DISABLE,0)
    finally:
        for fd in reversed(fds):
            os.close(fd)
