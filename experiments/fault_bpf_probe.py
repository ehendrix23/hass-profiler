"""Disposable, self-only Linux page-fault attribution feasibility probe.

Not imported by the profiler. Only run in an isolated, memory-limited Docker
lab with BPF/PERFMON available. No system-wide attachment, process injection,
user data, locals, or production permission changes. The initial proof covers
the main interpreter, inherited Python worker threads and three frames, not a
production-capable sampler. The map is bounded and does not hold user values.
"""
import collections
from contextlib import contextmanager
import ctypes as C
import fcntl
import mmap
import os
from pathlib import Path
import platform
import resource
import struct
import sys
import threading
import time
import types

MIB = 1024 * 1024
PATH_BYTES = 128
FRAME_COUNT = 3
# Slot zero is a sequence counter; the remaining slots are a bounded rolling
# history of sampled faults, not a cumulative hash that can fill forever.
RING_SLOTS = 1024
RECORD_BYTES = 24 + PATH_BYTES * FRAME_COUNT
RECORD = -RECORD_BYTES
SCRATCH = RECORD - 8
INDEX = SCRATCH - 8
NS_PID = INDEX - 8
NEXT_FRAME = NS_PID - 8
SAMPLE_PERIOD = 128
PERF_ENABLE = 0x2400
PERF_DISABLE = 0x2401
PERF_SET_BPF = 0x40042408


def check_lab():
    if (not sys.platform.startswith("linux") or platform.machine() != "x86_64"
            or not Path("/.dockerenv").is_file()
            or Path("/proc/self/cgroup").read_text().strip() != "0::/"
            or int(Path("/sys/fs/cgroup/memory.max").read_text()) > 768 * MIB
            or int(Path("/sys/fs/cgroup/memory.swap.max").read_text()) != 0
            or sys.version_info[:2] != (3, 14)):
        raise RuntimeError("requires isolated x86-64 CPython 3.14 Docker lab, <=768 MiB, no swap")


lib = C.CDLL(None, use_errno=True)
lib.syscall.restype = C.c_long


def syscall(number, *args):
    result = lib.syscall(number, *args)
    if result < 0:
        err = C.get_errno()
        raise OSError(err, os.strerror(err))
    return result


def bpf(command, attr):
    buffer = (C.c_char * len(attr)).from_buffer(attr)
    return syscall(321, command, C.byref(buffer), len(attr))


def debug_offsets():
    # Layout of _Py_DebugOffsets in the installed CPython 3.14.10 headers.
    # Refuse other builds rather than guessing field offsets.
    raw = (C.c_uint64 * 81).in_dll(C.pythonapi, "_PyRuntime")
    if (sys.version_info[:3] != (3,14,10) or bytes(raw)[:8] != b"xdebugpy"
            or raw[1] != sys.hexversion or raw[2] != 0):
        raise RuntimeError("incompatible CPython debug offsets")
    fields = {"runtime_interpreters": raw[5], "interpreter_threads": raw[9],
              "thread_next": raw[24], "thread_frame": raw[26], "thread_native_id": raw[28],
              "frame_previous": raw[32], "frame_code": raw[33],
              "code_filename": raw[40], "ob_type": raw[51], "unicode_state": raw[78],
              "unicode_length": raw[79], "ascii_size": raw[80]}
    if (not 0 < fields["interpreter_threads"] < raw[6]-8
            or not 0 < fields["runtime_interpreters"] < raw[3]-8
            or any(v > 4096 for k,v in fields.items() if k not in {"interpreter_threads","runtime_interpreters"})):
        raise RuntimeError("unexpected debug offset")
    return fields


def validate_layout(ts, offsets):
    # Do not use a Python helper to read current_frame: that helper would
    # itself be the frame being inspected. C ctypes reads do not add one.
    frame = C.c_uint64.from_address(ts + offsets["thread_frame"]).value
    code = C.c_uint64.from_address(frame + offsets["frame_code"]).value & ~1
    expected = sys._getframe().f_code
    if code != id(expected):
        raise RuntimeError("current frame layout mismatch")
    filename = C.c_uint64.from_address(code + offsets["code_filename"]).value
    if (filename != id(expected.co_filename)
            or C.c_uint64.from_address(filename + offsets["ob_type"]).value != id(str)
            or C.c_uint32.from_address(filename + offsets["unicode_state"]).value & 0x7c != 0x64
            or C.string_at(filename + offsets["ascii_size"]) != expected.co_filename.encode("ascii")):
        raise RuntimeError("filename layout mismatch")


def new_map():
    attr = bytearray(72)
    struct.pack_into("=IIIII", attr, 0, 2, 4, RECORD_BYTES, RING_SLOTS+1, 0)
    return bpf(0, attr)


class Program:
    """Tiny eBPF instruction builder for the disposable read-only probe."""
    def __init__(self):
        self.instructions = []
        self.exit_jumps = []
        self.labels = {}
        self.jumps = []

    def emit(self, op, dst=0, src=0, off=0, imm=0):
        self.instructions.append([op, dst | (src << 4), off, imm])

    def immediate64(self, dst, value, src=0):
        lo, hi = value & 0xffffffff, (value >> 32) & 0xffffffff
        self.emit(0x18, dst, src, imm=lo if lo < 2**31 else lo-2**32)
        self.emit(0, imm=hi if hi < 2**31 else hi-2**32)

    def move(self, dst, src):
        self.emit(0xbf, dst, src)

    def set(self, dst, value):
        self.emit(0xb7, dst, imm=value)

    def add(self, dst, value):
        self.emit(0x07, dst, imm=value)

    def exit_if(self, op, dst=0, src=0, imm=0):
        self.exit_jumps.append(len(self.instructions))
        self.emit(op, dst, src, imm=imm)

    def label(self, name):
        self.labels[name] = len(self.instructions)

    def jump(self, name, op=0x05, dst=0, src=0, imm=0):
        self.jumps.append((len(self.instructions), name))
        self.emit(op, dst, src, imm=imm)

    def read(self, src, offset, size, dst, failure=None):
        # bpf_probe_read_user is a no-fault read of this sampled task.
        self.move(3, src)
        self.add(3, offset)
        self.move(1, 10)
        self.add(1, SCRATCH)
        self.set(2, size)
        self.emit(0x85, imm=112)
        if failure is None:
            self.exit_if(0x55, 0, imm=0)
        else:
            self.jump(failure, 0x55, 0, imm=0)
        self.emit(0x79 if size == 8 else 0x61, dst, 10, SCRATCH)

    def typecheck(self, src, offset, expected, failure):
        self.read(src, offset, 8, 7, failure)
        self.immediate64(8, expected)
        self.jump(failure, 0x5d, 7, 8)

    def finish(self):
        end = len(self.instructions)
        self.set(0, 0)  # no perf output; the bounded map holds counts
        self.emit(0x95)
        for index in self.exit_jumps:
            self.instructions[index][2] = end-index-1
        for index, name in self.jumps:
            self.instructions[index][2] = self.labels[name]-index-1
        return b"".join(struct.pack("=BBhi", *i) for i in self.instructions)


def load_program(runtime_address, off, map_fd, *, publish=None, fault_kind=0,
                 boot_clock=False):
    p = Program()
    for offset in range(RECORD, 0, 8):
        p.emit(0x7a, 10, off=offset, imm=0)
    ns = os.stat("/proc/self/ns/pid")
    # Resolve the sampled task's namespace-local PID/TGID. Never read another
    # process, even if a perf event were accidentally inherited across fork.
    p.immediate64(1, ns.st_dev)
    p.immediate64(2, ns.st_ino)
    p.move(3, 10); p.add(3, NS_PID); p.set(4, 8)
    p.emit(0x85, imm=120)  # bpf_get_ns_current_pid_tgid
    p.exit_if(0x55, 0, imm=0)
    p.emit(0x61, 7, 10, NS_PID)
    p.emit(0x61, 8, 10, NS_PID+4)
    p.exit_if(0x55, 8, imm=os.getpid())
    p.emit(0x7b, 10, 7, RECORD+16)
    if fault_kind:
        p.emit(0x62, 10, off=RECORD+20, imm=fault_kind)
    # BOOTTIME includes suspend and can be correlated with process identity.
    p.emit(0x85, imm=125 if boot_clock else 5)
    p.emit(0x7b, 10, 0, RECORD+8)
    # Bounded live lookup of the faulting native thread's own Python state.
    # No pointer cached across samples or across native-TID reuse.
    p.immediate64(6, runtime_address)
    p.read(6, off["runtime_interpreters"], 8, 6, "record")
    p.jump("record", 0x15, 6, imm=0)
    p.read(6, off["interpreter_threads"], 8, 6, "record")
    p.set(9, 128)
    p.label("thread_loop")
    p.jump("record", 0x15, 6, imm=0)
    p.read(6, off["thread_native_id"], 8, 8, "record")
    p.jump("thread_found", 0x1d, 8, 7)
    p.read(6, off["thread_next"], 8, 6, "record")
    p.add(9, -1)
    p.jump("thread_loop", 0x55, 9, imm=0)
    p.jump("record")
    p.label("thread_found")
    p.read(6, off["thread_frame"], 8, 6, "record")
    # The top three Python frames are copied while the fault is sampled.
    # Missing/unsupported frames remain empty; never defer pointer dereference
    # to a later time when code objects may have been released or reused.
    for index in range(FRAME_COUNT):
        following = f"next_frame_{index}"
        p.jump("record", 0x15, 6, imm=0)
        p.read(6, off["frame_previous"], 8, 9, "record")
        p.emit(0x7b, 10, 9, NEXT_FRAME)
        p.read(6, off["frame_code"], 8, 6, following)
        p.emit(0x57, 6, imm=-2)
        p.jump(following, 0x15, 6, imm=0)
        p.typecheck(6, off["ob_type"], id(types.CodeType), following)
        p.read(6, off["code_filename"], 8, 6, following)
        p.jump(following, 0x15, 6, imm=0)
        p.typecheck(6, off["ob_type"], id(str), following)
        p.read(6, off["unicode_state"], 4, 7, following)
        p.emit(0x57, 7, imm=0x7c)
        p.jump(following, 0x55, 7, imm=0x64)
        p.read(6, off["unicode_length"], 8, 7, following)
        p.jump(following, 0x25, 7, imm=PATH_BYTES-1)
        p.move(3, 6); p.add(3, off["ascii_size"])
        p.move(1, 10); p.add(1, RECORD+24+index*PATH_BYTES)
        p.set(2, PATH_BYTES)
        p.emit(0x85, imm=114)
        p.label(following)
        p.emit(0x79, 6, 10, NEXT_FRAME)
    p.label("record")
    if publish is not None:
        publish(p)
        return compile_program(p)
    # Allocate a sequence number atomically. Write into a fixed-capacity
    # array ring, so the newest faults displace the oldest, never vice versa.
    p.emit(0x62, 10, off=INDEX, imm=0)
    p.immediate64(1, map_fd, 1)
    p.move(2, 10); p.add(2, INDEX)
    p.emit(0x85, imm=1)  # map lookup
    p.exit_if(0x15, 0, imm=0)
    p.set(1, 1)
    p.emit(0xdb, 0, 1, imm=1)  # atomic fetch-and-add; r1 receives old value
    p.move(7, 1)
    p.add(7, 1)
    p.emit(0x7b, 10, 7, RECORD)
    p.emit(0x57, 1, imm=RING_SLOTS-1)
    p.add(1, 1)
    p.emit(0x63, 10, 1, INDEX)
    p.immediate64(1, map_fd, 1)
    p.move(2, 10); p.add(2, INDEX)
    p.move(3, 10); p.add(3, RECORD)
    p.set(4, 0)  # BPF_ANY
    p.emit(0x85, imm=2)
    return compile_program(p)


def compile_program(p):
    code = C.create_string_buffer(p.finish())
    license = C.create_string_buffer(b"GPL\0")
    log = C.create_string_buffer(256*1024)
    attr = bytearray(144)
    struct.pack_into("=IIQQIIQ", attr, 0, 7, len(p.instructions), C.addressof(code),
                     C.addressof(license), 0, 0, 0)
    try:
        return bpf(5, attr)
    except OSError:
        struct.pack_into("=IIQ",attr,24,1,len(log),C.addressof(log))
        try:
            return bpf(5,attr)
        except OSError:
            print(log.value.decode(errors="replace")[-4000:], file=sys.stderr)
            raise


def open_perf(tid=0, inherit_threads=False, *, fault_event=5, period=None):
    attr = bytearray(128)
    flags = 1 | 32 | 64
    if inherit_threads:
        flags |= 2 | (1 << 35)
    struct.pack_into("=IIQQQQQ", attr, 0, 1, len(attr), fault_event,
                     SAMPLE_PERIOD if period is None else period, 1 | 2, 0, flags)
    buffer = (C.c_char * len(attr)).from_buffer(attr)
    # pid=0, cpu=-1: ONLY the current thread, no system-wide event.
    return syscall(298, C.byref(buffer), tid, -1, -1, 8)  # CLOEXEC


def read_slot(fd, index):
    key=C.c_uint32(index); value=C.create_string_buffer(RECORD_BYTES)
    attr=bytearray(32)
    struct.pack_into("=I4xQQQ",attr,0,fd,C.addressof(key),C.addressof(value),0)
    bpf(1,attr)
    return bytes(value)


def read_samples(fd, since=0):
    """Only return verified complete slots; explicitly count missing evidence."""
    head,=struct.unpack_from("=Q",read_slot(fd,0))
    start=max(since+1,head-RING_SLOTS+1,1)
    missing=max(0,start-since-1)
    samples=[]
    for seq in range(start,head+1):
        index=(seq-1)%RING_SLOTS+1
        first=read_slot(fd,index)
        second=read_slot(fd,index)
        number, timestamp, tid=struct.unpack_from("=QQQ",first)
        if first!=second or number!=seq or not timestamp or not tid:
            missing+=1
            continue
        frames=tuple(first[24+i*PATH_BYTES:24+(i+1)*PATH_BYTES].split(b"\0",1)[0].decode("ascii",errors="replace")
                     for i in range(FRAME_COUNT))
        samples.append((number,timestamp,tid,frames))
    return head,samples,missing


def read_map(fd):
    _,samples,_=read_samples(fd)
    return collections.Counter((tid,frames) for _,_,tid,frames in samples)


def pin_map(fd, path):
    # Only a lab-created, private bpffs mount. Never mount/pin on production.
    path = Path(path)
    if path.parent != Path("/tmp/isolated-bpf") or not path.name.startswith("lab_"):
        raise ValueError("lab pin path required")
    if not any(" /tmp/isolated-bpf " in line and " - bpf " in line
               for line in Path("/proc/self/mountinfo").read_text().splitlines()):
        raise RuntimeError("private lab bpffs not mounted")
    name = C.create_string_buffer(os.fsencode(path)+b"\0")
    attr = bytearray(24)
    struct.pack_into("=QI", attr, 0, C.addressof(name), fd)
    bpf(6, attr)


def open_pinned_map(path):
    path = Path(path)
    if path.parent != Path("/tmp/isolated-bpf") or not path.name.startswith("lab_"):
        raise ValueError("lab pin path required")
    name = C.create_string_buffer(os.fsencode(path)+b"\0")
    attr = bytearray(24)
    struct.pack_into("=Q", attr, 0, C.addressof(name))
    fd = bpf(7, attr)
    try:
        # Validate the reopened map schema before reading it.
        info = C.create_string_buffer(128)
        attr = bytearray(16)
        struct.pack_into("=IIQ",attr,0,fd,len(info),C.addressof(info))
        bpf(15,attr)
        kind, _, key_size, value_size, max_entries, _ = struct.unpack_from("=IIIIII",info)
        if (kind,key_size,value_size,max_entries) != (2,4,RECORD_BYTES,RING_SLOTS+1):
            raise RuntimeError("pinned map schema mismatch")
        return fd
    except BaseException:
        os.close(fd)
        raise


@contextmanager
def sampler(pin=None):
    """Arm a stable snapshot of own threads and their future threads."""
    check_lab()
    get_tstate = C.pythonapi.PyThreadState_Get
    get_tstate.restype = C.c_void_p
    offsets = debug_offsets()
    validate_layout(get_tstate(), offsets)
    fds = []
    events = []

    def tasks():
        found = {}
        for entry in Path("/proc/self/task").iterdir():
            if not entry.name.isdecimal():
                continue
            if len(found)>=128:
                raise RuntimeError("lab thread limit exceeded")
            line=(entry/"stat").read_text()
            found[int(entry.name)]=int(line[line.rfind(")")+2:].split()[19])
        return found

    try:
        map_fd = new_map(); fds.append(map_fd)
        runtime = C.addressof((C.c_char*8).in_dll(C.pythonapi,"_PyRuntime"))
        program = load_program(runtime, offsets, map_fd); fds.append(program)
        initial = tasks()
        for tid in initial:
            perf=open_perf(tid,inherit_threads=True); fds.append(perf);events.append(perf)
            fcntl.ioctl(perf,PERF_SET_BPF,program)
        if tasks()!=initial:
            raise RuntimeError("thread inventory changed while attaching; coverage unverified")
        if pin is not None:
            pin_map(map_fd,pin)
        for perf in events:
            fcntl.ioctl(perf,PERF_ENABLE,0)
        try:
            yield map_fd
        finally:
            for perf in events:
                fcntl.ioctl(perf,PERF_DISABLE,0)
    finally:
        for fd in reversed(fds):
            os.close(fd)


def main():
    check_lab()
    scope = {"mmap": mmap, "MIB": MIB}
    exec(compile("def reserve():\n return mmap.mmap(-1,128*MIB,flags=mmap.MAP_PRIVATE|mmap.MAP_ANONYMOUS)",
                 "/tmp/custom_components/allocator/fixture.py", "exec"), scope)
    touch = {"mmap": mmap}
    exec(compile("def touch(m):\n for i in range(0,len(m),mmap.PAGESIZE): m[i]=1",
                 "/tmp/custom_components/toucher/fixture.py", "exec"), touch)
    mapping = scope["reserve"]()
    try:
        with sampler() as map_fd:
            before = resource.getrusage(resource.RUSAGE_SELF).ru_minflt
            started = time.monotonic()
            worker = threading.Thread(target=touch["touch"], args=(mapping,))
            worker.start(); worker.join()
            observed = resource.getrusage(resource.RUSAGE_SELF).ru_minflt-before
            counts = read_map(map_fd)
            print({"actual_minor_fault_delta": observed, "wall_s":time.monotonic()-started,
                   "sampled_python_file_contexts": counts.most_common(8)})
            if not any(n>0 and tid == worker.native_id and "/tmp/custom_components/toucher/fixture.py" in frames
                       for (tid,frames),n in counts.items()):
                raise AssertionError("faulting Python code context not captured")
    finally:
        mapping.close()


if __name__ == "__main__":
    main()
