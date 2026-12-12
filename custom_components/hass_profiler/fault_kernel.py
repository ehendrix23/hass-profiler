"""Bounded self-only Linux page-fault execution-context recorder.

This is the validated kernel backend. No new privileges, mounts, ptrace
attachment, or process-wide Python hooks. Unsupported builds fail closed.
"""
from __future__ import annotations

import ctypes as C
import fcntl
import os
from pathlib import Path
import platform
import struct
import sys
import types

from .fault_evidence import PATH_BYTES, FRAME_COUNT, NATIVE_RECORD_BYTES as RECORD_BYTES

RECORD=-RECORD_BYTES
SCRATCH=RECORD-8
INDEX=SCRATCH-8
NS_PID=INDEX-8
NEXT_FRAME=NS_PID-8
SAMPLE_PERIOD=128
PERF_ENABLE=0x2400
PERF_DISABLE=0x2401
PERF_SET_BPF=0x40042408

def supported():
    return (sys.platform=="linux" and platform.machine()=="x86_64"
            and sys.version_info[:3]==(3,14,10)
            and C.sizeof(C.c_void_p)==8 and sys.byteorder=="little")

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
    # Use bounded procfs reads instead of unchecked ctypes pointer dereferences.
    # The current Python frame is this function; os.pread does not create a
    # Python helper frame before the read.
    fd=os.open("/proc/self/mem",os.O_RDONLY|os.O_CLOEXEC)
    try:
        frame,=struct.unpack("=Q",os.pread(fd,8,ts+offsets["thread_frame"]))
        code,=struct.unpack("=Q",os.pread(fd,8,frame+offsets["frame_code"]))
        code &= ~1
        expected=sys._getframe().f_code
        if code!=id(expected):raise RuntimeError("current frame layout mismatch")
        filename,=struct.unpack("=Q",os.pread(fd,8,code+offsets["code_filename"]))
        if filename!=id(expected.co_filename):raise RuntimeError("filename layout mismatch")
        kind,=struct.unpack("=Q",os.pread(fd,8,filename+offsets["ob_type"]))
        state,=struct.unpack("=I",os.pread(fd,4,filename+offsets["unicode_state"]))
        name=expected.co_filename.encode("ascii")
        if kind!=id(str) or state & 0x7c!=0x64 or os.pread(fd,len(name)+1,filename+offsets["ascii_size"])!=name+bytes(1):
            raise RuntimeError("filename layout mismatch")
    finally:os.close(fd)


class Program:
    """Build a bounded, self-only perf event program; kernel verifier required."""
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


def load_program(runtime_address, off, publish, fault_kind):
    p = Program()
    p.move(9, 1)  # perf context for native build-ID lookup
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
    p.emit(0x85, imm=125)
    p.emit(0x7b, 10, 0, RECORD+8)
    # Capture a stable native executable build ID and file offset at the
    # sampled fault, before reusing r9 for the bounded Python thread walk.
    p.move(1,9); p.move(2,10); p.add(2,RECORD+24+PATH_BYTES*FRAME_COUNT)
    p.set(3,32); p.set(4,(1<<8)|(1<<11))
    p.emit(0x85,imm=67)  # bpf_get_stack, user stack, build ID
    p.emit(0x7b,10,0,RECORD+24+PATH_BYTES*FRAME_COUNT+32)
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
    publish(p)
    return compile_program(p)


def compile_program(p):
    code = C.create_string_buffer(p.finish())
    license = C.create_string_buffer(b"GPL\0")
    log = C.create_string_buffer(16*1024)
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
            raise RuntimeError("kernel rejected fault sampler program") from None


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
