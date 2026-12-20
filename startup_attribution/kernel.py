"""Narrow x86-64 stock Core probe. Reject unsupported ABIs at attach."""
from __future__ import annotations

import ctypes as C
import errno
import os
import platform
import struct

from .protocol import OFFSET_KEYS, Session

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

    def finish(self):
        end = len(self.instructions)
        self.set(0, 0)  # no perf output; the bounded map holds counts
        self.emit(0x95)
        for index in self.exit_jumps:
            self.instructions[index][2] = end-index-1
        for index, name in self.jumps:
            self.instructions[index][2] = self.labels[name]-index-1
        return b"".join(struct.pack("=BBhi", *i) for i in self.instructions)



def load(p):
    code=C.create_string_buffer(p.finish())
    license=C.create_string_buffer(b"GPL\0")
    log=C.create_string_buffer(512*1024)
    attr=bytearray(144)
    struct.pack_into("=IIQQIIQ",attr,0,17,len(p.instructions),C.addressof(code),
                     C.addressof(license),1,len(log),C.addressof(log))
    try:
        return bpf(5,attr)
    except OSError as e:
        raise RuntimeError(f"raw tracepoint load failed: {e}; {log.value.decode(errors='replace')[-1500:]}") from e


def attach(prog,name):
    label=C.create_string_buffer(name.encode())
    return bpf(17,bytearray(struct.pack("=QI4x",C.addressof(label),prog)))



def map_create(kind, key_bytes, value_bytes, max_entries):
    attr = bytearray(72)
    struct.pack_into("=IIIII", attr, 0, kind, key_bytes, value_bytes, max_entries, 0)
    return bpf(0, attr)

PATH=128
NFRAMES=2
RECORD=struct.Struct("=8Q")
RECORD_SIZE=RECORD.size+NFRAMES*PATH
BASE=-RECORD_SIZE
K,TCODE,TSTR,NEXT,SCRATCH=-360,-368,-376,-384,-448
SCOPE_TEMP,KEY,OP=-400,-408,-416
SEQ=-424
OPS={9:1,11:2,25:3}

def helper(p, n):
    p.emit(0x85, imm=n)

def stack(p, reg, pos):
    p.move(reg, 10)
    p.add(reg, pos)

def lookup(p, fd, key):
    p.immediate64(1,fd,1)
    stack(p,2,key)
    helper(p,1)

def add_python_frames(p, config, off):
    # Filtered to the one verified child before entering this function.
    p.emit(0x7a,10,off=K,imm=0)
    lookup(p,config,K);p.jump("publish",0x15,0,imm=0)
    p.emit(0x79,6,0,0);p.jump("publish",0x15,6,imm=0)
    p.emit(0x79,8,0,8);p.emit(0x7b,10,8,TCODE)
    p.emit(0x79,8,0,16);p.emit(0x7b,10,8,TSTR)
    p.read(6,off["runtime_interpreters"],8,6,"publish")
    p.jump("publish",0x15,6,imm=0)
    p.read(6,off["interpreter_threads"],8,6,"publish");p.set(9,128)
    p.label("thread")
    p.jump("publish",0x15,6,imm=0)
    p.read(6,off["thread_native_id"],8,8,"publish")
    p.jump("found",0x1d,8,7)
    p.read(6,off["thread_next"],8,6,"publish")
    p.add(9,-1);p.jump("thread",0x55,9,imm=0);p.jump("publish")
    p.label("found")
    p.read(6,off["thread_frame"],8,6,"publish")
    for i in range(NFRAMES):
        label=f"next_{i}"
        p.jump("publish",0x15,6,imm=0)
        p.read(6,off["frame_previous"],8,9,"publish");p.emit(0x7b,10,9,NEXT)
        p.read(6,off["frame_code"],8,6,label)
        p.emit(0x57,6,imm=-2)
        p.jump(label,0x15,6,imm=0)
        p.read(6,off["ob_type"],8,8,label);p.emit(0x79,7,10,TCODE)
        p.jump(label,0x5d,8,7)
        p.read(6,off["code_filename"],8,6,label)
        p.jump(label,0x15,6,imm=0)
        p.read(6,off["ob_type"],8,8,label);p.emit(0x79,7,10,TSTR)
        p.jump(label,0x5d,8,7)
        p.read(6,off["unicode_state"],4,7,label)
        p.emit(0x57,7,imm=0x7c);p.jump(label,0x55,7,imm=0x64)
        p.read(6,off["unicode_length"],8,7,label)
        p.jump(label,0x25,7,imm=PATH-1)
        p.move(3,6);p.add(3,off["ascii_size"])
        p.move(1,10);p.add(1,BASE+RECORD.size+i*PATH);p.set(2,PATH)
        p.emit(0x85,imm=114)
        p.label(label);p.emit(0x79,6,10,NEXT)



def map_put(p, fd, key, value):
    p.immediate64(1,fd,1)
    stack(p,2,key)
    stack(p,3,value)
    p.set(4,0)
    helper(p,2)

def argument(p, offset):
    p.emit(0x79,3,6,0)
    p.add(3,offset)
    stack(p,1,SCOPE_TEMP)
    p.set(2,8)
    helper(p,113)
    p.exit_if(0x55,0,imm=0)
    p.emit(0x79,8,10,SCOPE_TEMP)


def scope(p, target: Session):
    # Verify both host TGID and the exact target PID namespace/local TGID.
    # No user pointer is read before all three independently matched.
    p.move(6,1)
    helper(p,14)
    p.emit(0x77,0,imm=32)
    p.exit_if(0x55,0,imm=target.host_pid)
    p.emit(0x7a,10,off=KEY,imm=0)
    p.immediate64(1,target.pid_dev)
    p.immediate64(2,target.pid_ns)
    stack(p,3,KEY)
    p.set(4,8)
    helper(p,120)
    p.exit_if(0x55,0,imm=0)
    p.emit(0x61,8,10,KEY+4)
    p.exit_if(0x55,8,imm=target.pid)
    p.emit(0x61,7,10,KEY)
    p.emit(0x7b,10,7,KEY)


def dispatch(p):
    for call, kind in OPS.items():
        p.jump(f"syscall-{kind}",0x15,8,imm=call)
    p.exit_if(0x05)
    for kind in OPS.values():
        p.label(f"syscall-{kind}")
        p.set(8,kind)
        p.jump("chosen")
    p.label("chosen")


def clear(p):
    for offset in range(BASE,0,8):
        p.emit(0x7a,10,off=offset,imm=0)


def counter(p,counter_fd,offset,*,record=False):
    p.emit(0x7a,10,off=SEQ,imm=0)
    lookup(p,counter_fd,SEQ)
    p.exit_if(0x15,0,imm=0)
    p.set(1,1)
    p.emit(0xdb,0,1,off=offset,imm=1 if record else 0)
    if record:
        p.add(1,1)
        p.emit(0x7b,10,1,BASE)


def publish_event(p, queue, counters):
    helper(p,125)
    p.emit(0x7b,10,0,BASE+8)
    counter(p,counters,0,record=True)
    p.immediate64(1,queue,1)
    stack(p,2,BASE)
    p.set(3,0)
    helper(p,87)
    p.exit_if(0x15,0,imm=0)
    counter(p,counters,8)
    p.exit_if(0x05)


def enter(target,pending,config,counters,off):
    p=Program()
    p.emit(0x79,8,1,8)
    for call in OPS:
        p.jump("scope",0x15,8,imm=call)
    p.exit_if(0x05)
    p.label("scope")
    scope(p,target)
    p.emit(0x79,8,6,8)
    dispatch(p)
    clear(p)
    p.emit(0x7b,10,8,BASE+16)
    # Original address, size, destination size, mmap flags. Native x86 pt_regs.
    for offset, reg in ((24,112),(32,104),(48,96),(56,56)):
        argument(p,reg)
        p.emit(0x7b,10,8,BASE+offset)
    p.emit(0x79,8,10,BASE+16)
    p.jump("publish",0x55,8,imm=1)
    p.emit(0x79,8,10,BASE+32)
    p.jump("publish",0xa5,8,imm=16<<20)
    p.emit(0x79,8,10,BASE+56)
    p.emit(0x57,8,imm=0x20)
    p.jump("publish",0x15,8,imm=0)
    add_python_frames(p,config,off)
    p.label("publish")
    # A late/missed previous stop must not silently become the next mapping.
    p.immediate64(1,pending,1)
    stack(p,2,KEY)
    stack(p,3,BASE)
    p.set(4,1)
    helper(p,2)
    p.exit_if(0x15,0,imm=0)
    counter(p,counters,16)
    p.immediate64(1,pending,1)
    stack(p,2,KEY)
    helper(p,3)
    return p


def leave(target,pending,queue,counters):
    p=Program()
    scope(p,target)
    argument(p,120)
    dispatch(p)
    p.emit(0x7b,10,8,OP)
    lookup(p,pending,KEY)
    p.jump("loss",0x15,0,imm=0)
    p.emit(0x79,9,0,16)
    p.emit(0x79,8,10,OP)
    p.jump("loss",0x5d,8,9)
    for offset in range(0,RECORD_SIZE,8):
        p.emit(0x79,8,0,offset)
        p.emit(0x7b,10,8,BASE+offset)
    p.immediate64(1,pending,1)
    stack(p,2,KEY)
    helper(p,3)
    p.jump("loss",0x55,0,imm=0)
    p.emit(0x79,9,6,8)
    p.exit_if(0xc5,9,imm=0)
    p.emit(0x79,8,10,BASE+16)
    p.jump("mmap-result",0x15,8,imm=1)
    p.jump("done",0x55,8,imm=3)
    p.emit(0x7b,10,9,BASE+40)
    p.jump("done")
    p.label("mmap-result")
    p.emit(0x7b,10,9,BASE+24)
    p.label("done")
    publish_event(p,queue,counters)
    p.label("loss")
    counter(p,counters,24)
    return p


def fault(target,config,queue,counters,off):
    p=Program()
    p.move(6,1)
    # Fixed 1/128 sample, not a hook on every Python allocation.
    helper(p,7)
    p.emit(0x57,0,imm=127)
    p.exit_if(0x55,0,imm=0)
    p.move(1,6)
    scope(p,target)
    clear(p)
    p.emit(0x7a,10,off=BASE+16,imm=4)
    p.emit(0x79,8,6,0)
    p.emit(0x7b,10,8,BASE+24)
    add_python_frames(p,config,off)
    p.label("publish")
    publish_event(p,queue,counters)
    return p


def pack(fd, key, pointers):
    val=(C.c_uint64 * len(pointers))(*pointers)
    bpf(2,bytearray(struct.pack("=I4xQQQ",fd,C.addressof(key),C.addressof(val),0)))


class Probe:
    def __init__(self, target):
        if (platform.machine() != "x86_64" or platform.system() != "Linux"
                or target.offsets[-1] != 31410 or os.sysconf("SC_PAGESIZE") != 4096):
            raise ValueError("unsupported capture ABI")
        self.maps = []
        self.links = []
        try:
            self.queue=self.keep(map_create(22,0,RECORD_SIZE,2048))
            pending=self.keep(map_create(1,8,RECORD_SIZE,512))
            self.counters=self.keep(map_create(2,4,32,1))
            config=self.keep(map_create(2,4,24,1))
            pack(config,C.c_uint32(),target.addresses)
            off=dict(zip(OFFSET_KEYS,target.offsets,strict=True))
            for name, prog in (
                ("sys_enter",enter(target,pending,config,self.counters,off)),
                ("sys_exit",leave(target,pending,self.queue,self.counters)),
                ("page_fault_user",fault(target,config,self.queue,self.counters,off)),
            ):
                fd=load(prog)
                try:
                    self.links.append(attach(fd,name))
                finally:
                    os.close(fd)
        except BaseException:
            self.close()
            raise

    def keep(self, fd):
        self.maps.append(fd)
        return fd

    def statistics(self) -> tuple[int, int, int, int]:
        """Issued sequences, rejected queue pushes, and entry/exit pairing losses."""
        key=C.c_uint32()
        val=C.create_string_buffer(32)
        bpf(1,bytearray(struct.pack("=I4xQQQ",self.counters,C.addressof(key),C.addressof(val),0)))
        return struct.unpack("=4Q",val.raw)

    def drain(self):
        data=C.create_string_buffer(RECORD_SIZE)
        pop=bytearray(struct.pack("=I4xQQQ",self.queue,0,C.addressof(data),0))
        rows=[]
        for _ in range(2048):
            try:
                bpf(21,pop)
            except OSError as err:
                if err.errno!=errno.ENOENT:
                    raise
                break
            rv=RECORD.unpack_from(data.raw)
            paths=tuple(data.raw[RECORD.size+i*PATH:RECORD.size+(i+1)*PATH].split(b"\0",1)[0].decode("ascii",errors="replace")
                        for i in range(NFRAMES))
            rows.append((*rv,paths))
        return rows

    def stop(self):
        for fd in reversed(self.links):
            os.close(fd)
        self.links.clear()

    def close(self):
        self.stop()
        for fd in reversed(self.maps):
            os.close(fd)
        self.maps.clear()
