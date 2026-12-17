"""Bounded History reader owned by the existing custodian process."""
import hashlib
import fcntl
import hmac
import json
import os
import re
import select
import socket
import stat
import struct
import threading
import time

CRED = struct.Struct("=iii")
LEDGER = struct.Struct("@QQQ")
PAGE = os.sysconf("SC_PAGESIZE")
MIB = 1024**2
# _IO(NSIO, 3) and CLONE_NEWPID from Linux's UAPI nsfs.h and sched.h.
NS_GET_NSTYPE = 0xB703
CLONE_NEWPID = 0x20000000
MAX_AGE = 24*60*60

def read_at(fd, path):
    f = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    try:
        return os.read(f, 8192).decode()
    finally:
        os.close(f)

def proc_stat(fd, path):
    raw = read_at(fd, path)
    return int(raw.split(" ", 1)[0]), raw.rsplit(")", 1)[1].split()

def identity(fd, namespace):
    if not stat.S_ISDIR(os.fstat(fd).st_mode):
        raise ValueError("expected /proc directory")
    pid, fields = proc_stat(fd, "stat")
    # Core opens its own nsfs handle; the protected custodian does not
    # inspect the peer's ptrace-gated /proc/<pid>/ns link.
    if fcntl.ioctl(namespace, NS_GET_NSTYPE) != CLONE_NEWPID:
        raise ValueError("expected PID namespace descriptor")
    ns = os.readlink(f"/proc/self/fd/{namespace}")
    if (pid < 1 or not re.fullmatch(r"pid:\[[0-9]+\]", ns)
        or os.readlink(f"/proc/self/fd/{fd}")!=f"/proc/{pid}"):
        raise ValueError("invalid proc identity")
    with open("/proc/sys/kernel/random/boot_id") as f:
        boot = f.read(64).strip().replace("-", "")
    digest = hashlib.sha256(f"{boot}:{ns}:{pid}:{int(fields[19])}".encode()).hexdigest()[:32]
    return pid, digest

def cleanup(root):
    for name in ("op.sock", "op-coverage", "summary.tmp", "summary.json"):
        (root/name).unlink(missing_ok=True)
    root.rmdir()

class Reader:
    def __init__(self, directory, session, token, fd, namespace, peer):
        self.root = directory / f"history-{session}"
        self.pid, sid = identity(fd, namespace)
        if sid != session or (peer and self.pid != peer):
            # Peer pid can be unmapped in a sibling pid namespace; retain
            # the exact identity from Core's actual, pinned proc descriptor.
            raise ValueError("Core incarnation mismatch")
        self.peer = peer
        self.session = session
        self.token = token
        self.fd = os.dup(fd)
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.done = threading.Event()
        made = False
        try:
            self.root.mkdir(mode=0o700)
            made = True
            directory_fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
            try:
                self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
                self.sock.bind(f"/proc/self/fd/{directory_fd}/op.sock")
                self.sock.setblocking(False)
            finally:
                os.close(directory_fd)
            self.thread = threading.Thread(target=self.run, daemon=True)
            self.thread.start()
        except BaseException:
            self.sock.close()
            os.close(self.fd)
            if made:
                cleanup(self.root)
            raise

    def publish(self, values):
        tmp = self.root/"summary.tmp"
        with tmp.open("w") as f:
            json.dump(values, f, separators=(",", ":"), allow_nan=False)
        tmp.replace(self.root/"summary.json")

    def run(self):
        active = {}
        seen = completed = 0
        gap = False
        phase_set = set()
        clean = False
        try:
            while not self.done.is_set():
                select.select([self.sock], [], [], .006 if active else .1)
                changed = False
                for _ in range(64):
                    try:
                        raw, controls, flags, _ = self.sock.recvmsg(512, socket.CMSG_SPACE(CRED.size))
                    except BlockingIOError:
                        break
                    try:
                        creds, = (CRED.unpack(c) for l,k,c in controls
                                 if l == socket.SOL_SOCKET and k == socket.SCM_CREDENTIALS)
                        pid, _, kind, op, tid, phase, start, seq = json.loads(raw)
                        if (flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
                            or creds[1] != os.geteuid() or (self.peer and creds[0] != self.peer)
                            or pid != self.pid or type(tid) is not int or tid < 1
                            or not isinstance(op,str) or not re.fullmatch(r"history:rest:[0-9]{1,16}",op)
                            or type(seq) is not int or seq <= seen
                            or kind not in {"request","begin","phase","finish","cancelled"}
                            or phase not in {None,"entry","rows_and_states","json"}):
                            raise ValueError("invalid operation datagram")
                    except (ValueError, TypeError):
                        gap = True
                        continue
                    if seq != seen + 1:
                        gap = True
                    seen = seq
                    changed = True
                    if phase:
                        phase_set.add(phase)
                    if kind == "begin":
                        if len(active) >= 16 or op in active:
                            gap = True
                        else:
                            active[op] = [tid, phase, None, None]
                    elif kind == "phase":
                        if op in active and active[op][0] == tid:
                            active[op][1] = phase
                        else:
                            gap = True
                    elif kind == "finish":
                        if op in active and active[op][0] == tid:
                            active.pop(op)
                            completed += 1
                        else:
                            gap = True
                try:
                    _, core = proc_stat(self.fd, "stat")
                except (ProcessLookupError,FileNotFoundError):
                    core = None
                if core is None or core[0] in {"X","Z"}:
                    clean = True  # Means observed process exit, not graceful shutdown.
                    break
                if active:
                    try:
                        rss = int(read_at(self.fd, "statm").split()[1])*PAGE
                        total_faults = int(core[7])
                        if len(active) > 1:
                            # Do not retrospectively pick among competing History requests.
                            for row in active.values():
                                row[2:] = [None, None]
                            continue
                        for row in active.values():
                            tid, phase, first, best = row
                            _, task = proc_stat(self.fd, f"task/{tid}/stat")
                            sample = (rss,total_faults,int(task[7]),phase)
                            if first is None:
                                row[2] = sample
                            if best is None or rss > best[0]:
                                row[3] = sample
                    except (OSError, ValueError, IndexError):
                        pass
                if changed:
                    self.publish({"completed_operations":completed,"observed_phases":sorted(phase_set),
                                  "last_sequence":seen,"terminal":False})
        except (OSError, ValueError, IndexError):
            gap = True
        finally:
            try:
                if not self.done.is_set():
                    try:
                        with (self.root/"op-coverage").open("rb") as f:
                            attempted,dropped,_ = LEDGER.unpack(f.read(LEDGER.size+1))
                    except (OSError,struct.error):
                        attempted,dropped = -1,-1
                    complete = clean and not gap and attempted == seen and dropped == 0
                    evidence = {"driver":"unknown","coverage_complete":complete,"terminal":True,
                                "session":self.session,"pid":self.pid,"end_at":time.time(),
                                "attempted":attempted,"received":seen,"dropped":dropped}
                    if complete and len(active)==1:
                        op, (_,_,first,peak) = next(iter(active.items()))
                        if first is not None and peak is not None:
                            growth, whole, worker = (peak[i]-first[i] for i in range(3))
                            if growth >= 32*MIB and worker >= 8192 and whole > 0 and .85*whole <= worker <= 1.10*whole:
                                evidence.update(driver="History REST request",operation=op,phase=peak[3],
                                                growth_bytes=growth,worker_faults=worker,process_faults=whole)
                    self.publish(evidence)
            finally:
                os.close(self.fd)
                self.sock.close()

class HistoryCustody:
    def __init__(self, directory):
        self.directory = directory
        self.readers = {}

    def sweep(self):
        # Match the existing OOM reconciler's kernel-log availability window.
        for root in self.directory.glob("history-*"):
            if (re.fullmatch(r"history-[0-9a-f]{32}", root.name) and not root.is_symlink()
                and root.is_dir() and time.time()-root.stat().st_mtime > MAX_AGE
                and (root.name[8:] not in self.readers or not self.readers[root.name[8:]].thread.is_alive())):
                try:
                    cleanup(root)
                except OSError:
                    continue
                self.readers.pop(root.name[8:], None)

    def handle(self, action, session, token, fds, peer):
        if action == "history_register":
            if len(fds) != 2:
                raise ValueError("Core process and PID namespace descriptors required")
            self.sweep()
            if session in self.readers or sum(1 for _ in self.directory.glob("history-*")) >= 3:
                raise RuntimeError("History custody unavailable")
            self.readers[session] = Reader(self.directory, session, token, *fds, peer)
        elif action in {"history_ping","history_release"}:
            reader = self.readers.get(session)
            if (not reader or reader.peer != peer or fds or not reader.thread.is_alive()
                or not hmac.compare_digest(reader.token,token)):
                raise ValueError("History reader unavailable")
            if action == "history_release":
                reader.done.set()
                reader.thread.join(.35)
                if reader.thread.is_alive():
                    raise RuntimeError("History reader not stopped")
                cleanup(reader.root)
                del self.readers[session]
        else:
            raise ValueError("unknown History action")
        return {"ok":True,"observer_pid":os.getpid(),"session":session}

    def stop(self):
        for reader in self.readers.values():
            reader.done.set()
        for reader in self.readers.values():
            reader.thread.join(.35)
