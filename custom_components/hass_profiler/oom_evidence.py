"""Bounded, positive kernel-OOM evidence; independent of allocation decoding.

The kernel PID is NOT the container-local PID. The HAOS adapter resolves its
own connection's host PID via the existing host D-Bus connection, and matches
the exact container, boot and time interval. Missing evidence is never a kill.
"""
from __future__ import annotations

import asyncio
from dataclasses import asdict, dataclass
from datetime import datetime
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat
import time

from . import profiler
from . import fault_evidence

MAX_INCIDENTS = 2
MAX_RECORDINGS_PER_INCIDENT = 2
MAX_ARCHIVE_BYTES = 256 * profiler.MIB
MAX_CONTEXT_BYTES = profiler.MIB
MAX_ARCHIVE_METADATA = 4 * profiler.MIB
MAX_IDENTITY_GAP = 300
MAX_LOG_LINES = 4096
MAX_LOG_BYTES = 2 * profiler.MIB
FAULT_PENDING = "pending"
HEX_BOOT = re.compile(r"[0-9a-f]{32}")
HEX_CONTAINER = re.compile(r"[0-9a-f]{64}")
ARCHIVE_NAME = re.compile(r"oom-[0-9a-f]{32}")
EVICT_NAME = re.compile(r"\.evict-oom-[0-9a-f]{32}")
JOURNAL_NAME = re.compile(r"incident-([0-9]{1,24})-([0-9]{1,12})-[0-9]{1,12}\.jsonl")
CONTAINER_PATH = re.compile(r"(?:^|/)docker(?:/|-)([0-9a-f]{64})(?:\.scope(?:/|$)|/|$)")


def _number(value):
    return type(value) in (int, float) and math.isfinite(value)


def _read_text(path: Path, cap=65536):
    with path.open("rb") as file:
        data = file.read(cap + 1)
    if len(data) > cap:
        raise ValueError("identity source exceeds cap")
    return data.decode("utf-8")


@dataclass(frozen=True, slots=True)
class ProcessIdentity:
    boot_id: str
    pid: int
    start_ticks: int
    pid_namespace: str
    comm: str
    host_pid: int | None
    container_id: str | None
    observed_at: float
    boot_wall: float

    @property
    def session_id(self):
        data = f"{self.boot_id}:{self.pid_namespace}:{self.pid}:{self.start_ticks}"
        return hashlib.sha256(data.encode()).hexdigest()[:32]

    @property
    def process_started_at(self):
        return self.boot_wall + self.start_ticks / os.sysconf("SC_CLK_TCK")

    @property
    def exact(self):
        return (bool(HEX_BOOT.fullmatch(self.boot_id)) and type(self.host_pid) is int
                and self.host_pid > 0 and isinstance(self.container_id, str)
                and bool(HEX_CONTAINER.fullmatch(self.container_id))
                and type(self.pid) is int and self.pid > 0 and type(self.start_ticks) is int
                and self.start_ticks >= 0 and bool(re.fullmatch(r"pid:\[[0-9]+\]", self.pid_namespace))
                and bool(re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", self.comm))
                and _number(self.observed_at) and _number(self.boot_wall)
                and 0 < self.boot_wall <= self.observed_at)


def local_identity(root: Path = Path("/proc")):
    """Get incarnation identity, independently of the external host PID."""
    boot = _read_text(root / "sys/kernel/random/boot_id", 128).strip().replace("-", "")
    proc = root / "self"
    data = _read_text(proc / "stat", 8192)
    end = data.rfind(")")
    start = data.index("(")
    ticks = int(data[end+2:].split()[19])
    pid = int(data[:start].strip())
    namespace = os.readlink(proc / "ns/pid")
    comm = data[start+1:end]
    if not HEX_BOOT.fullmatch(boot) or pid != os.getpid() or ticks < 0:
        raise ValueError("invalid local process identity")
    # In a private cgroup namespace /proc/self/cgroup can expose only '/'.
    # Docker's three container-specific bind mounts provide an independent
    # full container ID; require agreement between at least two exact paths.
    ids = []
    for line in _read_text(proc / "mountinfo", 512*1024).splitlines():
        fields = line.split()
        if len(fields) < 6 or fields[4] not in {"/etc/hosts", "/etc/hostname", "/etc/resolv.conf"}:
            continue
        match = re.search(r"/docker/containers/([0-9a-f]{64})/(?:hosts|hostname|resolv\.conf)$", fields[3])
        if match:
            ids.append(match[1])
    container = ids[0] if len(ids) >= 2 and len(set(ids)) == 1 else None
    now = time.time()
    boot_wall = now - time.clock_gettime(time.CLOCK_BOOTTIME)
    return ProcessIdentity(boot, pid, ticks, namespace, comm, None, container, now, boot_wall)


async def resolve_host_pid(bus_address: str = "unix:path=/run/dbus/system_bus_socket"):
    """Ask the host bus for the PID of THIS connection, not a child process."""
    from dbus_fast import Message, MessageType
    from dbus_fast.aio import MessageBus

    bus = MessageBus(bus_address=bus_address)
    try:
        async with asyncio.timeout(2):
            await bus.connect()
            reply = await bus.call(Message(destination="org.freedesktop.DBus",
                path="/org/freedesktop/DBus", interface="org.freedesktop.DBus",
                member="GetConnectionUnixProcessID", signature="s", body=[bus.unique_name]))
            if (reply is None or reply.message_type != MessageType.METHOD_RETURN
                    or reply.signature != "u" or len(reply.body) != 1
                    or type(reply.body[0]) is not int or reply.body[0] <= 0):
                raise ValueError("host PID not established")
            return reply.body[0]
    finally:
        bus.disconnect()


def _timestamped_line(line):
    # Supervisor LogFormat.TIMESTAMP uses ISO date, milliseconds and UTC offset.
    match = re.fullmatch(r"(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})) (.*)", line)
    if not match:
        return None
    try:
        return datetime.fromisoformat(match[1]).timestamp(), match[2]
    except ValueError:
        return None


def classify_kernel_oom(identity, boot_id, last_alive, next_started, lines):
    """Require a unique, paired kernel victim record in a narrow lifetime gap.

    A short interval, full container ID, host PID, command and exact boot are
    required. Ambiguous matches, incomplete log pairs, and PID reuse across
    sessions fail closed. Never infer a kill from memory pressure or SIGKILL.
    """
    if (not identity.exact or boot_id != identity.boot_id or not _number(last_alive)
            or not _number(next_started) or not identity.observed_at <= last_alive < next_started
            or next_started - last_alive > MAX_IDENTITY_GAP):
        return None
    victims = []
    kills = []
    for index, line in enumerate(lines):
        if index >= MAX_LOG_LINES or len(line) > 16384:
            return None
        parsed = _timestamped_line(line)
        if parsed is None:
            continue
        timestamp, message = parsed
        if not last_alive <= timestamp <= next_started:
            continue
        if message.startswith("oom-kill:"):
            pid = re.search(r"(?:^|,)pid=([0-9]+)(?:,|$)", message)
            comm = re.search(r"(?:^|,)task=([^,]+)(?:,|$)", message)
            cgroup = re.search(r"(?:^|,)task_memcg=([^,]+)(?:,|$)", message)
            cid = CONTAINER_PATH.search(cgroup[1]) if cgroup else None
            if (pid and int(pid[1]) == identity.host_pid and comm and comm[1] == identity.comm
                    and cid and cid[1] == identity.container_id):
                if ",global_oom," in message:
                    scope = "global_oom"
                elif "constraint=CONSTRAINT_MEMCG," in message:
                    scope = "memcg_oom"
                else:
                    continue
                victims.append((index, timestamp, message, scope))
        else:
            kill = re.match(r"(?:Out of memory|Memory cgroup out of memory): Killed process ([0-9]+) \(([^)]+)\)(?: |$)", message)
            if kill and int(kill[1]) == identity.host_pid and kill[2] == identity.comm:
                kills.append((index, timestamp, message))
    if len(victims) != 1 or len(kills) != 1:
        return None
    vi, vt, vm, scope = victims[0]
    ki, kt, km = kills[0]
    if not (0 <= ki-vi <= 8 and 0 <= kt-vt <= 2):
        return None
    key = f"{identity.boot_id}:{identity.host_pid}:{identity.container_id}:{kt:.3f}"
    return {"classification":"confirmed_oom", "event_id":hashlib.sha256(key.encode()).hexdigest()[:32],
            "session_id":identity.session_id, "boot_id":identity.boot_id,
            "host_pid":identity.host_pid, "local_pid":identity.pid, "container_id":identity.container_id,
            "timestamp":kt, "scope":scope, "last_alive":last_alive, "next_started":next_started,
            "session_observed_at":identity.observed_at, "kernel_messages":[vm, km]}


def select_recordings(directory, session_id, kill_at):
    """Choose at most two closed or interrupted windows from this incarnation."""
    candidates = []
    for raw in profiler._raw_directory(directory).iterdir():
        if not profiler.RAW_NAME.fullmatch(raw.name) or raw.is_symlink() or not raw.is_file():
            continue
        meta = profiler._read_meta(raw.with_suffix(".json"))
        if not meta or meta.get("session_id") != session_id:
            continue
        start = meta.get("recording_started_at", meta.get("started_at"))
        was_interrupted = meta["phase"] == "recording" or meta.get("stop_reason") == "process_interrupted"
        end = kill_at if was_interrupted else meta.get("finished_at")
        if not (_number(start) and _number(end) and start <= end <= kill_at and end >= kill_at-1800):
            continue
        priority = 0 if was_interrupted else 1 if meta.get("stop_reason") == "headroom" else 2 if meta.get("incident") else 3
        candidates.append((end < kill_at-300, priority, -end, raw.name, raw))
    return [item[-1] for item in sorted(candidates)[:MAX_RECORDINGS_PER_INCIDENT]]


def _fsync_dir(directory):
    fd = os.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _archive_root(directory):
    root = directory / "oom-evidence"
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    if root.is_symlink() or not root.is_dir():
        raise ValueError("unsafe OOM evidence directory")
    os.chmod(root, 0o700)
    return root


def _owned_name(name):
    if name.startswith(".") and name.endswith(".tmp"):
        name = name[1:-4]
    return (name in {"manifest.json", "intent.json", fault_evidence.ARTIFACT_NAME} or bool(profiler.RAW_NAME.fullmatch(name))
            or bool(profiler.META_NAME.fullmatch(name)) or bool(profiler.REPORT_NAME.fullmatch(name))
            or bool(JOURNAL_NAME.fullmatch(name)))


def _remove_owned_dir(directory):
    """Never recursively delete unrelated files, symlinks or subdirectories."""
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError("unsafe archive transaction directory")
    files = list(directory.iterdir())
    if any(not _owned_name(p.name) or p.is_symlink() or not p.is_file() for p in files):
        raise ValueError("unexpected archive contents")
    for p in files:
        p.unlink()
    directory.rmdir()
    _fsync_dir(directory.parent)


def _link_regular(source, destination, size_cap):
    original = source.lstat()
    if not stat.S_ISREG(original.st_mode) or original.st_size > size_cap:
        return False
    fd = os.open(source, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        opened = os.fstat(fd)
        if (opened.st_ino, opened.st_dev, opened.st_size) != (original.st_ino, original.st_dev, original.st_size):
            raise ValueError("archive source changed before synchronization")
        os.fsync(fd)
    finally:
        os.close(fd)
    # The previous process is dead and archive preparation precedes pruning.
    # Link the existing inode; never read a large trace into Core memory.
    os.link(source, destination, follow_symlinks=False)
    linked = destination.lstat()
    if (not stat.S_ISREG(linked.st_mode) or linked.st_ino != original.st_ino
            or linked.st_dev != original.st_dev or linked.st_size != original.st_size):
        destination.unlink()
        raise ValueError("archive source changed")
    return True


def _manifest(path):
    if path.is_symlink() or not path.is_dir():
        raise ValueError("unsafe archive")
    manifest = path / "manifest.json"
    if manifest.is_symlink() or not manifest.is_file():
        raise ValueError("archive missing manifest")
    data = json.loads(_read_text(manifest))
    if (not isinstance(data, dict) or data.get("classification") != "confirmed_oom"
            or path.name != "oom-"+str(data.get("event_id")) or not _number(data.get("timestamp"))):
        raise ValueError("invalid archive manifest")
    rows = data.get("recordings")
    context = data.get("context_files")
    if (not isinstance(rows,list) or len(rows)>MAX_RECORDINGS_PER_INCIDENT or
            not isinstance(context,list) or len(context)>2):
        raise ValueError("invalid archive inventory")
    expected = set()
    total = 0
    for row in rows:
        if not isinstance(row,dict) or not isinstance(row.get("raw_file"),str) or not profiler.RAW_NAME.fullmatch(row["raw_file"]):
            raise ValueError("invalid archived recording name")
        raw = path/row["raw_file"]
        if raw.name in expected:
            raise ValueError("duplicate archived recording")
        meta = profiler._read_meta(raw.with_suffix(".json"))
        if not meta or meta.get("session_id") != data.get("session_id"):
            raise ValueError("archive recording metadata missing or mismatched")
        if row.get("raw_retained") is True:
            if (raw.is_symlink() or not raw.is_file() or raw.stat().st_size != row.get("raw_bytes")
                    or raw.stat().st_size>profiler.MAX_RAW_BYTES):
                raise ValueError("protected raw recording missing or changed")
            expected.add(raw.name)
            total += raw.stat().st_size
        elif raw.exists() or raw.is_symlink():
            raise ValueError("unexpected archived raw recording")
        for report in (row.get("report_file"),):
            if report is not None:
                if not isinstance(report,str) or not profiler.REPORT_NAME.fullmatch(report) or (path/report).is_symlink() or not (path/report).is_file():
                    raise ValueError("protected report missing or invalid")
    if total != data.get("recording_bytes"):
        raise ValueError("protected recording byte count mismatch")
    for name in context:
        if (not isinstance(name,str) or not JOURNAL_NAME.fullmatch(name)
                or (path/name).is_symlink() or not (path/name).is_file()):
            raise ValueError("protected journal missing or invalid")
    if {p.name for p in path.glob("capture-*.bin")} != expected:
        raise ValueError("unexpected archived recording inventory")
    fault=data.get("fault_evidence")
    sample_file=path/fault_evidence.ARTIFACT_NAME
    if fault is not None:
        if fault_evidence.artifact_info(sample_file,data)!=fault:
            raise ValueError("protected fault evidence missing or changed")
        context=data.get("fault_context")
        if (not isinstance(context,dict) or fault_evidence.summarize_context(sample_file,data,
                start_at=context.get("start_at"),basis=context.get("basis"))!=context):
            raise ValueError("protected fault-context summary missing or changed")
    elif sample_file.exists() or sample_file.is_symlink():
        # Completion links the durable source before atomically replacing the
        # pending manifest. A crash between these operations is restartable.
        if data.get("fault_recovery_status") != FAULT_PENDING:
            raise ValueError("unexpected archived fault evidence")
        fault_evidence.artifact_info(sample_file,data)
    return data


def prune_archives(directory):
    """Only a newer confirmed OOM may evict an older confirmed incident."""
    root = _archive_root(directory)
    # Only committed archives selected for eviction can have this name.
    # A crash while unlinking their files must not invalidate the remaining
    # committed archive inventory or prevent subsequent startup.
    for path in root.iterdir():
        if EVICT_NAME.fullmatch(path.name):
            _remove_owned_dir(path)
    incidents = []
    for path in root.iterdir():
        if not ARCHIVE_NAME.fullmatch(path.name):
            continue
        data = _manifest(path)
        files = list(path.iterdir())
        if any(not _owned_name(p.name) or p.is_symlink() or not p.is_file() for p in files):
            raise ValueError("unsafe archive contents")
        raw = [p for p in files if profiler.RAW_NAME.fullmatch(p.name)]
        size = sum(p.stat().st_size for p in raw)
        if len(raw) > MAX_RECORDINGS_PER_INCIDENT or any(p.stat().st_size > profiler.MAX_RAW_BYTES for p in raw):
            raise ValueError("archive recording exceeds safety cap")
        metadata = sum(p.stat().st_size for p in files if not profiler.RAW_NAME.fullmatch(p.name))
        if metadata > MAX_ARCHIVE_METADATA // MAX_INCIDENTS:
            raise ValueError("archive metadata exceeds safety cap")
        incidents.append((data["timestamp"], path.name, path, len(raw), size))
    incidents.sort()
    while len(incidents) > MAX_INCIDENTS or sum(row[4] for row in incidents) > MAX_ARCHIVE_BYTES:
        old = incidents.pop(0)[2]
        tombstone = root / (".evict-"+old.name)
        os.rename(old, tombstone)
        _fsync_dir(root)
        _remove_owned_dir(tombstone)
    return {"protected_incidents":len(incidents), "protected_recordings":sum(row[3] for row in incidents),
            "protected_bytes":sum(row[4] for row in incidents)}


def confirmed_sessions(directory, *, completed_only=False):
    """Return verified committed archives, optionally excluding pending fault handoffs."""
    manifests=(_manifest(path) for path in _archive_root(directory).iterdir()
               if ARCHIVE_NAME.fullmatch(path.name))
    return {data["session_id"] for data in manifests
            if not completed_only or data.get("fault_recovery_status")!=FAULT_PENDING}


def superseded_by_retention(directory,event):
    """Positive proof that a confirmed incident is outside the newest-two policy."""
    key=(event["timestamp"],"oom-"+event["event_id"])
    newer=0
    for path in _archive_root(directory).iterdir():
        if ARCHIVE_NAME.fullmatch(path.name):
            data=_manifest(path)
            if (data["timestamp"],path.name)>key:newer+=1
    return newer>=MAX_INCIDENTS


def _archive_context(directory, stage, event, *, budget=MAX_CONTEXT_BYTES):
    candidates = []
    for path in directory.glob("incident-*.jsonl"):
        match = JOURNAL_NAME.fullmatch(path.name)
        if not match or path.is_symlink() or not path.is_file():
            continue
        started = int(match[1])/1e9
        modified = path.stat().st_mtime
        if (int(match[2]) == event["local_pid"] and event["session_observed_at"] <= started <= event["timestamp"]
                and event["timestamp"]-1800 <= modified <= event["timestamp"]+2):
            candidates.append((modified, path.name, path))
    saved = []
    remaining = max(0,min(MAX_CONTEXT_BYTES,budget))
    for _, _, path in sorted(candidates, reverse=True)[:2]:
        if _link_regular(path, stage/path.name, min(remaining, profiler.MIB)):
            saved.append(path.name)
            remaining -= path.stat().st_size
    return saved


def _fault_fields(directory,path,event,safety_stops):
    """Attach a completed handoff, idempotently across link/manifest crashes."""
    if event.get("fault_recovery_status")==FAULT_PENDING:return {}
    source=fault_evidence.pending_artifact(directory,event)
    target=path/fault_evidence.ARTIFACT_NAME
    if source is not None:
        origin,info=source
        if target.exists() or target.is_symlink():
            if fault_evidence.artifact_info(target,event)!=info:
                raise ValueError("pending and protected fault evidence differ")
        elif not _link_regular(origin,target,fault_evidence.MAX_ARTIFACT_BYTES):
            raise ValueError("fault evidence could not be archived")
    elif target.exists() or target.is_symlink():
        info=fault_evidence.artifact_info(target,event)
    elif event.get("fault_recovery_status") in {"complete","checkpoint_only"}:
        raise ValueError("completed fault handoff missing evidence")
    else:return {}
    _fsync_dir(path)
    basis="after_memray_safety_stop" if safety_stops else "last_60s_before_kill"
    start_at=max(safety_stops) if safety_stops else max(event["session_observed_at"],event["timestamp"]-60)
    return {"fault_evidence":info,"fault_context":fault_evidence.summarize_context(target,event,start_at=start_at,basis=basis)}


def _safety_stop(meta,event):
    end=meta.get("finished_at")
    return (end if meta.get("stop_reason") in {"headroom","file_budget","pressure_extension_limit"}
            and _number(end) and event["session_observed_at"]<=end<=event["timestamp"] else None)


def _complete_fault_archive(directory,dest,committed,event):
    """Finalize only the fault portion; never reselect or rebuild protected raw files."""
    safety_stops=[]
    for row in committed["recordings"]:
        meta=profiler._read_meta((dest/row["raw_file"]).with_suffix(".json"))
        end=_safety_stop(meta,event)
        if end is not None:safety_stops.append(end)
    fields=_fault_fields(directory,dest,event,safety_stops)
    updated={**committed,"fault_recovery_status":event.get("fault_recovery_status","not_recorded"),
             "fault_native_catalog":event.get("fault_native_catalog",{}),**fields}
    temp=dest/".manifest.json.tmp"
    if temp.exists() or temp.is_symlink():
        if temp.is_symlink() or not temp.is_file():raise ValueError("unsafe manifest temporary")
        temp.unlink()
    profiler._atomic_json(dest/"manifest.json",updated)
    return _manifest(dest)


def archive_confirmed_oom(directory, event, selected, *, before_prune=None):
    """Commit a bounded archive atomically, before allowing ordinary pruning.

    Original names remain intact until ordinary rotation. If power is lost
    before rename, repeat the same transaction from the intact original names.
    Hard links avoid duplicating raw bytes and isolate the archive from unlink
    of ordinary names. Metadata is copied so recovery can update its own state.
    """
    if (not isinstance(event, dict) or event.get("classification") != "confirmed_oom"
            or not isinstance(event.get("event_id"), str) or not re.fullmatch(r"[0-9a-f]{32}",event["event_id"])
            or not _number(event.get("timestamp")) or len(selected) > MAX_RECORDINGS_PER_INCIDENT):
        raise ValueError("not confirmed kernel evidence")
    root = _archive_root(directory)
    dest = root / ("oom-"+event["event_id"])
    if dest.exists() or dest.is_symlink():
        committed = _manifest(dest)
        if any(committed.get(key)!=event.get(key) for key in ("session_id","boot_id","timestamp","session_observed_at")):
            raise ValueError("archive event identity mismatch")
        if committed.get("fault_recovery_status")==FAULT_PENDING and event.get("fault_recovery_status")!=FAULT_PENDING:
            committed=_complete_fault_archive(directory,dest,committed,event)
        if before_prune is not None and committed.get("fault_recovery_status")!=FAULT_PENDING:
            before_prune(committed, dest)
        prune_archives(directory)
        return dest
    stage = root / ("."+dest.name+".tmp")
    intent = stage/"intent.json"
    if stage.exists() or stage.is_symlink():
        if stage.is_symlink() or not stage.is_dir():
            raise ValueError("unsafe archive transaction")
        files=list(stage.iterdir())
        if any(not _owned_name(p.name) or p.is_symlink() or not p.is_file() for p in files):
            raise ValueError("unexpected archive transaction contents")
        if intent.is_file():
            # The source is still protected by the startup/idle barrier.
            # Never remove the durable intent during a retry: another crash
            # in the cleanup must leave a restartable transaction.
            data=json.loads(_read_text(intent))
            if data!={"event":event,"selected":[raw.name for raw in selected]}:
                raise ValueError("archive retry differs from durable intent")
        elif any(p.name!=".intent.json.tmp" for p in files):
            raise ValueError("archive stage lacks durable intent")
        for path in files:
            if path!=intent:path.unlink()
        _fsync_dir(stage)
    else:
        stage.mkdir(mode=0o700)
    if not intent.exists():
        profiler._atomic_json(intent, {"event":event, "selected":[raw.name for raw in selected]})
    _fsync_dir(root)
    rows = []
    total = 0
    safety_stops = []
    for raw in selected:
        if raw.parent != directory/"memray" or not profiler.RAW_NAME.fullmatch(raw.name) or raw.is_symlink():
            raise ValueError("invalid archive recording")
        meta = profiler._read_meta(raw.with_suffix(".json"))
        if not meta or meta.get("session_id") != event["session_id"]:
            raise ValueError("archive recording identity mismatch")
        row = {"raw_file":raw.name, "raw_retained":False, "raw_bytes":0}
        if raw.exists() and _link_regular(raw, stage/raw.name, profiler.MAX_RAW_BYTES):
            size = raw.stat().st_size
            row.update(raw_retained=True, raw_bytes=size)
            total += size
        else:
            row["omission"] = "missing_or_oversized"
        if meta["phase"] == "recording" or meta.get("stop_reason") == "process_interrupted":
            meta.update(phase="pending", interrupted=True, stop_reason="kernel_oom", finished_at=event["timestamp"])
        stop=_safety_stop(meta,event)
        if stop is not None:safety_stops.append(stop)
        if not row["raw_retained"] and meta["phase"] == "pending":
            meta.update(phase="analysis_failed", analysis_status="raw_unavailable", analysis_version=profiler.ANALYSIS_VERSION)
        report = meta.get("report_file")
        if isinstance(report,str) and profiler.REPORT_NAME.fullmatch(report):
            source = directory/report
            if source.exists() and not source.is_symlink():
                try:
                    value = json.loads(_read_text(source, profiler.MAX_REPORT_BYTES))
                except (ValueError, UnicodeError):
                    # A broken summary must not prevent protecting its raw trace.
                    value = None
                if isinstance(value, dict) and value.get("raw_file") == raw.name and value.get("session_id") == event["session_id"]:
                    if _link_regular(source, stage/report, profiler.MAX_REPORT_BYTES):
                        row["report_file"] = report
        if "report_file" not in row:
            meta.pop("report_file", None)
            if row["raw_retained"] and meta["phase"] == "analyzed":
                meta["phase"] = "pending"
        if row["raw_retained"] and not meta.get("report_file"):
            # A crash after writing the report but before advancing the
            # marker must reuse the same bounded archive report name.
            meta["report_file"] = "core-profile-"+raw.stem.removeprefix("capture-")+".json"
        meta["oom_event_id"] = event["event_id"]
        meta.pop("oom_hold_until", None)
        profiler._atomic_json(stage/raw.with_suffix(".json").name, meta)
        rows.append(row)
    # The completed fault artifact is independently durable before this
    # transaction begins. A partial handoff is not treated as complete.
    fields=_fault_fields(directory,stage,event,safety_stops)
    context_budget = MAX_CONTEXT_BYTES
    if fields or event.get("fault_recovery_status")==FAULT_PENDING:
        # Preserve the existing metadata quota, including room for the
        # manifest and subsequent decoded summaries for both raw traces.
        used = sum(p.stat().st_size for p in stage.iterdir() if not profiler.RAW_NAME.fullmatch(p.name))
        reserve = fault_evidence.MAX_ARTIFACT_BYTES if event.get("fault_recovery_status")==FAULT_PENDING else 0
        # Reserve the future fault artifact, two decoded reports, and both
        # old/new manifests during atomic completion, within existing quotas.
        context_budget = MAX_ARCHIVE_METADATA//MAX_INCIDENTS - used - reserve - (MAX_RECORDINGS_PER_INCIDENT+2)*profiler.MAX_REPORT_BYTES
        if context_budget < 0:
            raise ValueError("fault evidence exceeds existing archive metadata budget")
    context = _archive_context(directory, stage, event, budget=context_budget)
    from .archive_history import history_evidence
    operation=history_evidence(directory,event)
    profiler._atomic_json(stage/"manifest.json", {**event, "recordings":rows, "recording_bytes":total,
                                                  "history_operation":operation,
                                                  "context_files":context,**fields})
    _fsync_dir(stage)
    os.rename(stage, dest)
    _fsync_dir(root)
    # Custody must be released while the verified committed archive still
    # exists. A delayed older incident can immediately fall outside retention.
    if before_prune is not None and event.get("fault_recovery_status")!=FAULT_PENDING:
        before_prune(_manifest(dest), dest)
    prune_archives(directory)
    return dest


def recover_archive_transactions(directory, *, before_prune=None):
    """Reconcile durable archive intents before *any* ordinary maintenance."""
    root = _archive_root(directory)
    # A process may have died after the archive rename and before custody
    # acknowledgement. Complete that handoff before *any* eviction.
    if before_prune is not None:
        for dest in sorted(root.iterdir()):
            if ARCHIVE_NAME.fullmatch(dest.name):
                manifest=_manifest(dest)
                if manifest.get("fault_recovery_status")!=FAULT_PENDING:before_prune(manifest,dest)
    for stage in sorted(root.iterdir()):
        if not re.fullmatch(r"\.oom-[0-9a-f]{32}\.tmp", stage.name):
            continue
        if stage.is_symlink() or not stage.is_dir():
            raise ValueError("unsafe archive transaction")
        intent = stage/"intent.json"
        if not intent.exists() and not intent.is_symlink():
            # Only a crash between mkdir and durable intent can leave this.
            # Source artifacts cannot yet have been linked or moved.
            if any(p.name != ".intent.json.tmp" for p in stage.iterdir()):
                raise ValueError("archive stage lacks durable intent")
            _remove_owned_dir(stage)
            continue
        if intent.is_symlink() or not intent.is_file():
            raise ValueError("invalid archive intent")
        data = json.loads(_read_text(intent))
        event, selected = data["event"], data["selected"]
        if (stage.name != ".oom-"+event["event_id"]+".tmp" or not isinstance(selected, list)
                or len(selected)>MAX_RECORDINGS_PER_INCIDENT
                or any(not isinstance(n,str) or not profiler.RAW_NAME.fullmatch(n) for n in selected)):
            raise ValueError("invalid archive intent inventory")
        archive_confirmed_oom(directory, event, [directory/"memray"/n for n in selected],before_prune=before_prune)
    return prune_archives(directory)


def recover_archived(directory, cancel, limit=1):
    """Analyze closed protected traces within the existing decoder budget."""
    if cancel.is_set() or not profiler.CAPTURE_LOCK.acquire(blocking=False):
        return []
    try:
        results = []
        root = _archive_root(directory)
        archives = [(path, _manifest(path)) for path in root.iterdir() if ARCHIVE_NAME.fullmatch(path.name)]
        for path, manifest in sorted(archives, key=lambda row:row[1]["timestamp"], reverse=True):
            # Only profiler-owned, validated raw/marker names are decoded.
            for row in manifest["recordings"]:
                if cancel.is_set() or len(results)>=limit:
                    return results
                name = row.get("raw_file")
                if not row.get("raw_retained") or not isinstance(name,str) or not profiler.RAW_NAME.fullmatch(name):
                    continue
                raw = path/name
                marker = raw.with_suffix(".json")
                meta = profiler._read_meta(marker)
                if (not meta or meta.get("session_id") != manifest["session_id"]
                        or raw.is_symlink() or not raw.is_file() or raw.stat().st_size>profiler.MAX_RAW_BYTES):
                    continue
                if meta["phase"] != "pending" and not (meta["phase"] == "analysis_failed"
                        and meta.get("analysis_version", meta.get("version")) != profiler.ANALYSIS_VERSION):
                    continue
                if not profiler.can_start(profiler.memory_headroom()):
                    return results
                # Interrupted atomic writes can leave temporary files. Remove
                # only the exact owned temporary beside this archived marker.
                for temp in (marker.with_name("."+marker.name+".tmp"),):
                    if temp.is_file() and not temp.is_symlink():
                        temp.unlink()
                profiler.prune_orphan_temporaries(path)
                results.append(profiler._finalize_meta(path, marker, meta, cancel, archived=True))
        return results
    finally:
        profiler.CAPTURE_LOCK.release()
