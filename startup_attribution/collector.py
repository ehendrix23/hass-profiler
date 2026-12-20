"""Optional Supervisor app: bounded provisional evidence, not OOM authority."""
from __future__ import annotations

from collections import deque
import logging
import os
from pathlib import Path
import re
import signal
import stat
import time

from .kernel import Probe
from .ledger import Ledger
from .protocol import Session, read_snapshot, write_snapshot

ROOT = Path("/share/Logs/hass-profiler/stock-attribution")
LOG = logging.getLogger(__name__)
FILE_PATTERN = re.compile(r"capture-[0-9a-f]{32}\.json")
MAX_SESSIONS = 3
HISTORY_LIMIT = 4096
HANDOFF_NS = 60_000_000
POLL_SECONDS = .2
SNAPSHOT_SECONDS = 1.0


def boot_now():
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME)


def guarded_directory(root):
    for parent in (root.parent.parent, root.parent, root):
        parent.mkdir(mode=0o700, exist_ok=True)
        st = parent.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o022:
            raise ValueError("unsafe attribution diagnostics directory")
    if root.stat().st_mode & 0o077:
        raise ValueError("attribution directory is not private")


class Active:
    def __init__(self, root, target):
        self.path = root / f"capture-{target.session_id}.json"
        self.target = target
        self.probe = Probe(target)
        self.ledger = Ledger()
        self.queue = deque()
        self.last_loss = 0
        self.last_file = 0.0

    def record(self, *, final=False):
        rows = self.probe.drain()
        lost = self.probe.losses()
        if lost != self.last_loss:
            self.ledger.invalidate()
            self.queue.clear()
            # A poll cannot say where a concurrently dropped event fell.
            # Therefore discard this entire batch, not just its old prefix.
            rows.clear()
            self.last_loss = lost
        if len(self.queue) + len(rows) > HISTORY_LIMIT:
            self.ledger.invalidate()
            self.queue.clear()
        else:
            self.queue.extend(rows)
        now = boot_now()
        cutoff = now if final else now - HANDOFF_NS
        ready = [row for row in self.queue if row[1] <= cutoff]
        self.queue = deque(row for row in self.queue if row[1] > cutoff)
        for row in sorted(ready, key=lambda event: (event[1], event[0])):
            self.ledger.add(*row)
        tick = time.monotonic()
        if final or tick - self.last_file >= SNAPSHOT_SECONDS:
            write_snapshot(self.path, self.ledger.snapshot(self.target, cutoff))
            self.last_file = tick

    def close(self):
        # Stop production before draining; the kernel queue itself belongs
        # to this app and remains available after a Core-only kill.
        try:
            self.probe.stop()
            self.record(final=True)
        finally:
            self.probe.close()


def read_session(root, boot_id):
    try:
        session = Session.parse(read_snapshot(root / "core.json"))
    except (ValueError, TypeError):
        return None
    if session.boot_id != boot_id or session.registered_ns > boot_now():
        return None
    return session


def prune(root, current):
    captures = [p for p in root.iterdir() if FILE_PATTERN.fullmatch(p.name) and not p.is_symlink() and p.is_file()]
    recent = sorted(captures, key=lambda p: (p == current, p.stat().st_mtime), reverse=True)
    for stale in recent[MAX_SESSIONS:]:
        stale.unlink(missing_ok=True)


def run():
    logging.basicConfig(level=logging.INFO)
    guarded_directory(ROOT)
    boot_id = Path("/proc/sys/kernel/random/boot_id").read_text().strip().replace("-", "")
    write_snapshot(ROOT / "ready.json", {"boot_id": boot_id, "ready_ns": boot_now()})
    running = True
    active = None
    failed = None

    def stop(*_):
        nonlocal running
        running = False

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        while running:
            target = read_session(ROOT, boot_id)
            if active is not None and (target is None or target.session_id != active.target.session_id):
                active.close()
                active = None
            if active is None and target is not None and failed != target.session_id:
                try:
                    active = Active(ROOT, target)
                    prune(ROOT, active.path)
                    LOG.info("Recording stock Core attribution for verified registration")
                except (ValueError, RuntimeError, OSError) as error:
                    failed = target.session_id
                    LOG.warning("Attribution unavailable for this Core generation: %s", error)
            if active is not None:
                active.record()
            time.sleep(POLL_SECONDS)
    finally:
        if active is not None:
            active.close()
        (ROOT / "ready.json").unlink(missing_ok=True)


if __name__ == "__main__":
    run()
