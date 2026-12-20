"""Optional Supervisor app: bounded provisional evidence, not OOM authority."""
from __future__ import annotations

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
KERNEL_LOSS_NAMES = ("queue_rejected", "entry_pair_failed", "exit_pair_failed")
Event = tuple[int, int, int, int, int, int, int, int, tuple[str, ...]]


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
        self.queue: list[Event] = []
        self.received: set[int] = set()
        self.frontier = 0
        self.through = 0
        self.discard_sequence = 0
        self.discard_stamp = 0
        self.gap_since: int | None = None
        self.kernel_losses = (0, 0, 0)
        self.last_file = 0.0

    def _reset(self, reason: str, issued: int) -> None:
        if self.ledger.invalidate(reason):
            # Supersede potentially stale named evidence before the normal tick.
            self.last_file = float("-inf")
        self.queue.clear()
        self.received.clear()
        # Acknowledging the whole ambiguous epoch prevents a later sequence
        # jump from counting the same loss a second time.
        self.frontier = self.discard_sequence = issued
        self.discard_stamp = boot_now()
        self.gap_since = None

    def _consume(
        self, rows: list[Event], *, issued: int, fence: int, now: int, final: bool,
    ) -> None:
        previous_frontier = self.frontier
        for row in rows:
            seq, stamp = row[:2]
            if seq <= self.discard_sequence:
                continue  # A producer from a discarded epoch finished late.
            if seq <= self.frontier or seq in self.received:
                self._reset("duplicate_sequence", issued)
                return
            self.received.add(seq)
            while self.frontier + 1 in self.received:
                self.frontier += 1
                self.received.remove(self.frontier)
            if stamp > self.discard_stamp:
                if stamp <= self.through:
                    self._reset("late_timestamp", issued)
                    return
                self.queue.append(row)
            if max(len(self.queue), len(self.received)) > HISTORY_LIMIT:
                self._reset("history_limit", issued)
                return

        # Completeness is by sequence, but mapping and touch chronology is
        # by time. Neither order can be used to validate the other on SMP.
        if self.frontier < fence or self.received:
            if self.gap_since is None or self.frontier != previous_frontier:
                self.gap_since = now
            if final or now - self.gap_since >= HANDOFF_NS:
                self._reset("missing_sequence", issued)
            return
        self.gap_since = None
        cutoff = now if final else now - HANDOFF_NS
        if cutoff <= self.through:
            return
        ready = [row for row in self.queue if row[1] <= cutoff]
        self.queue = [row for row in self.queue if row[1] > cutoff]
        for row in sorted(ready, key=lambda event: (event[1], event[0])):
            self.ledger.add(*row)
        self.through = cutoff

    def record(self, *, final: bool = False) -> None:
        now = boot_now()
        fence, *_ = self.probe.statistics()
        rows = self.probe.drain()
        issued, rejected, entry, exit_ = self.probe.statistics()
        losses = (rejected, entry, exit_)
        if losses != self.kernel_losses:
            # A poll cannot place a dropped kernel event inside the batch.
            self._reset("kernel_loss", issued)
            self.kernel_losses = losses
        else:
            self._consume(rows, issued=issued, fence=fence, now=now, final=final)
        tick = time.monotonic()
        if final or tick - self.last_file >= SNAPSHOT_SECONDS:
            snapshot = self.ledger.snapshot(self.target, self.through)
            snapshot["kernel_event_losses"] = dict(zip(KERNEL_LOSS_NAMES, self.kernel_losses, strict=True))
            write_snapshot(self.path, snapshot)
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
