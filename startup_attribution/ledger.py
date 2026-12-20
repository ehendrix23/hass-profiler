"""Track large anonymous reservations by address and age their touch evidence."""
from __future__ import annotations

from bisect import bisect_left
from collections import Counter

MIN_MAPPING = 16 * 1024**2
RANGE_LIMIT = 3072
BUCKET_LIMIT = 60
PAIR_LIMIT = 32
NAME_PREFIX = "/config/custom_components/"
BUILTIN_PREFIX = "/homeassistant/components/"


def integration_owner(frames):
    for frame in frames:
        for prefix in ("/custom_components/", BUILTIN_PREFIX):
            if prefix not in frame:
                continue
            name = frame.split(prefix, 1)[1].split("/", 1)[0]
            if len(name) <= 80 and name.isascii() and name.replace("_", "").isalnum():
                return name
    return None


class Ledger:
    """Ordered, bounded ownership; a lost mapping invalidates older ownership."""

    def __init__(self, page_size=4096):
        self.page_size = page_size
        self.ranges = []
        self.starts = []
        self.last_seq = 0
        self.last_stamp = -1
        self.gaps = 0
        self.buckets = {}

    def end(self, base, length):
        return base + (length + self.page_size - 1) // self.page_size * self.page_size

    def invalidate(self):
        self.starts.clear()
        self.ranges.clear()
        self.gaps += 1

    def cut(self, low, high):
        if not self.starts:
            return
        index = max(0, bisect_left(self.starts, low) - 1)
        while index < len(self.ranges) and self.ranges[index][0] < high:
            lo, hi, name = self.ranges[index]
            if hi <= low:
                index += 1
                continue
            tails = []
            if lo < low:
                tails.append((lo, low, name))
            if hi > high:
                tails.append((high, hi, name))
            self.ranges[index:index + 1] = tails
            self.starts[index:index + 1] = [item[0] for item in tails]
            index += len(tails)

    def add(self, seq, stamp, kind, address, length, new_address, new_length, flags, frames):
        if seq != self.last_seq + 1 or stamp < self.last_stamp:
            self.invalidate()
        self.last_seq, self.last_stamp = seq, max(stamp, self.last_stamp)
        if kind == 1 and length:
            high = self.end(address, length)
            self.cut(address, high)
            if length >= MIN_MAPPING and flags & 0x20 and (name := integration_owner(frames)):
                index = bisect_left(self.starts, address)
                self.starts.insert(index, address)
                self.ranges.insert(index, (address, high, name))
        elif kind == 2 and length:
            self.cut(address, self.end(address, length))
        elif kind == 3:
            if length:
                self.cut(address, self.end(address, length))
            if new_length:
                self.cut(new_address, self.end(new_address, new_length))
        elif kind == 4 and (name := integration_owner(frames)):
            seq_idx = bisect_left(self.starts, address + 1) - 1
            reserver = self.ranges[seq_idx][2] if seq_idx >= 0 and address < self.ranges[seq_idx][1] else None
            sec = stamp // 1_000_000_000
            counts = self.buckets.setdefault(sec, Counter())
            key = (reserver, name)
            if key in counts or len(counts) < PAIR_LIMIT:
                counts[key] += 1
            if len(self.buckets) > BUCKET_LIMIT:
                self.buckets.pop(min(self.buckets))
        elif kind == 5:
            self.invalidate()
        if len(self.ranges) > RANGE_LIMIT:
            self.invalidate()

    def snapshot(self, session, now):
        rows = []
        for sec, values in sorted(self.buckets.items()):
            if sec >= now // 1_000_000_000 - BUCKET_LIMIT:
                for (a, c), n in values.most_common(8):
                    rows.append([sec, sec + 1, a, c, n])
        return {"session_id": session.session_id, "boot_id": session.boot_id,
                "container_id": session.container_id, "host_pid": session.host_pid,
                "boot_wall": session.boot_wall, "registered_ns": session.registered_ns,
                "through_ns": now, "mapping_gaps": self.gaps, "tracked_ranges": len(self.ranges),
                "pairs": rows}
