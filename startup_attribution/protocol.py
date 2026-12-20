"""Bounded local handoff for the optional stock-Core observer."""
from __future__ import annotations

from dataclasses import asdict, dataclass
import json
import math
import os
from pathlib import Path
import re
import stat

LIMIT = 65536
OFFSET_KEYS = (
    "runtime_interpreters", "interpreter_threads", "thread_next", "thread_frame",
    "thread_native_id", "frame_previous", "frame_code", "code_filename",
    "ob_type", "unicode_state", "unicode_length", "ascii_size", "layout",
)


def read_snapshot(path: Path):
    """Read only a single bounded, regular JSON file; never follow links."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as file:
            st = os.fstat(file.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_size > LIMIT:
                return None
            payload = file.read(LIMIT + 1)
        if len(payload) <= LIMIT:
            result = json.loads(payload)
            return result if isinstance(result, dict) else None
    except (OSError, ValueError):
        return None
    return None


def write_snapshot(path: Path, obj):
    import tempfile

    payload = json.dumps(obj, separators=(",", ":"), allow_nan=False).encode()
    if len(payload) > LIMIT:
        raise ValueError("attribution snapshot exceeds bound")
    fd, name = tempfile.mkstemp(prefix=".capture-", dir=path.parent)
    temp = Path(name)
    try:
        with os.fdopen(fd, "wb") as file:
            file.write(payload)
            file.flush()
            os.fsync(file.fileno())
        temp.replace(path)
    finally:
        temp.unlink(missing_ok=True)


@dataclass(frozen=True, slots=True)
class Session:
    session_id: str
    boot_id: str
    container_id: str
    pid: int
    host_pid: int
    pid_dev: int
    pid_ns: int
    start_ticks: int
    boot_wall: float
    registered_ns: int
    addresses: tuple[int, ...]
    offsets: tuple[int, ...]

    def asdict(self):
        return asdict(self)

    @classmethod
    def parse(cls, raw):
        if not isinstance(raw, dict) or set(raw) != set(cls.__dataclass_fields__):
            raise ValueError("invalid Core registration fields")
        for field, size in (("session_id", 32), ("boot_id", 32), ("container_id", 64)):
            if not isinstance(raw[field], str) or not re.fullmatch("[0-9a-f]{%d}" % size, raw[field]):
                raise ValueError("invalid Core registration identifier")
        for field in ("pid", "host_pid", "pid_dev", "pid_ns", "start_ticks", "registered_ns"):
            value = raw[field]
            if type(value) is not int or not 0 < value < 1 << 63:
                raise ValueError("invalid Core registration integer")
        if raw["pid"] <= 1 or raw["host_pid"] <= 1 or raw["host_pid"] >= 1 << 31 or raw["pid"] >= 1 << 31:
            raise ValueError("invalid Core PID")
        wall = raw["boot_wall"]
        if type(wall) not in (float, int) or not math.isfinite(wall) or not 0 < wall < 1e10:
            raise ValueError("invalid Core boot wall")
        addresses, offsets = raw["addresses"], raw["offsets"]
        if (not isinstance(addresses, (tuple, list)) or len(addresses) != 3
                or any(type(i) is not int or not 0x10000 <= i < (1 << 56) for i in addresses)):
            raise ValueError("invalid Core runtime addresses")
        if (not isinstance(offsets, (tuple, list)) or len(offsets) != len(OFFSET_KEYS)
                or any(
                    type(offset) is not int
                    # _PyInterpreterFrame.f_executable is the first member on CPython 3.14.10.
                    or not (0 if field == "frame_code" else 1) <= offset <= 65536
                    for field, offset in zip(OFFSET_KEYS, offsets, strict=True)
                )):
            raise ValueError("invalid Core CPython offsets")
        return cls(**{**raw, "addresses": tuple(addresses), "offsets": tuple(offsets)})
