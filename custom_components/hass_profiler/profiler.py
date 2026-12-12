"""Bounded Memray allocation recording and manual Heapy census inside Core."""
from __future__ import annotations

from collections import Counter
import json
import logging
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import tracemalloc

from .memray_analysis import integration_owner
from .telemetry import memory_headroom, read_numbers

CAPTURE_LOCK = threading.Lock()
PROFILE_VERSION = "0.4.4"
# Only change when the analyzer itself changes.
ANALYSIS_VERSION = "0.4.4"
LOG = logging.getLogger(__name__)
MIB = 1024 * 1024
MAX_REPORT_BYTES = 65536
MAX_PROFILES = 64
REPORT_RETENTION = 30 * 86400
MAX_PROFILE_TOTAL = MAX_PROFILES * MAX_REPORT_BYTES
REPORT_NAME = re.compile(r"core-profile-[0-9]{1,24}\.json")
REPORT_TEMP_NAME = re.compile(r"\.core-profile-[0-9]{1,24}\.json\.tmp")
RAW_NAME = re.compile(r"capture-[0-9]{1,24}\.bin")
META_NAME = re.compile(r"capture-[0-9]{1,24}\.json")
MAX_RAW_BYTES = 64 * MIB
RAW_STOP_BYTES = 48 * MIB
MAX_RAW_TOTAL = 256 * MIB
MAX_RAW_FILES = 8
PRESSURE_EXTENSION_SECONDS = 120
ANALYSIS_SECONDS = 15
ANALYSIS_RSS_LIMIT_KIB = 384 * 1024
HEAP_SECONDS = 5.0
MAX_HEAP_ROOT_DOMAINS = 8
MAX_HEAP_OBJECTS_FOR_PARTITION = 3000000


def class_owner(module):
    if not isinstance(module, str):
        return None
    if module.startswith("homeassistant.components."):
        domain = module.split(".")[2]
        prefix = ""
    elif module.startswith("custom_components."):
        domain = module.split(".")[1]
        prefix = "custom:"
    else:
        return None
    if re.fullmatch(r"[a-z][a-z0-9_]{0,63}", domain):
        return prefix + domain
    return None


def can_start(headroom):
    return (headroom["available_kib"] >= 1800 * 1024
            and headroom["swap_free_kib"] >= 800 * 1024
            and 0 < headroom["rss_kib"] < 2800 * 1024)


def continuation_failures(headroom, baseline):
    checks = (
        ("available", headroom["available_kib"] >= 1200 * 1024),
        ("swap_free", headroom["swap_free_kib"] >= 600 * 1024),
        ("rss_limit", headroom["rss_kib"] < 3000 * 1024),
        ("rss_growth", headroom["rss_kib"] - baseline["rss_kib"] <= 220 * 1024),
    )
    return [name for name, passed in checks if not passed]


def can_continue(headroom, baseline):
    return not continuation_failures(headroom, baseline)


def can_heap(headroom):
    return (can_start(headroom) and headroom["available_kib"] >= 2200 * 1024
            and headroom["rss_kib"] < 2200 * 1024)


def heap_census(root_provider, baseline, cancel):
    """Heapy absolute heap + limited selected-root dominators, not process RSS.

    Heapy runs native traversal which cannot be cooperatively interrupted inside
    a call. This function is only for explicitly requested, healthy diagnostics.
    It never scans gc.get_objects or calls an integration's __sizeof__ itself.
    """
    if cancel.is_set():
        return {"status": "cancelled", "method": "heapy_absolute_heap"}
    if not can_heap(baseline):
        return {"status": "skipped_headroom", "method": "heapy_absolute_heap"}
    from guppy import hpy

    started = time.monotonic()
    roots, roots_complete = ({}, False)
    if root_provider is not None:
        try:
            snapshot = root_provider()
            if snapshot is not None:
                roots, roots_complete = snapshot
        except Exception:
            pass
    if cancel.is_set() or not can_heap(memory_headroom()):
        return {"status": "skipped_headroom_or_cancelled", "method": "heapy_absolute_heap"}
    hp = hpy()
    heap = hp.heap()
    heap_bytes, count = int(heap.size), int(heap.count)
    totals, counts, types = Counter(), Counter(), []
    limits = []
    def safe():
        return (not cancel.is_set() and time.monotonic()-started < HEAP_SECONDS
                and can_heap(memory_headroom()))
    if count <= MAX_HEAP_OBJECTS_FOR_PARTITION and safe():
        # The type partition is disjoint and, unlike byclodo, does not ask
        # Heapy to build its additional GC referrer inventory. It does not
        # assign arbitrary containers to whichever integration references them.
        for index, row in enumerate(heap.bytype.stat.get_rows()):
            if index >= 50000 or (index % 128 == 0 and not safe()):
                limits.append("type_partition_budget")
                break
            label = str(row.name)
            if len(types) < 30 and re.fullmatch(r"[A-Za-z0-9_. :<>-]{1,160}", label):
                types.append({"type": label, "bytes": int(row.size), "count": int(row.count)})
            domain = class_owner(label)
            if domain is not None:
                totals[domain] += int(row.size)
                counts[domain] += int(row.count)
    else:
        limits.append("type_partition_budget")
    del heap
    # Root results are separate from type attribution and not summed with it.
    # Prioritize large typed owners; at most eight expensive native queries.
    domains = sorted(roots, key=lambda name: (-totals[name], name))
    selected = domains[:MAX_HEAP_ROOT_DOMAINS]
    if len(domains) > len(selected) or not roots_complete:
        limits.append("root_scope_limited")
    dominated = {}
    for domain in selected:
        if not safe():
            limits.append("root_time_or_headroom_budget")
            break
        values = roots[domain]
        if values:
            dominated[domain] = int(hp.iso(*values).domisize)
    process_bytes = (baseline["rss_kib"] + baseline["process_swap_kib"]) * 1024
    typed_bytes = sum(totals.values())
    return {"method": "heapy_absolute_heap", "status": "partial" if limits else "complete",
            "limits": limits, "heap_bytes": heap_bytes, "objects": count,
            "process_bytes": process_bytes, "process_minus_heap_bytes": process_bytes-heap_bytes,
            "typed_integration_bytes": typed_bytes,
            "unattributed_heap_bytes": max(0, heap_bytes-typed_bytes),
            "integrations": [{"integration": name, "bytes": value, "count": counts[name]}
                             for name, value in totals.most_common(128)],
            "root_dominated_bytes": dominated, "root_domain_count": len(domains),
            "top_types": types, "elapsed_seconds": round(time.monotonic()-started, 3)}


def _atomic_json(path, value):
    raw = (json.dumps(value, separators=(",", ":"), allow_nan=False)+"\n").encode()
    if len(raw) > MAX_REPORT_BYTES:
        raise ValueError("profile metadata exceeds cap")
    temp = path.with_name("."+path.name+".tmp")
    fd = os.open(temp, os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        with os.fdopen(fd, "wb") as file:
            file.write(raw); file.flush(); os.fsync(file.fileno())
        os.replace(temp, path)
        fd = os.open(path.parent, os.O_RDONLY|getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        temp.unlink(missing_ok=True)


def _raw_directory(directory):
    path = directory / "memray"
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.is_symlink() or not path.is_dir():
        raise ValueError("unsafe recording directory")
    os.chmod(path, 0o700)
    return path


def _read_meta(path):
    if path.is_symlink() or not path.is_file() or not META_NAME.fullmatch(path.name):
        return None
    try:
        with path.open("rb") as f:
            raw = f.read(MAX_REPORT_BYTES+1)
        if len(raw) > MAX_REPORT_BYTES:
            return None
        data = json.loads(raw)
        if (not isinstance(data, dict) or data.get("raw_file") != path.with_suffix(".bin").name
                or data.get("engine") != "memray" or data.get("phase") not in
                {"recording","pending","analyzed","analysis_failed"}):
            return None
        return data
    except (OSError, ValueError):
        return None


def _prune_raw_temporaries(raw_dir):
    for path in raw_dir.glob(".capture-*.json.tmp"):
        if not path.is_symlink() and path.is_file() and META_NAME.fullmatch(path.name[1:-4]):
            path.unlink()


def prune_recordings(directory, reserve=0, preserve=None):
    """Retain rolling evidence, preferring interrupted and incident windows.

    Never follow or delete symlinks or unrelated files. Byte and count limits
    apply to closed recordings; the active mmap may overshoot between checks.
    """
    raw_dir = _raw_directory(directory)
    files = []
    for path in raw_dir.iterdir():
        if not RAW_NAME.fullmatch(path.name) or path.is_symlink() or not path.is_file():
            continue
        stat = path.stat()
        meta_path = path.with_suffix(".json")
        meta = _read_meta(meta_path)
        protected = bool(meta and (meta.get("interrupted") or meta.get("incident")))
        files.append((protected, stat.st_mtime, path, stat.st_size, meta))
    total, count = sum(x[3] for x in files), len(files)
    now = time.time()
    for _, modified, path, size, meta in sorted(files, key=lambda x:(x[0],x[1],x[2].name)):
        if path.name == preserve:
            continue
        hold = meta.get("oom_hold_until") if meta else None
        # Unconfirmed evidence receives only a bounded temporary hold, never
        # the permanent protection of a confirmed OOM archive.
        if type(hold) in (int, float) and now < hold <= now+86400 and size <= MAX_RAW_BYTES:
            continue
        if (modified < now-REPORT_RETENTION or size > MAX_RAW_BYTES or
                total+reserve > MAX_RAW_TOTAL or count+(1 if reserve else 0) > MAX_RAW_FILES):
            path.unlink()
            if meta is not None:
                path.with_suffix(".json").unlink(missing_ok=True)
            total -= size
            count -= 1
    if total+reserve > MAX_RAW_TOTAL or count+(1 if reserve else 0) > MAX_RAW_FILES:
        raise ValueError("recording retention budget exceeded")
    # Remove only exact, orphaned owned temporary/metadata names, never pending
    # metadata from a failed create until it has been recovered and reported.
    _prune_raw_temporaries(raw_dir)
    for path in raw_dir.glob("capture-*.json"):
        meta = _read_meta(path)
        if meta and meta["phase"] in {"analyzed","analysis_failed"} and not path.with_suffix(".bin").exists():
            path.unlink()
    return {"recording_count": count, "recording_bytes": total}


def _analyze_raw(raw, cancel):
    """Bounded separate-process decoding; never parse while memory is critical."""
    baseline = memory_headroom()
    if cancel.is_set() or not can_start(baseline):
        return None, "deferred"
    if raw.is_symlink() or not raw.is_file() or raw.stat().st_size > MAX_RAW_BYTES:
        return None, "invalid_recording"
    import memray
    env = os.environ.copy()
    # HA may install requirements under a separate deps directory.
    package_parent = str(Path(memray.__file__).resolve().parent.parent)
    env["PYTHONPATH"] = package_parent
    # Bound stderr on disk in the child with RLIMIT_FSIZE rather than
    # buffering arbitrarily many parser warnings in the Core process.
    with tempfile.TemporaryFile() as warnings, tempfile.TemporaryFile() as checkpoint:
        proc = subprocess.Popen([sys.executable, str(Path(__file__).with_name("memray_analysis.py")), str(raw),
                                 str(checkpoint.fileno())], stdout=subprocess.PIPE, stderr=warnings,
                                env=env, pass_fds=(checkpoint.fileno(),))

        def primary_or_failure(state):
            # A peak-aligned temporal replay can be stopped by the original
            # watchdog. Keep an already-completed primary decode in that case.
            try:
                checkpoint.seek(0)
                data = checkpoint.read(MAX_REPORT_BYTES + 1)
                if len(data) > MAX_REPORT_BYTES or not data:
                    return None, state
                primary = json.loads(data)
                if (not isinstance(primary, dict) or not primary.get("native_traces")
                        or not isinstance(primary.get("allocation"), dict)
                        or not isinstance(primary.get("peak"), dict)
                        or not isinstance(primary.get("memray_residency"), dict)):
                    return None, state
                primary["rss_peak_allocations"] = {"status": state}
                warnings.seek(0)
                return primary, "reader_warning" if warnings.read(1) else "complete"
            except (OSError, ValueError):
                return None, state

        deadline = time.monotonic()+ANALYSIS_SECONDS
        try:
            while True:
                try:
                    output, _ = proc.communicate(timeout=.10)
                    break
                except subprocess.TimeoutExpired:
                    unsafe = not can_continue(memory_headroom(), baseline)
                    if cancel.is_set() or unsafe or time.monotonic() >= deadline:
                        proc.kill(); proc.communicate()
                        return primary_or_failure("deferred" if cancel.is_set() or unsafe else "analysis_timeout")
                    if sys.platform.startswith("linux") and proc.poll() is None:
                        try:
                            rss = read_numbers(Path(f"/proc/{proc.pid}/status"), {"VmRSS"}).get("VmRSS")
                        except (OSError, ValueError):
                            rss = None
                        if rss is None and proc.poll() is None:
                            # Linux can remove VmRSS just before the exit
                            # becomes waitable. Prefer a completed result,
                            # but fail closed if the child is still present.
                            try:
                                output, _ = proc.communicate(timeout=.025)
                                break
                            except subprocess.TimeoutExpired:
                                proc.kill(); proc.communicate()
                                return primary_or_failure("analysis_rss_unavailable")
                        if rss is not None and rss > ANALYSIS_RSS_LIMIT_KIB and proc.poll() is None:
                            proc.kill(); proc.communicate()
                            return primary_or_failure("analysis_rss_budget")
            if proc.returncode or len(output)>MAX_REPORT_BYTES:
                LOG.warning("Memray analyzer failed: exit=%s, output_bytes=%d", proc.returncode, len(output))
                return primary_or_failure("analysis_failed")
            value = json.loads(output)
            if not isinstance(value, dict) or not value.get("native_traces"):
                return None, "analysis_failed"
            warnings.seek(0)
            return value, "reader_warning" if warnings.read(1) else "complete"
        except (OSError, ValueError):
            return primary_or_failure("analysis_failed")
        finally:
            if proc.poll() is None:
                proc.kill(); proc.communicate()


def _process_bytes(sample):
    return (sample["rss_kib"] + sample["process_swap_kib"]) * 1024


def _attribution_evidence(meta, analysis):
    """Compare process residency with peak *tracked* live allocation bytes.

    These are different measurements, not exact byte accounting. Even all
    tracked allocations being resident cannot explain growth above their peak.
    No integration is inferred from a telemetry discrepancy.
    """
    baseline, observed = meta.get("before"), meta.get("process_high_water")
    if baseline is None or observed is None:
        return None
    sample = observed["sample"]
    growth = max(0, _process_bytes(sample) - _process_bytes(baseline))
    tracked = analysis["peak"]["total_bytes"] if analysis else None
    deltas = {}
    for key in ("rss_kib", "process_swap_kib", "anonymous_kib", "file_kib", "shmem_kib"):
        if baseline.get(key) is not None and sample.get(key) is not None:
            deltas[key.removesuffix("_kib") + "_delta_bytes"] = (sample[key] - baseline[key]) * 1024
    return {"sampled_at": observed["sampled_at"], "process_growth_bytes": growth,
            "tracked_allocation_peak_bytes": tracked,
            "growth_above_tracked_peak_bytes": max(0, growth - tracked) if tracked is not None else None,
            **deltas}


def _finalize_meta(directory, path, meta, cancel, *, archived=False):
    """Write a bounded report and then advance the durable raw metadata."""
    raw = path.with_suffix(".bin")
    analysis, state = _analyze_raw(raw, cancel)
    interrupted = bool(meta.get("interrupted"))
    result = {**meta, "phase": "pending" if state == "deferred" else
              ("analyzed" if analysis is not None else "analysis_failed"),
              "status": "analysis_deferred" if state == "deferred" else
              ("partial_interrupted" if interrupted and analysis is not None else
               "partial_reader_warning" if state == "reader_warning" else
               "complete" if analysis is not None else state),
              "analysis_status": state, "analysis_version": ANALYSIS_VERSION, "trace_stopped": True,
              "allocation": analysis["allocation"] if analysis else None,
              "peak": analysis["peak"] if analysis else None,
              "native_traces": analysis["native_traces"] if analysis else None,
              "raw_bytes": raw.stat().st_size if raw.is_file() and not raw.is_symlink() else 0}
    if analysis and analysis.get("memray_residency") is not None:
        result["memray_residency"] = analysis["memray_residency"]
    if analysis and analysis.get("rss_peak_allocations") is not None:
        result["rss_peak_allocations"] = analysis["rss_peak_allocations"]
    if meta.get("before") and meta.get("after"):
        before, after = meta["before"], meta["after"]
        delta = ((after["rss_kib"]+after["process_swap_kib"])-(before["rss_kib"]+before["process_swap_kib"]))*1024
        result["rss_plus_swap_delta_bytes"] = delta
        if analysis is not None:
            result["recorded_retained_minus_process_delta_bytes"] = analysis["allocation"]["total_bytes"]-delta
    evidence = _attribution_evidence(meta, analysis)
    if evidence is not None:
        result["attribution_evidence"] = evidence
    report_name = meta.get("report_file")
    if not isinstance(report_name, str) or not REPORT_NAME.fullmatch(report_name):
        report_name = None
    result.pop("report_file", None)
    if "rss_peak_allocations" in result and len(json.dumps(result, separators=(",", ":"), allow_nan=False).encode()) > MAX_REPORT_BYTES - 128:
        result["rss_peak_allocations"] = {"status": "report_budget"}
    result = persist_report(result, directory, report_name, prune=not archived)
    meta.update(phase=result["phase"], analysis_status=state, analysis_version=ANALYSIS_VERSION, report_file=result["file"])
    _atomic_json(path, meta)
    return result


def recover_pending(directory, cancel, limit=1):
    """Recover recording markers from interrupted processes and deferred files."""
    if cancel.is_set() or not CAPTURE_LOCK.acquire(blocking=False):
        return []
    try:
        raw_dir = _raw_directory(directory)
        _prune_raw_temporaries(raw_dir)
        results = []
        for path in sorted(raw_dir.glob("capture-*.json"), reverse=True):
            if len(results) >= limit or cancel.is_set():
                break
            meta = _read_meta(path)
            if not meta:
                continue
            # Retry failed analysis once on an analyzer upgrade; do not
            # repeatedly consume resources retrying a permanent failure.
            retry_upgrade = (meta["phase"] == "analysis_failed"
                             and meta.get("analysis_version", meta.get("version")) != ANALYSIS_VERSION)
            if meta["phase"] not in {"recording","pending"} and not retry_upgrade:
                continue
            if meta["phase"] == "recording":
                raw = path.with_suffix(".bin")
                meta.update(phase="pending", interrupted=True, stop_reason="process_interrupted",
                            finished_at=raw.stat().st_mtime if not raw.is_symlink() and raw.is_file() else time.time())
                _atomic_json(path, meta)
            if not can_start(memory_headroom()):
                break
            results.append(_finalize_meta(directory, path, meta, cancel))
        prune_recordings(directory)
        return results
    finally:
        CAPTURE_LOCK.release()


def prune_reports(directory, now, preserve=None):
    """Enforce report age, count and byte limits; only remove owned files."""
    files = []
    for path in directory.glob("core-profile-*.json"):
        if REPORT_NAME.fullmatch(path.name) and not path.is_symlink() and path.is_file():
            stat = path.stat()
            files.append((path, stat.st_mtime, stat.st_size))
    files.sort(key=lambda item: (item[1], item[0].name))
    count = len(files)
    total = sum(size for _, _, size in files)
    removed = 0
    for path, modified, size in files:
        if path == preserve:
            continue
        if (modified < now - REPORT_RETENTION or count > MAX_PROFILES
                or total > MAX_PROFILE_TOTAL or size > MAX_REPORT_BYTES):
            path.unlink()
            count -= 1
            total -= size
            removed += 1
    if count > MAX_PROFILES or total > MAX_PROFILE_TOTAL:
        raise ValueError("profile retention limits could not be enforced")
    return {"report_count": count, "report_bytes": total, "removed_reports": removed}


def prune_orphan_temporaries(directory):
    """Remove abandoned report temporaries only while the runtime is idle."""
    removed = 0
    for path in directory.glob(".core-profile-*.json.tmp"):
        if (REPORT_TEMP_NAME.fullmatch(path.name) and not path.is_symlink()
                and path.is_file()):
            path.unlink()
            removed += 1
    return removed


def persist_report(result, directory, name=None, *, prune=True):
    directory.mkdir(parents=True, exist_ok=True)
    if name is None:
        name = "core-profile-" + str(time.time_ns()) + ".json"
    elif not REPORT_NAME.fullmatch(name):
        raise ValueError("invalid checkpoint report name")
    result["file"] = name
    payload = (json.dumps(result, separators=(",", ":"), allow_nan=False) + "\n").encode()
    if len(payload) > MAX_REPORT_BYTES:
        raise ValueError("profile report exceeds cap")
    temp = directory / ("." + name + ".tmp")
    dest = directory / name
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        with os.fdopen(fd, "wb") as file:
            file.write(payload)
            file.flush()
            os.fsync(file.fileno())
        os.replace(temp, dest)
        fd = os.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        temp.unlink(missing_ok=True)
    if prune:
        prune_reports(directory, time.time(), preserve=dest)
    return result

def capture_profile(seconds, include_census, directory: Path, cancel: threading.Event,
                    root_provider=None, on_checkpoint=None, automatic=False,
                    incident=None, session_id=None):
    """Record real native and Python allocation paths before/through growth.

    No automated heap traversal. Only one process-wide tracker owned at a time.
    Raw recordings and start metadata are persisted before a possible OOM.
    """
    if type(seconds) is not int or not 5 <= seconds <= 60 or type(include_census) is not bool:
        return {"status": "invalid_duration"}
    if cancel.is_set():
        return {"status": "cancelled"}
    if not CAPTURE_LOCK.acquire(blocking=False):
        return {"status": "busy"}
    try:
        if tracemalloc.is_tracing():
            return {"status": "skipped_existing_tracer"}
        before = memory_headroom()
        if not can_start(before):
            return {"status": "skipped_headroom", "before": before}
        census = heap_census(root_provider, before, cancel) if include_census and not automatic else None
        checkpoint = None
        if census is not None:
            checkpoint = persist_report({"version": PROFILE_VERSION, "engine": "memray", "pid": os.getpid(),
                                         "status": "census_checkpoint", "census": census,
                                         "allocation": None, "trace_stopped": True, "before": before}, directory)
        before = memory_headroom()
        if cancel.is_set() or not can_start(before):
            result = {"version": PROFILE_VERSION, "engine": "memray", "pid": os.getpid(),
                      "status": "cancelled" if cancel.is_set() else "skipped_headroom_after_census",
                      "census": census, "allocation": None, "trace_stopped": True, "before": before}
            return persist_report(result, directory, checkpoint["file"]) if checkpoint is not None else result
        import memray
        raw_dir = _raw_directory(directory)
        prune_recordings(directory, reserve=MAX_RAW_BYTES)
        if shutil.disk_usage(raw_dir).free < MAX_RAW_BYTES + 64*MIB:
            result = {"status": "insufficient_disk", "before": before, "census": census,
                      "engine": "memray", "trace_stopped": True, "allocation": None}
            return persist_report(result, directory, checkpoint["file"]) if checkpoint is not None else result
        raw = raw_dir / ("capture-"+str(time.time_ns())+".bin")
        meta_path = raw.with_suffix(".json")
        meta = {"version": PROFILE_VERSION, "engine": "memray", "phase": "recording",
                "raw_file": raw.name, "pid": os.getpid(), "started_at": time.time(),
                "requested_seconds": seconds, "before": before, "census": census,
                "automatic": automatic, "interrupted": False, "incident": False,
                "trace_python_allocators": False}
        if session_id is not None:
            meta["session_id"] = session_id
        if checkpoint is not None:
            meta["report_file"] = checkpoint["file"]
        _atomic_json(meta_path, meta)
        started = time.monotonic()
        reason = "duration"
        pressure_extended = False
        process_high_water = {"sampled_at": meta["started_at"], "sample": before}
        try:
            with memray.Tracker(destination=memray.FileDestination(raw, compress_on_exit=False),
                                native_traces=True, trace_python_allocators=False,
                                file_format=memray.FileFormat.ALL_ALLOCATIONS,
                                memory_interval_ms=100):
                os.chmod(raw, 0o600)
                meta["recording_started_at"] = time.time()
                _atomic_json(meta_path, meta)
                fd = os.open(raw_dir, os.O_RDONLY|getattr(os, "O_DIRECTORY", 0))
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
                if on_checkpoint is not None:
                    on_checkpoint({"raw_file": raw.name, "started_at": meta["recording_started_at"]})
                while True:
                    if cancel.is_set():
                        reason = "cancelled"
                        break
                    current = memory_headroom()
                    sampled_at = time.time()
                    if _process_bytes(current) > _process_bytes(process_high_water["sample"]):
                        process_high_water = {"sampled_at": sampled_at, "sample": current}
                    guards = continuation_failures(current, before)
                    if guards:
                        reason = "headroom"
                        meta["headroom_stop"] = {"sampled_at": sampled_at, "sample": current, "guards": guards}
                        break
                    if raw.stat().st_size >= RAW_STOP_BYTES:
                        reason = "file_budget"
                        break
                    elapsed = time.monotonic() - started
                    if elapsed >= seconds:
                        # Keep an already-open tracker through the admission gap.
                        # Do not open a new tracker at this pressure or reset any
                        # of the original capture's memory, time, or file guards.
                        if not automatic or can_start(current):
                            break
                        if elapsed >= seconds + PRESSURE_EXTENSION_SECONDS:
                            reason = "pressure_extension_limit"
                            break
                        pressure_extended = True
                    cancel.wait(.25)
        except (RuntimeError, OSError, ValueError, MemoryError) as exc:
            # Do not discard a file if tracking started before an exception.
            reason = "capture_error"
            meta["capture_error_type"] = type(exc).__name__
        after = memory_headroom()
        meta.update(phase="pending", finished_at=time.time(), after=after,
                    elapsed_seconds=round(time.monotonic()-started,3), stop_reason=reason,
                    process_high_water=process_high_water, pressure_extended=pressure_extended,
                    incident=bool(pressure_extended or reason=="headroom" or (incident and incident())), interrupted=reason=="capture_error")
        if raw.is_file() and not raw.is_symlink():
            with raw.open("rb") as file:
                os.fsync(file.fileno())
        _atomic_json(meta_path, meta)
        result = _finalize_meta(directory, meta_path, meta, cancel)
        prune_recordings(directory, preserve=raw.name)
        return result
    finally:
        CAPTURE_LOCK.release()
