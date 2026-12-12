"""Parse a closed or interrupted standard Memray file in a disposable process."""
from __future__ import annotations

from collections import Counter
import json
import os
from pathlib import Path
import re
import sys

RSS_PEAK_MIN_GROWTH = 64 * 1024 * 1024
MAX_ALIGNED_SUMMARY_BYTES = 8192


def integration_owner(filename):
    normalized = filename.replace("\\", "/")
    for marker, prefix in (("/homeassistant/components/", ""), ("/custom_components/", "custom:")):
        if marker in normalized:
            name = normalized.split(marker, 1)[1].split("/", 1)[0]
            if re.fullmatch(r"[a-z][a-z0-9_]{0,63}", name):
                return prefix + name
    return None


def python_site(stack):
    """Retain a bounded non-integration call site without claiming ownership."""
    for function, filename, line in stack:
        parts = filename.replace("\\", "/").split("/")
        base = parts[-1]
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", base):
            continue
        if not re.fullmatch(r"[A-Za-z0-9_.<> -]{1,100}", function):
            continue
        module = None
        for parent in ("site-packages", "dist-packages", "homeassistant"):
            if parent in parts[:-1]:
                index = len(parts) - 1 - parts[::-1].index(parent)
                module = parts[index + 1].removesuffix(".py")
                if parent == "homeassistant":
                    module = "homeassistant." + module
                break
        if module is None:
            module = base.removesuffix(".py")
        if re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", module):
            return module, base, function, line
    return None


def summarize_records(records, quantities=None, *, integration_limit=128,
                      site_limit=30, native_limit=15, python_limit=8):
    totals = Counter()
    counts = Counter()
    sites = Counter()
    native_sites = Counter()
    python_sites = Counter()
    for record in records:
        size, count = quantities(record) if quantities else (record.size, record.n_allocations)
        if not size:
            continue
        owner, site = "unattributed", None
        stack = ()
        try:
            stack = record.stack_trace()
            for _, filename, line in stack:
                candidate = integration_owner(filename)
                if candidate is not None:
                    owner = candidate
                    base = filename.replace("\\", "/").rsplit("/", 1)[-1]
                    if re.fullmatch(r"[a-zA-Z0-9_.-]{1,100}", base):
                        site = (owner, base, line)
                    break
        except (NotImplementedError, RuntimeError):
            pass
        if owner == "unattributed":
            key = python_site(stack)
            if key is not None and (key in python_sites or len(python_sites) < 4096):
                python_sites[key] += size
            # Native-only threads have no integration Python call path. Keep
            # library evidence separately, never guess an integration owner.
            try:
                symbol_only = None
                for function, filename, _ in record.native_stack_trace(max_stacks=8):
                    base = filename.replace("\\", "/").rsplit("/", 1)[-1]
                    if function == "<unknown>" or not re.fullmatch(r"[A-Za-z0-9_ :<>~.*(),&-]{1,160}", function):
                        continue
                    if re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", base):
                        key = (base, function)
                        if key in native_sites or len(native_sites) < 4096:
                            native_sites[key] += size
                        break
                    if symbol_only is None:
                        symbol_only = ("unknown", function)
                else:
                    if symbol_only is not None and (symbol_only in native_sites or len(native_sites) < 4096):
                        native_sites[symbol_only] += size
            except (NotImplementedError, RuntimeError, ValueError):
                pass
        totals[owner] += size
        counts[owner] += count
        if site is not None and (site in sites or len(sites) < 4096):
            sites[site] += size
    total = sum(totals.values())
    ranked = sorted(((name, size) for name, size in totals.items() if name != "unattributed"),
                    key=lambda pair: (-pair[1], pair[0]))
    return {"method": "memray_native_allocation_call_path",
            "total_bytes": total, "attributed_bytes": total-totals["unattributed"],
            "unattributed_bytes": totals["unattributed"], "total_blocks": sum(counts.values()),
            "integrations": [{"integration": name, "bytes": size, "count": counts[name]}
                             for name, size in ranked[:integration_limit]],
            "integration_count": len(ranked), "omitted_integration_bytes": sum(size for _, size in ranked[integration_limit:]),
            "unattributed_native_sites": [{"library": library, "function": function, "bytes": size}
                                          for (library, function), size in native_sites.most_common(native_limit)],
            "unattributed_python_sites": [{"module": module, "file": file, "function": function,
                                           "line": line, "bytes": size}
                                          for (module, file, function, line), size in python_sites.most_common(python_limit)],
            "top_sites": [{"integration": domain, "file": file, "line": line, "bytes": size}
                          for (domain, file, line), size in sites.most_common(site_limit)]}


def summarize_residency(snapshots):
    """Keep only aligned samples, not the full series or new live probes."""
    first = peak = None
    count = 0
    for sample in snapshots:
        count += 1
        if first is None:
            first = sample
        if peak is None or sample.rss > peak.rss:
            peak = sample
    if peak is None:
        return None

    def fields(sample):
        return {"timestamp_ms": sample.time, "rss_bytes": sample.rss,
                "tracked_heap_bytes": sample.heap}

    return {"sample_count": count, "first": fields(first), "at_rss_peak": fields(peak)}


def summarize_rss_peak(reader, snapshots):
    """Rank tracked allocations at the *same* observed RSS snapshot.

    Do not treat live allocation bytes as resident bytes or assign untracked
    RSS growth to the largest tracked allocation. Temporal indices describe
    allocation lifetime, not the residency of individual pages.
    """
    if not snapshots:
        return {"status": "no_snapshots"}
    index = max(range(len(snapshots)), key=lambda i: snapshots[i].rss)
    peak = snapshots[index]
    growth = max(0, peak.rss - snapshots[0].rss)
    if growth < RSS_PEAK_MIN_GROWTH:
        return {"status": "below_growth_threshold", "rss_growth_bytes": growth}

    def quantities(record):
        size = count = 0
        for interval in record.intervals:
            if (interval.allocated_before_snapshot <= index and
                    (interval.deallocated_before_snapshot is None or interval.deallocated_before_snapshot > index)):
                size += interval.n_bytes
                count += interval.n_allocations
        return size, count

    summary = summarize_records(reader.get_temporal_allocation_records(), quantities,
                                integration_limit=16, site_limit=8, native_limit=8, python_limit=8)
    if summary["total_bytes"] != peak.heap:
        return {"status": "inconsistent_snapshot", "tracked_heap_bytes": peak.heap,
                "decoded_bytes": summary["total_bytes"], "timestamp_ms": peak.time}
    untracked_growth = max(0, growth - peak.heap)
    result = {**summary, "status": "complete", "timestamp_ms": peak.time,
              "rss_growth_bytes": growth,
              "rss_growth_above_tracked_bytes": untracked_growth,
              # Complete means that the temporal allocation total reconciles
              # with the recorded heap, not that the cause has been proven.
              "attribution_status": ("unresolved_residency" if untracked_growth
                                     else "tracked_allocation_context")}
    if len(json.dumps(result, separators=(",", ":"), allow_nan=False).encode()) > MAX_ALIGNED_SUMMARY_BYTES:
        return {"status": "summary_budget", "tracked_heap_bytes": peak.heap, "timestamp_ms": peak.time}
    return result


def analyze(path: Path, checkpoint=None):
    import memray
    with memray.FileReader(path) as reader:
        snapshots = tuple(reader.get_memory_snapshots())
        result = {"allocation": summarize_records(reader.get_leaked_allocation_records()),
                  "peak": summarize_records(reader.get_high_watermark_allocation_records()),
                  "native_traces": reader.metadata.has_native_traces,
                  "memray_residency": summarize_residency(snapshots)}
        # A temporal replay is potentially expensive. Only perform it for a
        # meaningful RSS rise, with the primary decode checkpointed first.
        residency = result["memray_residency"]
        if residency and residency["at_rss_peak"]["rss_bytes"] - residency["first"]["rss_bytes"] >= RSS_PEAK_MIN_GROWTH:
            if checkpoint is not None:
                checkpoint(result)
        try:
            result["rss_peak_allocations"] = summarize_rss_peak(reader, snapshots)
        except (RuntimeError, ValueError, OSError, MemoryError):
            result["rss_peak_allocations"] = {"status": "temporal_analysis_failed"}
        return result


def configure_limits():
    # Never import Home Assistant or analyze unbounded files in Core. Limit
    # this child independently of the cooperative parent RSS/headroom guard.
    import resource
    resource.setrlimit(resource.RLIMIT_CPU, (10, 12))
    resource.setrlimit(resource.RLIMIT_FSIZE, (1024 * 1024, 1024 * 1024))
    if sys.platform.startswith("linux"):
        # Python 3.14 can reserve substantial virtual memory without using
        # resident RAM. Production starts with ~1 GiB VMS and ~12 MiB RSS.
        # Capping the *entire* address space at 512 MiB prevents imports.
        # Permit at most 512 MiB of additional mappings, with a 2 GiB
        # startup ceiling; the parent independently checks actual RSS.
        mib = 1024 * 1024
        with Path("/proc/self/status").open(encoding="ascii") as status:
            baseline = next((int(line.split()[1])*1024 for line in status if line.startswith("VmSize:")), None)
        if baseline is None or not 0 < baseline <= 2048*mib:
            raise RuntimeError("analyzer startup address space outside supported budget")
        limit = baseline + 512*mib
        _, hard = resource.getrlimit(resource.RLIMIT_AS)
        if hard != resource.RLIM_INFINITY:
            limit = min(limit, hard)
        if limit <= baseline:
            raise RuntimeError("insufficient analyzer address-space allowance")
        resource.setrlimit(resource.RLIMIT_AS, (limit, limit))


if __name__ == "__main__":
    configure_limits()

    def checkpoint(value):
        if len(sys.argv) > 2:
            with os.fdopen(int(sys.argv[2]), "wb") as output:
                output.write(json.dumps(value, separators=(",", ":"), allow_nan=False).encode())
                output.flush()

    print(json.dumps(analyze(Path(sys.argv[1]), checkpoint), separators=(",", ":"), allow_nan=False))
