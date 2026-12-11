"""Parse a closed or interrupted standard Memray file in a disposable process."""
from __future__ import annotations

from collections import Counter
import json
from pathlib import Path
import re
import sys


def integration_owner(filename):
    normalized = filename.replace("\\", "/")
    for marker, prefix in (("/homeassistant/components/", ""), ("/custom_components/", "custom:")):
        if marker in normalized:
            name = normalized.split(marker, 1)[1].split("/", 1)[0]
            if re.fullmatch(r"[a-z][a-z0-9_]{0,63}", name):
                return prefix + name
    return None


def summarize_records(records):
    totals = Counter()
    counts = Counter()
    sites = Counter()
    native_sites = Counter()
    for record in records:
        owner, site = "unattributed", None
        try:
            for _, filename, line in record.stack_trace():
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
            # Native-only threads have no integration Python call path. Keep
            # library evidence separately, never guess an integration owner.
            try:
                for function, filename, _ in record.native_stack_trace(max_stacks=8):
                    base = filename.replace("\\", "/").rsplit("/", 1)[-1]
                    if re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", base) and re.fullmatch(r"[A-Za-z0-9_ :<>~.*(),&-]{1,160}", function):
                        key = (base, function)
                        if key in native_sites or len(native_sites) < 4096:
                            native_sites[key] += record.size
                        break
            except (NotImplementedError, RuntimeError, ValueError):
                pass
        totals[owner] += record.size
        counts[owner] += record.n_allocations
        if site is not None and (site in sites or len(sites) < 4096):
            sites[site] += record.size
    total = sum(totals.values())
    ranked = sorted(((name, size) for name, size in totals.items() if name != "unattributed"),
                    key=lambda pair: (-pair[1], pair[0]))
    return {"method": "memray_native_allocation_call_path",
            "total_bytes": total, "attributed_bytes": total-totals["unattributed"],
            "unattributed_bytes": totals["unattributed"], "total_blocks": sum(counts.values()),
            "integrations": [{"integration": name, "bytes": size, "count": counts[name]}
                             for name, size in ranked[:128]],
            "integration_count": len(ranked), "omitted_integration_bytes": sum(size for _, size in ranked[128:]),
            "unattributed_native_sites": [{"library": library, "function": function, "bytes": size}
                                          for (library, function), size in native_sites.most_common(15)],
            "top_sites": [{"integration": domain, "file": file, "line": line, "bytes": size}
                          for (domain, file, line), size in sites.most_common(30)]}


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


def analyze(path: Path):
    import memray
    with memray.FileReader(path) as reader:
        return {"allocation": summarize_records(reader.get_leaked_allocation_records()),
                "peak": summarize_records(reader.get_high_watermark_allocation_records()),
                "native_traces": reader.metadata.has_native_traces,
                "memray_residency": summarize_residency(reader.get_memory_snapshots())}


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
    print(json.dumps(analyze(Path(sys.argv[1])), separators=(",", ":"), allow_nan=False))
