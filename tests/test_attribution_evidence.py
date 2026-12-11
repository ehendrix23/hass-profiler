"""Compare tracked allocations with real process residency in Linux."""
import mmap
import sys
import tempfile
import threading
import time
from pathlib import Path
from unittest.mock import patch

import pytest

from custom_components.hass_profiler import profiler
from custom_components.hass_profiler.telemetry import memory_headroom

MIB = 1024 * 1024
SIZE = 128 * MIB
MEASURE = memory_headroom


def safe_lab_sample():
    # Preserve measured process RSS, swap and the production growth cap.
    # This test container has no swap; only stub host admission inputs.
    return {**MEASURE(), "available_kib": 3 * 1024 * 1024, "swap_free_kib": 1024 * 1024}


def test_missing_analysis_is_not_zero_tracked_allocations():
    start = dict(rss_kib=100, process_swap_kib=10, anonymous_kib=60, file_kib=30)
    row = profiler._attribution_evidence(
        dict(before=start, process_high_water={"sampled_at": 123, "sample": {**start, "rss_kib": 250}}),
        None,
    )
    assert row["process_growth_bytes"] == 150 * 1024
    assert row["tracked_allocation_peak_bytes"] is None
    assert row["growth_above_tracked_peak_bytes"] is None


def test_pressure_stop_evidence_survives_fast_recovery_and_deferred_analysis(tmp_path):
    import json

    baseline = {"available_kib": 2500 * 1024, "swap_free_kib": 900 * 1024,
                "rss_kib": 100 * 1024, "process_swap_kib": 0}
    stop = {**baseline, "available_kib": 1100 * 1024, "rss_kib": 340 * 1024}
    with patch.object(profiler, "memory_headroom", side_effect=[baseline, baseline, stop, baseline]), \
         patch.object(profiler, "_analyze_raw", return_value=(None, "deferred")):
        deferred = profiler.capture_profile(5, False, tmp_path, threading.Event(), automatic=True)
    assert deferred["status"] == "analysis_deferred"
    assert deferred["stop_reason"] == "headroom"
    assert deferred["after"] == baseline
    trigger = deferred["headroom_stop"]
    assert trigger["sample"] == stop
    assert trigger["guards"] == ["available", "rss_growth"]
    assert deferred["recording_started_at"] <= trigger["sampled_at"] <= deferred["finished_at"]

    # Recover from disk, without copying fields from the original result.
    analysis = {"allocation": {"total_bytes": 0}, "peak": {"total_bytes": 0}, "native_traces": True}
    with patch.object(profiler, "memory_headroom", return_value=baseline), \
         patch.object(profiler, "_analyze_raw", return_value=(analysis, "complete")):
        recovered, = profiler.recover_pending(tmp_path, threading.Event())
    assert recovered["status"] == "complete"
    assert recovered["headroom_stop"] == trigger
    assert json.loads((tmp_path / recovered["file"]).read_text())["headroom_stop"] == trigger


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="requires Linux process RSS")
@pytest.mark.parametrize("preexisting", [False, True])
def test_memory_peak_accounts_for_new_allocation_but_not_old_pages(preexisting):
    space = {"SIZE": SIZE, "PAGE": mmap.PAGESIZE}
    exec(compile("""
def allocate():
    return bytearray(SIZE)
def touch(buffer):
    for offset in range(0, len(buffer), PAGE):
        buffer[offset] = 1
""", "/tmp/custom_components/attribution_replay/fixture.py", "exec"), space)
    mapping = (mmap.mmap(-1, SIZE, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS)
               if preexisting else None)
    started = threading.Event()
    cancel = threading.Event()
    results = []
    with tempfile.TemporaryDirectory() as folder, patch.object(profiler, "memory_headroom", safe_lab_sample):
        thread = threading.Thread(target=lambda: results.append(profiler.capture_profile(
            5, False, Path(folder), cancel, on_checkpoint=lambda _: started.set(), automatic=True)))
        thread.start()
        buf = None
        try:
            assert started.wait(3)
            buf = mapping if preexisting else space["allocate"]()
            space["touch"](buf)
            time.sleep(.6)
            if mapping is not None:
                mapping.close()
            buf = None
            # The process peak has already unwound before the report is written.
            thread.join(12)
            assert not thread.is_alive()
            result = results[0]
            assert result["status"] in {"complete", "partial_reader_warning"}, result
            evidence = result["attribution_evidence"]
            assert evidence["process_growth_bytes"] >= 120 * MIB
            assert evidence["anonymous_delta_bytes"] >= 120 * MIB
            assert result["rss_plus_swap_delta_bytes"] < 32 * MIB
            assert evidence["tracked_allocation_peak_bytes"] == result["peak"]["total_bytes"]
            residency = result["memray_residency"]
            assert residency["sample_count"] > 3
            aligned = residency["at_rss_peak"]
            assert result["recording_started_at"] - 1 <= aligned["timestamp_ms"] / 1000 <= result["finished_at"]
            assert aligned["rss_bytes"] >= 120 * MIB
            if preexisting:
                assert aligned["tracked_heap_bytes"] < 16 * MIB
            else:
                assert aligned["tracked_heap_bytes"] >= SIZE
            ranking = result["peak"]["integrations"]
            if preexisting:
                assert evidence["growth_above_tracked_peak_bytes"] >= 110 * MIB
                assert not any(x["integration"] == "custom:attribution_replay" for x in ranking)
            else:
                assert next(x["bytes"] for x in ranking
                            if x["integration"] == "custom:attribution_replay") >= SIZE
                assert evidence["growth_above_tracked_peak_bytes"] < 16 * MIB
        finally:
            cancel.set()
            thread.join(12)
            if mapping is not None and not mapping.closed:
                mapping.close()


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="requires Linux watchdog")
@pytest.mark.parametrize("observed,expected", [
    ({}, "analysis_rss_unavailable"),
    ({"VmRSS": profiler.ANALYSIS_RSS_LIMIT_KIB + 1}, "analysis_rss_budget"),
])
def test_watchdog_distinguishes_missing_from_over_budget(tmp_path, observed, expected):
    from subprocess import TimeoutExpired
    from unittest.mock import Mock

    raw = tmp_path / "raw.bin"
    raw.write_bytes(b"watchdog fixture")
    child = Mock()
    child.poll.side_effect = [None, None, -9]
    child.communicate.side_effect = [TimeoutExpired("analyzer", .1)] + (
        [] if observed else [TimeoutExpired("analyzer", .025)]
    ) + [(b"", b"")]
    with patch.object(profiler.subprocess, "Popen", return_value=child), \
         patch.object(profiler, "memory_headroom", side_effect=safe_lab_sample), \
         patch.object(profiler, "read_numbers", return_value=observed):
        assert profiler._analyze_raw(raw, threading.Event()) == (None, expected)
    child.kill.assert_called_once()


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="requires Linux watchdog")
def test_rss_disappears_just_before_successful_exit(tmp_path):
    from subprocess import TimeoutExpired
    from unittest.mock import Mock

    raw = tmp_path / "raw.bin"
    raw.write_bytes(b"watchdog fixture")
    child = Mock(returncode=0)
    child.poll.side_effect = [None, None, 0]
    child.communicate.side_effect = [
        TimeoutExpired("analyzer", .1), (b'{"native_traces":true}', b""),
    ]
    with patch.object(profiler.subprocess, "Popen", return_value=child), \
         patch.object(profiler, "memory_headroom", side_effect=safe_lab_sample), \
         patch.object(profiler, "read_numbers", return_value={}):
        assert profiler._analyze_raw(raw, threading.Event()) == ({"native_traces": True}, "complete")
    child.kill.assert_not_called()
