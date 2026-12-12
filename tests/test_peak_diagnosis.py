"""End-to-end allocation evidence from the actual pinned Memray engine."""
import json
import ctypes
import mmap
import subprocess
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from custom_components.hass_profiler import profiler
from custom_components.hass_profiler import memray_analysis
from custom_components.hass_profiler.detector import Sample
from custom_components.hass_profiler.runtime import Runtime, Settings
from custom_components.hass_profiler.telemetry import memory_headroom


MIB = 1024 * 1024


def allocator(path, body):
    namespace = {"mmap": mmap, "MIB": MIB}
    exec(compile(body, path, "exec"), namespace)
    return namespace["allocate"]


def lab_headroom():
    # Real process memory and growth guards; the disposable lab has no swap.
    return {**memory_headroom(), "available_kib": 3000 * 1024,
            "swap_free_kib": 1000 * 1024}


@unittest.skipUnless(sys.platform.startswith("linux"), "real Linux RSS required")
class PeakDiagnosisTests(unittest.TestCase):
    def capture(self, workload):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            started = threading.Event()
            cancel = threading.Event()
            result = []
            errors = []

            def run():
                try:
                    result.append(profiler.capture_profile(
                        5, False, directory, cancel,
                        on_checkpoint=lambda _: started.set(), automatic=True))
                except Exception as exc:
                    errors.append(exc)

            with patch.object(profiler, "memory_headroom", side_effect=lab_headroom):
                worker = threading.Thread(target=run)
                worker.start()
                try:
                    self.assertTrue(started.wait(5))
                    workload()
                    worker.join(20)
                    self.assertFalse(worker.is_alive())
                    self.assertEqual(errors, [])
                    self.assertEqual(len(result), 1)
                    self.assertEqual(result[0]["status"], "complete", result)
                    report = json.loads((directory / result[0]["file"]).read_text())
                    self.assertEqual(report, result[0])
                    self.assertTrue((directory / "memray" / report["raw_file"]).is_file())
                    return report
                finally:
                    cancel.set()
                    worker.join(20)

    def test_resident_peak_has_its_own_allocation_ranking(self):
        reserve = allocator("/tmp/custom_components/virtual_owner/fixture.py",
                            "def allocate():\n return mmap.mmap(-1, 160*MIB)")
        allocate = allocator("/tmp/custom_components/resident_owner/fixture.py",
                             "def allocate():\n b = bytearray(96*MIB)\n"
                             " for i in range(0, len(b), mmap.PAGESIZE): b[i] = 1\n return b")

        def workload():
            with reserve():
                time.sleep(.35)
            time.sleep(.25)
            value = allocate()
            time.sleep(.55)
            del value
            time.sleep(.25)

        report = self.capture(workload)
        self.assertEqual(report["peak"]["integrations"][0]["integration"], "custom:virtual_owner")
        self.assertLess(report["rss_plus_swap_delta_bytes"], 32*MIB)
        aligned = report["rss_peak_allocations"]
        self.assertEqual(aligned["status"], "complete")
        self.assertEqual(aligned["total_bytes"], report["memray_residency"]["at_rss_peak"]["tracked_heap_bytes"])
        self.assertEqual(aligned["integrations"][0]["integration"], "custom:resident_owner")
        self.assertGreaterEqual(aligned["integrations"][0]["bytes"], 96*MIB)
        self.assertNotIn("custom:virtual_owner", [row["integration"] for row in aligned["integrations"]])

    def test_unassigned_library_allocations_keep_python_call_site(self):
        allocate = allocator("/tmp/site-packages/native_worker/fixture.py",
                             "def allocate():\n b = bytearray(96*MIB)\n"
                             " for i in range(0, len(b), mmap.PAGESIZE): b[i] = 1\n return b")

        def workload():
            value = allocate()
            time.sleep(.5)
            del value

        report = self.capture(workload)
        self.assertGreaterEqual(report["peak"]["unattributed_bytes"], 96*MIB)
        site = next(row for row in report["peak"]["unattributed_python_sites"]
                    if row["module"] == "native_worker" and row["function"] == "allocate")
        self.assertGreaterEqual(site["bytes"], 96*MIB)
        self.assertNotIn("custom:native_worker", [row["integration"] for row in report["peak"]["integrations"]])

    def test_old_resident_pages_are_not_assigned_to_unrelated_allocation(self):
        previous = mmap.mmap(-1, 96*MIB, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS)
        unrelated = allocator("/tmp/custom_components/unrelated/fixture.py",
                              "def allocate():\n return bytearray(2*MIB)")
        try:
            def workload():
                value = unrelated()
                for i in range(0, len(previous), mmap.PAGESIZE):
                    previous[i] = 1
                time.sleep(.6)
                del value
                previous.close()

            report = self.capture(workload)
            aligned = report["rss_peak_allocations"]
            self.assertEqual(aligned["status"], "complete")
            self.assertLess(aligned["total_bytes"], 16*MIB)
            self.assertEqual(aligned["attribution_status"], "unresolved_residency")
            self.assertGreaterEqual(aligned["rss_growth_above_tracked_bytes"], 80*MIB)
            self.assertLess(sum(row["bytes"] for row in aligned["integrations"]), 16*MIB)
        finally:
            if not previous.closed:
                previous.close()

    def test_incident_retains_rss_peak_ranking_after_report_rotation(self):
        allocate = allocator("/tmp/custom_components/journal_owner/fixture.py",
                             "def allocate():\n b = bytearray(96*MIB)\n"
                             " for i in range(0, len(b), mmap.PAGESIZE): b[i] = 1\n return b")

        def sample():
            metrics = lab_headroom()
            rss = metrics["rss_kib"] / 1024
            return Sample(time.time(), rss, available=3000, swap=0,
                          swap_free=1000, process_rss=rss, process_swap=0)

        with tempfile.TemporaryDirectory() as tmp, \
             patch.object(profiler, "memory_headroom", side_effect=lab_headroom), \
             patch("custom_components.hass_profiler.runtime.AUTO_SECONDS", 5):
            directory = Path(tmp)
            runtime = Runtime(directory, Settings(rapid_mib=20))
            try:
                initial = sample()
                future = runtime.observe(initial, initial.ts)
                self.assertIsNotNone(future)
                deadline = time.monotonic() + 5
                while not runtime.status()["profile_last"].get("raw_file"):
                    self.assertLess(time.monotonic(), deadline)
                    time.sleep(.02)
                value = allocate()
                time.sleep(.5)
                peak = sample()
                self.assertGreater(peak.core - initial.core, 80)
                runtime.observe(peak, peak.ts)
                del value
                result = future.result(timeout=25)
                self.assertTrue(result["incident"])
                expected = result["rss_peak_allocations"]
                self.assertEqual(expected["status"], "complete")
                self.assertEqual(expected["integrations"][0]["integration"], "custom:journal_owner")
            finally:
                runtime.stop()
            profiler.prune_reports(directory, time.time() + profiler.REPORT_RETENTION + 1)
            self.assertFalse((directory / result["file"]).exists())
            rows = [json.loads(line) for p in directory.glob("incident-*.jsonl")
                    for line in p.read_text().splitlines()]
            saved, = [row for row in rows if row["type"] == "profile_result" and row["file"] == result["file"]]
            self.assertEqual(saved["rss_peak_allocations"]["integrations"], expected["integrations"][:3])
            self.assertEqual(saved["rss_peak_allocations"]["total_bytes"], expected["total_bytes"])
            self.assertEqual(saved["rss_peak_allocations"]["timestamp_ms"], expected["timestamp_ms"])

    def test_address_reused_in_recording_gap_is_not_owned_by_prior_allocator(self):
        import memray

        reserve = allocator("/tmp/custom_components/old_owner/fixture.py",
                            "def allocate():\n return mmap.mmap(-1, 96*MIB, flags=mmap.MAP_PRIVATE|mmap.MAP_ANONYMOUS)")
        libc = ctypes.CDLL(None, use_errno=True)
        libc.mmap.restype = ctypes.c_void_p
        libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int,
                              ctypes.c_int, ctypes.c_int, ctypes.c_long]
        libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        with tempfile.TemporaryDirectory() as tmp:
            origin = Path(tmp) / "origin.bin"
            with memray.Tracker(origin, native_traces=True):
                mapping = reserve()
                address = ctypes.addressof(ctypes.c_char.from_buffer(mapping))
            with memray.FileReader(origin) as reader:
                origins = [record.stack_trace() for record in reader.get_allocation_records()
                           if record.allocator == memray.AllocatorType.MMAP and
                           record.address == address and record.size == 96*MIB]
            self.assertTrue(any("old_owner" in frame[1] for stack in origins for frame in stack))
            mapping.close()
            # MAP_FIXED_NOREPLACE never replaces an existing mapping. The old
            # owner has been freed in an unobserved gap; reuse its exact address.
            replacement = libc.mmap(address, 96*MIB, 3, 0x22 | 0x100000, -1, 0)
            self.assertEqual(replacement, address)
            try:
                def workload():
                    ctypes.memset(replacement, 1, 96*MIB)
                    time.sleep(.6)

                report = self.capture(workload)
                aligned = report["rss_peak_allocations"]
                self.assertEqual(aligned["status"], "complete")
                self.assertGreaterEqual(aligned["rss_growth_above_tracked_bytes"], 80*MIB)
                self.assertEqual(aligned["attribution_status"], "unresolved_residency")
                self.assertNotIn("custom:old_owner", [row["integration"] for row in aligned["integrations"]])
            finally:
                self.assertEqual(libc.munmap(replacement, 96*MIB), 0)

    def test_optional_temporal_timeout_preserves_real_primary_decode(self):
        import memray

        allocate = allocator("/tmp/custom_components/timeout_owner/fixture.py",
                             "def allocate():\n b = bytearray(96*MIB)\n"
                             " for i in range(0, len(b), mmap.PAGESIZE): b[i] = 1\n return b")
        with tempfile.TemporaryDirectory() as tmp:
            raw = Path(tmp) / "capture-1.bin"
            with memray.Tracker(destination=memray.FileDestination(raw, compress_on_exit=False),
                                native_traces=True, memory_interval_ms=100):
                time.sleep(.15)
                value = allocate()
                time.sleep(.5)
                del value
            # Execute the real analyzer and its real checkpoint. Only the
            # optional temporal operation stalls, at the subprocess boundary.
            script = '''
import json, os, sys, time
from pathlib import Path
sys.path.insert(0, str(Path(sys.argv[1]).parent))
import memray_analysis as analysis
analysis.configure_limits()
def checkpoint(value):
    with os.fdopen(int(sys.argv[3]), "wb") as f:
        f.write(json.dumps(value, separators=(",", ":")).encode())
def stall(*args):
    time.sleep(30)
analysis.summarize_rss_peak = stall
analysis.analyze(Path(sys.argv[2]), checkpoint)
'''
            popen = subprocess.Popen

            def stalled_child(args, **kwargs):
                return popen([args[0], "-c", script, *args[1:]], **kwargs)

            with patch.object(profiler, "memory_headroom", side_effect=lab_headroom), \
                 patch.object(profiler, "ANALYSIS_SECONDS", 3), \
                 patch.object(profiler.subprocess, "Popen", side_effect=stalled_child):
                result, status = profiler._analyze_raw(raw, threading.Event())
            self.assertEqual(status, "complete")
            self.assertEqual(result["rss_peak_allocations"]["status"], "analysis_timeout")
            self.assertGreaterEqual(next(row["bytes"] for row in result["peak"]["integrations"]
                                         if row["integration"] == "custom:timeout_owner"), 96*MIB)


class PeakBudgetTests(unittest.TestCase):
    def test_below_threshold_does_not_run_temporal_replay(self):
        from types import SimpleNamespace
        from unittest.mock import Mock

        reader = Mock()
        samples = (SimpleNamespace(time=0, rss=100*MIB, heap=0),
                   SimpleNamespace(time=100, rss=120*MIB, heap=20*MIB))
        result = memray_analysis.summarize_rss_peak(reader, samples)
        self.assertEqual(result, {"status": "below_growth_threshold", "rss_growth_bytes": 20*MIB})
        reader.get_temporal_allocation_records.assert_not_called()
