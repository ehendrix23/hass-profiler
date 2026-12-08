"""Production engine acceptance: real allocations, persisted evidence, recovery."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from custom_components.hass_profiler import profiler
from custom_components.hass_profiler.detector import Sample
from custom_components.hass_profiler.runtime import Runtime, Settings


def healthy():
    return {"available_kib": 3000000, "swap_free_kib": 1100000,
            "rss_kib": 1700000, "process_swap_kib": 0,
            "anonymous_kib": 1600000, "file_kib": 100000}


def allocate():
    namespace = {}
    exec(compile("def allocate():\n    return bytearray(8*1024*1024)\n",
                 "/tmp/custom_components/known_owner/probe.py", "exec"), namespace)
    return namespace["allocate"]()


def wait_for(predicate, seconds=5):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(.02)
    return False


class MemrayLifecycleTests(unittest.TestCase):
    def test_automatic_window_covers_growth_during_next_window_admission_pause(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            current = healthy()
            started = threading.Event()
            output = []

            def run():
                output.append(profiler.capture_profile(
                    5, False, path, threading.Event(),
                    on_checkpoint=lambda _: started.set(), automatic=True))

            with patch.object(profiler, "memory_headroom", side_effect=lambda: dict(current)):
                thread = threading.Thread(target=run)
                thread.start()
                try:
                    self.assertTrue(started.wait(5))
                    current["available_kib"] = 1622 * 1024
                    initial_deadline = time.monotonic() + 5.5
                    while time.monotonic() < initial_deadline:
                        time.sleep(.02)
                    retained = allocate()
                    current["rss_kib"] += 160 * 1024
                    current["available_kib"] = healthy()["available_kib"]
                    thread.join(10)
                    self.assertFalse(thread.is_alive())
                    result = output[0]
                    self.assertEqual(result["status"], "complete")
                    self.assertTrue(result["pressure_extended"])
                    row = next(x for x in result["peak"]["integrations"]
                               if x["integration"] == "custom:known_owner")
                    self.assertGreaterEqual(row["bytes"], len(retained))
                    self.assertEqual(json.loads((path / result["file"]).read_text()), result)
                finally:
                    current["available_kib"] = 0
                    thread.join(10)

    def test_pressure_window_stops_at_original_safety_limits(self):
        for crosses_limit in (False, True):
            with self.subTest(crosses_limit=crosses_limit), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp)
                current = healthy()
                started = threading.Event()
                output = []

                def run():
                    output.append(profiler.capture_profile(
                        5, False, path, threading.Event(),
                        on_checkpoint=lambda _: started.set(), automatic=True))

                with patch.object(profiler, "memory_headroom", side_effect=lambda: dict(current)), \
                     patch.object(profiler, "PRESSURE_EXTENSION_SECONDS", 1):
                    thread = threading.Thread(target=run)
                    thread.start()
                    try:
                        self.assertTrue(started.wait(5))
                        current["available_kib"] = 1622 * 1024
                        if crosses_limit:
                            time.sleep(5.4)
                            current["rss_kib"] += 221 * 1024
                        thread.join(10)
                        self.assertFalse(thread.is_alive())
                        result = output[0]
                        self.assertTrue(result["pressure_extended"])
                        self.assertEqual(result["stop_reason"],
                                         "headroom" if crosses_limit else "pressure_extension_limit")
                        self.assertEqual(result["status"], "analysis_deferred")
                        self.assertLess(result["elapsed_seconds"], 6.6)
                    finally:
                        current["available_kib"] = 0
                        thread.join(10)

    def test_file_stop_and_existing_tracker_preservation(self):
        import memray
        with tempfile.TemporaryDirectory() as tmp, patch.object(profiler, "memory_headroom", side_effect=healthy):
            path=Path(tmp)
            with patch.object(profiler,"RAW_STOP_BYTES",1):
                result=profiler.capture_profile(5,False,path,threading.Event())
                self.assertEqual(result["stop_reason"],"file_budget")
                self.assertTrue(result["trace_stopped"])
                self.assertTrue((path/"memray"/result["raw_file"]).is_file())
            external=path/"external.bin"
            with memray.Tracker(external,native_traces=True):
                result=profiler.capture_profile(5,False,path,threading.Event())
                self.assertEqual(result["stop_reason"],"capture_error")
                retained=allocate()
            with memray.FileReader(external) as reader:
                self.assertGreaterEqual(sum(rec.size for rec in reader.get_leaked_allocation_records() if any("known_owner" in frame[1] for frame in rec.stack_trace())),len(retained))

    def test_abrupt_death_recovered_by_runtime_startup(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(profiler, "memory_headroom", side_effect=healthy):
            path = Path(tmp)
            code = '''
from pathlib import Path
import sys, threading, time
from unittest.mock import patch
from custom_components.hass_profiler import profiler
from custom_components.hass_profiler.detector import Sample
from custom_components.hass_profiler.runtime import Runtime, Settings
root = Path(sys.argv[1])
headroom = {"available_kib":3000000,"swap_free_kib":1100000,"rss_kib":1700000,"process_swap_kib":0}
retained = []
with patch.object(profiler, "memory_headroom", return_value=headroom):
    runtime = Runtime(root, Settings())
    now = time.time()
    runtime.observe(Sample(now,1700,available=2500,swap=500,swap_free=1300,process_rss=1700),now)
    deadline = time.monotonic()+5
    while not runtime.status()["profile_last"].get("raw_file"):
        assert time.monotonic() < deadline
        time.sleep(.02)
    namespace = {}
    exec(compile("def allocate():\\n    return bytearray(16*1024*1024)\\n", "/tmp/custom_components/kill_fixture/source.py", "exec"), namespace)
    retained.append(namespace["allocate"]())
    time.sleep(.2)
    (root / "ready").touch()
    time.sleep(60)
'''
            child = subprocess.Popen([sys.executable, "-c", code, str(path)], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            try:
                self.assertTrue(wait_for(lambda: (path/"ready").exists() or child.poll() is not None, 10))
                self.assertIsNone(child.poll(), "disposable profiler process must be alive before SIGKILL")
                child.kill()
                child.communicate(timeout=5)
            finally:
                if child.poll() is None:
                    child.kill(); child.communicate(timeout=5)
            self.assertEqual(child.returncode, -9)
            markers = list((path/"memray").glob("capture-*.json"))
            self.assertEqual(len(markers), 1)
            self.assertEqual(json.loads(markers[0].read_text())["phase"], "recording")
            control = json.loads((path/"profile-control.json").read_text())
            self.assertEqual(control["last"]["status"], "running")
            self.assertEqual(control["last"]["raw_file"], markers[0].with_suffix(".bin").name)
            r = Runtime(path, Settings(automatic_memory_profiling=False))
            try:
                with patch.object(r.sampler, "read", side_effect=lambda: Sample(time.time(), 1700, available=2500, swap=500, swap_free=1300, process_rss=1700, process_swap=0)):
                    r.start()
                    self.assertTrue(wait_for(lambda: bool(r.status()["recovery_last"]), 15))
                    recovered = r.status()["recovery_last"][0]
                    self.assertEqual(recovered["status"], "partial_interrupted")
                    result = json.loads((path/recovered["file"]).read_text())
                    self.assertTrue(result["interrupted"])
                    row = next(x for x in result["allocation"]["integrations"] if x["integration"] == "custom:kill_fixture")
                    self.assertGreaterEqual(row["bytes"], 16*1024*1024)
                    self.assertTrue((path/"memray"/result["raw_file"]).is_file())
                    self.assertEqual(json.loads(markers[0].read_text())["phase"], "analyzed")
            finally:
                r.stop()

    def test_pressure_stop_retains_data_and_defers_parser_until_recovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            current = healthy()
            started = threading.Event()
            output = []
            def run():
                output.append(profiler.capture_profile(60, False, path, threading.Event(),
                    on_checkpoint=lambda _: started.set(), automatic=True))
            with patch.object(profiler, "memory_headroom", side_effect=lambda: dict(current)):
                thread = threading.Thread(target=run)
                thread.start()
                try:
                    self.assertTrue(started.wait(5))
                    retained = allocate()
                    current["available_kib"] = 1000 * 1024
                    thread.join(10)
                    self.assertFalse(thread.is_alive())
                    result = output[0]
                    self.assertEqual(result["stop_reason"], "headroom")
                    self.assertEqual(result["status"], "analysis_deferred")
                    self.assertTrue(result["incident"])
                    self.assertIsNone(result["allocation"])
                    self.assertTrue((path/"memray"/result["raw_file"]).is_file())
                    self.assertEqual(profiler.recover_pending(path, threading.Event()), [])
                    current.update(healthy())
                    recovered = profiler.recover_pending(path, threading.Event())[0]
                    self.assertEqual(recovered["file"], result["file"])
                    self.assertEqual(recovered["status"], "complete")
                    self.assertGreaterEqual(next(x["bytes"] for x in recovered["allocation"]["integrations"] if x["integration"]=="custom:known_owner"), len(retained))
                finally:
                    current["available_kib"] = 0
                    thread.join(10)

    def test_manual_preempts_automatic_and_restores_cooldown(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(profiler, "memory_headroom", side_effect=healthy):
            path = Path(tmp)
            r = Runtime(path, Settings(profile_seconds=5))
            try:
                t = time.time()
                automatic = r.observe(Sample(t, 1600, available=2500, swap=500, swap_free=1300, process_rss=1600), t)
                self.assertIsNotNone(automatic)
                self.assertTrue(wait_for(lambda: bool(r.status()["profile_last"].get("raw_file"))))
                old = r.status()["profile_last"]["raw_file"]
                manual = r.request_manual(5, False)
                self.assertTrue(automatic.done())
                self.assertEqual(automatic.result()["raw_file"], old)
                self.assertEqual(automatic.result()["stop_reason"], "cancelled")
                self.assertTrue(wait_for(lambda: bool(r.status()["profile_last"].get("raw_file")) and r.status()["profile_last"]["raw_file"] != old))
                retained = allocate()
                self.assertEqual(r.request_manual(5,False).result()["status"], "busy")
                result = manual.result(timeout=25)
                self.assertFalse(result["automatic"])
                self.assertGreaterEqual(next(x["bytes"] for x in result["allocation"]["integrations"] if x["integration"]=="custom:known_owner"), len(retained))
                self.assertEqual(r.request_manual(5,False).result()["status"], "cooldown")
            finally:
                r.stop()
            r = Runtime(path, Settings(profile_seconds=5))
            try:
                self.assertEqual(r.request_manual(5,False).result()["status"], "cooldown")
            finally:
                r.stop()

    def test_recording_retention_prefers_incident_and_ignores_symlinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp); raw_dir = profiler._raw_directory(path)
            for i in range(1,5):
                raw = raw_dir/f"capture-{i}.bin"
                raw.write_bytes(b"x"*16)
                raw.with_suffix(".json").write_text(json.dumps({"raw_file":raw.name,"engine":"memray","phase":"analyzed","incident":i==1}))
                os.utime(raw,(time.time()-100+i,time.time()-100+i))
            unrelated = raw_dir/"unrelated.bin"; unrelated.write_text("keep")
            linked = raw_dir/"capture-9.bin"; linked.symlink_to(unrelated)
            with patch.object(profiler,"MAX_RAW_TOTAL",48), patch.object(profiler,"MAX_RAW_FILES",3), patch.object(profiler,"MAX_RAW_BYTES",32):
                result=profiler.prune_recordings(path,reserve=16)
                self.assertEqual(result["recording_count"],2)
                self.assertEqual(result["recording_bytes"],32)
                self.assertTrue((raw_dir/"capture-1.bin").exists())
                self.assertTrue((raw_dir/"capture-4.bin").exists())
                self.assertFalse((raw_dir/"capture-2.json").exists())
                self.assertTrue(linked.is_symlink())
                self.assertEqual(unrelated.read_text(),"keep")

    def test_healthy_automatic_recording_captures_growth_before_alarm(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(profiler, "memory_headroom", side_effect=healthy), \
             patch.object(profiler, "heap_census", side_effect=AssertionError("automatic recording invoked heap census")):
            path = Path(tmp)
            r = Runtime(path, Settings(profile_seconds=5))
            try:
                t = time.time()
                first = r.observe(Sample(t, 1600, available=2500, swap=500, swap_free=1300,
                                         process_rss=1600, process_swap=0), t)
                self.assertIsNotNone(first, "record before the first growth alarm")
                self.assertTrue(wait_for(lambda: r.status()["profile_last"].get("raw_file") is not None))
                retained = allocate()
                r.observe(Sample(t+15, 1800, available=2300, swap=500, swap_free=1300,
                                 process_rss=1800, process_swap=0), t+15)
                r.stop()
                result = first.result(timeout=15)
                self.assertEqual(result["engine"], "memray")
                self.assertIsNone(result["census"], "automatic pressure capture must never scan the heap")
                self.assertTrue(result["trace_stopped"])
                self.assertTrue((path / "memray" / result["raw_file"]).is_file())
                # Stop may defer expensive parsing, so exercise normal recovery.
                reports = profiler.recover_pending(path, threading.Event(), limit=2)
                if result.get("allocation") is None:
                    result = next(x for x in reports if x["raw_file"] == result["raw_file"])
                row = next(x for x in result["allocation"]["integrations"] if x["integration"] == "custom:known_owner")
                self.assertGreaterEqual(row["bytes"], len(retained))
                self.assertEqual(json.loads((path / result["file"]).read_text()), result)
            finally:
                r.stop()

    def test_manual_heapy_measures_preexisting_heap(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(profiler, "memory_headroom", side_effect=healthy):
            path = Path(tmp)
            existing = {"payload": bytearray(8*1024*1024)}
            result = profiler.capture_profile(5, True, path, threading.Event(),
                                               lambda: ({"known_owner": [existing]}, True))
            self.assertEqual(result["census"]["method"], "heapy_absolute_heap")
            self.assertGreaterEqual(result["census"]["heap_bytes"], 8*1024*1024)
            self.assertGreaterEqual(result["census"]["root_dominated_bytes"]["known_owner"], 8*1024*1024)
            self.assertEqual(result["engine"], "memray")


if __name__ == "__main__":
    unittest.main()
