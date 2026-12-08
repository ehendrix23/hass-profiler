"""Reproduce production's large pre-existing virtual memory reservation."""
import json
import mmap
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

import memray

from custom_components.hass_profiler import profiler


class AnalyzerAddressSpaceTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux RLIMIT_AS and procfs regression")
    def test_analyzer_with_large_startup_virtual_mapping(self):
        with tempfile.TemporaryDirectory() as tmp:
            raw = Path(tmp) / "test.bin"
            namespace = {}
            exec(compile("def allocate():\n    return bytearray(4 * 1024 * 1024)\n",
                         "/tmp/custom_components/address_fixture/test.py", "exec"), namespace)
            with memray.Tracker(raw, native_traces=True):
                retained = namespace["allocate"]()
            script = Path(profiler.__file__).with_name("memray_analysis.py")
            # Reserve, but do not touch, a large anonymous mapping. The
            # original fixed 512 MiB limit cannot even import Memray here.
            code = ("import mmap,runpy,sys; "
                    "reservation=mmap.mmap(-1,768*1024*1024,flags=mmap.MAP_PRIVATE|mmap.MAP_ANONYMOUS,prot=mmap.PROT_READ); "
                    "sys.argv=sys.argv[1:]; runpy.run_path(sys.argv[0],run_name='__main__')")
            result = subprocess.run([sys.executable, "-c", code, str(script), str(raw)],
                                    capture_output=True, text=True, timeout=20)
            self.assertEqual(result.returncode, 0, result.stderr[-2000:])
            data = json.loads(result.stdout)
            self.assertGreaterEqual(next(row["bytes"] for row in data["allocation"]["integrations"]
                                         if row["integration"] == "custom:address_fixture"), len(retained))

    def test_failed_recording_from_previous_analyzer_is_recovered(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            raw_dir = profiler._raw_directory(directory)
            raw = raw_dir / "capture-1.bin"
            with memray.Tracker(raw, native_traces=True):
                retained = bytearray(1024 * 1024)
            marker = raw.with_suffix(".json")
            marker.write_text(json.dumps({"version": "0.4.0", "engine": "memray", "raw_file": raw.name,
                                          "phase": "analysis_failed", "analysis_status": "analysis_failed"}))
            healthy = {"available_kib":3000000,"swap_free_kib":1100000,"rss_kib":1700000,"process_swap_kib":0}
            with patch.object(profiler, "memory_headroom", return_value=healthy):
                reports = profiler.recover_pending(directory, threading.Event())
                self.assertEqual(len(reports), 1)
                self.assertEqual(reports[0]["status"], "complete")
                self.assertEqual(reports[0]["analysis_version"], profiler.ANALYSIS_VERSION)
                self.assertGreaterEqual(reports[0]["allocation"]["total_bytes"], len(retained))
                self.assertEqual(profiler.recover_pending(directory, threading.Event()), [])
