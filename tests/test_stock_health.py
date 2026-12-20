"""Container readiness only accepts a report created after its own PID 1 started."""
import json
import os
from pathlib import Path
import tempfile
import unittest

from startup_attribution.health import ready_for_process


class StockHealthTests(unittest.TestCase):
    def test_ready_file_requires_current_container_and_boot(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            proc = root / "proc"
            (proc / "1").mkdir(parents=True)
            boot = proc / "sys/kernel/random/boot_id"
            boot.parent.mkdir(parents=True)
            boot.write_text("a" * 32)
            ticks = os.sysconf("SC_CLK_TCK")
            (proc / "1/stat").write_text("1 (python3 worker) S " + "0 " * 18 + str(ticks))
            ready = root / "ready.json"
            for boot_id, ready_ns, expected in (
                ("a" * 32, 999_999_999, False),
                ("a" * 32, 1_000_000_001, True),
                ("b" * 32, 1_000_000_001, False),
                ("a" * 32, 3_000_000_000, False),
            ):
                with self.subTest(boot=boot_id, ready=ready_ns):
                    ready.write_text(json.dumps({"boot_id": boot_id, "ready_ns": ready_ns}))
                    self.assertEqual(ready_for_process(root, proc, 2_000_000_000), expected)
            ready.unlink()
            self.assertFalse(ready_for_process(root, proc, 2_000_000_000))
