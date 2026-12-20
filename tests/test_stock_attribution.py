"""Release boundaries for the separate stock-Core attribution collector."""
from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from startup_attribution.ledger import Ledger
from startup_attribution.protocol import Session, read_snapshot
from custom_components.hass_profiler.stock_attribution import confirmed_summary


class AttributionTest(unittest.TestCase):
    def setUp(self):
        self.session = Session(
            "0" * 32, "a" * 32, "b" * 64, 123, 500, 4, 12345, 44,
            1_800_000_000.0, 100,
            (0x10000, 0x20000, 0x30000),
            (8, 32, 48, 56, 64, 72, 80, 88, 96, 104, 112, 120, 128),
        )
        self.ledger = Ledger()

    def test_old_mapping_survives_and_address_reuse_does_not_inherit_owner(self):
        self.ledger.add(1, 10, 1, 0x10000000, 32 << 20, 0, 0, 0x20, ("/config/custom_components/old/task.py",))
        for seq in range(2, 9000):
            self.ledger.add(seq, seq + 10, 1, 0x20000000, 4096, 0, 0, 0, ())
        self.ledger.add(9000, 2_000_000_100, 4, 0x10000000, 0, 0, 0, 0, ("/config/custom_components/touch/task.py",))
        self.assertEqual(self.ledger.snapshot(self.session, 2_000_000_110)["pairs"][0][2:], ["old", "touch", 1])
        self.ledger.add(9001, 2_000_000_120, 2, 0x10000000, 32 << 20, 0, 0, 0, ())
        self.ledger.add(9002, 3_000_000_120, 4, 0x10000000, 0, 0, 0, 0, ("/config/custom_components/touch/task.py",))
        self.assertEqual(self.ledger.snapshot(self.session, 3_000_000_150)["pairs"][-1][2:], [None, "touch", 1])

    def test_gap_requires_unknown_reserver(self):
        self.ledger.add(1, 10, 1, 0x10000000, 32 << 20, 0, 0, 0x20, ("/config/custom_components/old/task.py",))
        self.ledger.add(3, 12, 4, 0x10000000, 0, 0, 0, 0, ("/config/custom_components/touch/task.py",))
        row = self.ledger.snapshot(self.session, 20)["pairs"][0]
        self.assertEqual(row[2:], [None, "touch", 1])

    def test_only_confirmed_exact_session_and_matching_event_time(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            self.ledger.add(1, 110, 1, 0x10000000, 32 << 20, 0, 0, 0x20, ("/config/custom_components/reserve/task.py",))
            self.ledger.add(2, 200, 4, 0x10000000, 0, 0, 0, 0, ("/config/custom_components/touch/task.py",))
            self.ledger.snapshot(self.session, 220)
            p = folder / ("capture-" + self.session.session_id + ".json")
            p.write_text(json.dumps(self.ledger.snapshot(self.session, 220)))
            self.assertIsNotNone(read_snapshot(p))
            event = {"classification": "confirmed_oom", "timestamp": 1_800_000_000.0000002,
                     "session_id": self.session.session_id, "boot_id": self.session.boot_id,
                     "host_pid": self.session.host_pid, "container_id": self.session.container_id}
            self.assertEqual(confirmed_summary(folder, event)["pairs"][0]["reserver"], "reserve")
            self.assertIsNone(confirmed_summary(folder, {**event, "classification":"unknown_termination"}))
            self.assertIsNone(confirmed_summary(folder, {**event, "host_pid":501}))
            self.assertIsNone(confirmed_summary(folder, {**event, "timestamp":1_800_000_100.0}))

    def test_stock_core_31410_frame_code_is_at_offset_zero(self):
        # Values emitted by unmodified HA Core 2026.12.2 on x86-64 HAOS.
        session = replace(
            self.session, offsets=(808, 7344, 8, 72, 160, 8, 0, 112, 8, 32, 16, 40, 31410)
        )
        self.assertEqual(Session.parse(session.asdict()), session)
        with self.assertRaises(ValueError):
            Session.parse({**session.asdict(), "offsets": (0, *session.offsets[1:])})

    def test_invalid_registration_cannot_arm(self):
        raw = self.session.asdict()
        for change in ({"host_pid":0}, {"session_id":"../escaped"}, {"offsets":[999999]*13},
                       {"addresses":[0,0,0]}, {"pid_ns":0}):
            with self.assertRaises(ValueError):
                Session.parse({**raw, **change})
        self.assertEqual(Session.parse(raw), self.session)


if __name__ == "__main__":
    unittest.main()
