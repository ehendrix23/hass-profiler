"""Exercise the stock collector's wire boundary through the published snapshot."""
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from custom_components.hass_profiler.stock_attribution import confirmed_summary
from startup_attribution import collector
from startup_attribution.protocol import read_snapshot

SECOND = 1_000_000_000
BASE = 0x10000000
SIZE = 32 << 20
SESSION = SimpleNamespace(
    session_id="0" * 32, boot_id="a" * 32, container_id="b" * 64,
    host_pid=500, boot_wall=1_800_000_000.0, registered_ns=1,
)


def event(seq, stamp, kind, owner=None, address=BASE, length=SIZE):
    frames = (f"/config/custom_components/{owner}/worker.py",) if owner else ()
    return (seq, stamp, kind, address, length, 0, 0, 0x20, frames)


class Kernel:
    def __init__(self):
        self.rows = []
        self.issued = 0
        self.dropped = 0

    def drain(self):
        return list(self.rows)

    def statistics(self):
        return self.issued, self.dropped, 0, 0


class CollectorTest(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.kernel = Kernel()
        with patch.object(collector, "Probe", return_value=self.kernel):
            self.active = collector.Active(Path(tmp.name), SESSION)

    def poll(self, now, rows=(), *, issued=None, dropped=0, final=False):
        self.kernel.rows = rows
        self.kernel.issued = issued if issued is not None else max(
            [self.kernel.issued, *(row[0] for row in rows)]
        )
        self.kernel.dropped = dropped
        with patch.object(collector, "boot_now", return_value=now), patch.object(
            collector.time, "monotonic", return_value=now / SECOND
        ):
            self.active.record(final=final)
        return read_snapshot(self.active.path)

    def test_sequence_and_time_can_disagree_without_losing_reservation(self):
        snapshot = self.poll(2 * SECOND, [
            event(1, SECOND + 20, 1, "owner"),
            event(2, SECOND + 10, 4, "noise", address=BASE + SIZE),
            event(3, SECOND + 30, 4, "touch"),
        ], final=True)
        self.assertEqual(snapshot["mapping_gaps"], 0)
        self.assertIn([1, 2, "owner", "touch", 1], snapshot["pairs"])
        summary = confirmed_summary(self.active.path.parent, {
            "classification": "confirmed_oom", "timestamp": SESSION.boot_wall + 2,
            "session_id": SESSION.session_id, "boot_id": SESSION.boot_id,
            "container_id": SESSION.container_id, "host_pid": SESSION.host_pid,
        })
        self.assertIn({"reserver": "owner", "page_toucher": "touch", "samples": 1}, summary["pairs"])

    def test_reordered_unmap_and_replacement_follow_time_across_polls(self):
        self.poll(2 * SECOND, [event(1, SECOND + 10, 1, "original")], final=False)
        hold = self.poll(4 * SECOND, [
            event(4, 3 * SECOND + 30, 4, "touch"),
            event(3, 3 * SECOND + 10, 2),
        ])
        self.assertEqual(hold["tracked_ranges"], 1)
        self.assertEqual(hold["pairs"], [])
        snapshot = self.poll(5 * SECOND, [event(2, 3 * SECOND + 20, 1, "new")], final=True)
        self.assertEqual(snapshot["mapping_gaps"], 0)
        self.assertEqual(snapshot["pairs"], [[3, 4, "new", "touch", 1]])

    def test_progressing_hole_does_not_expire_the_next_hole(self):
        self.poll(2 * SECOND, [event(1, SECOND + 10, 1, "owner")])
        self.poll(4 * SECOND, [event(3, 3 * SECOND + 30, 4, "touch")])
        waiting = self.poll(5 * SECOND, [
            event(2, 3 * SECOND + 20, 4, "touch"),
            event(5, 3 * SECOND + 50, 4, "touch"),
        ])
        self.assertEqual(waiting["mapping_gaps"], 0)
        result = self.poll(6 * SECOND, [event(4, 3 * SECOND + 40, 4, "touch")], final=True)
        self.assertEqual(result["mapping_gaps"], 0)
        self.assertEqual(result["pairs"], [[3, 4, "owner", "touch", 4]])

    def test_kernel_loss_downgrades_history_and_does_not_reset_again(self):
        self.poll(3 * SECOND, [
            event(1, SECOND + 10, 1, "owner"),
            event(2, SECOND + 20, 4, "touch"),
        ])
        self.poll(5 * SECOND, [
            event(4, 4 * SECOND + 10, 1, "ambiguous"),
        ], dropped=1)
        result = self.poll(7 * SECOND, [
            event(3, 4 * SECOND, 2),  # Late delivery from the discarded epoch.
            event(5, 6 * SECOND, 4, "touch"),
            event(6, 6 * SECOND + 10, 1, "new"),
            event(7, 6 * SECOND + 20, 4, "touch"),
        ], dropped=1, final=True)
        self.assertEqual(result["mapping_gap_reasons"], {"kernel_loss": 1})
        self.assertEqual(result["kernel_event_losses"], {
            "queue_rejected": 1, "entry_pair_failed": 0, "exit_pair_failed": 0,
        })
        self.assertEqual(result["pairs"], [
            [1, 2, None, "touch", 1],
            [6, 7, None, "touch", 1],
            [6, 7, "new", "touch", 1],
        ])

    def test_unreceived_issued_tail_times_out_without_fabricating_owner(self):
        self.poll(2 * SECOND, [event(1, SECOND + 10, 1, "owner")])
        self.poll(4 * SECOND, [], issued=2)
        self.poll(5 * SECOND, [], issued=2)
        result = self.poll(7 * SECOND, [event(3, 6 * SECOND, 4, "touch")], final=True)
        self.assertEqual(result["mapping_gap_reasons"], {"missing_sequence": 1})
        self.assertEqual(result["pairs"], [[6, 7, None, "touch", 1]])

    def test_late_mapping_downgrades_previously_published_attribution(self):
        self.poll(4 * SECOND, [
            event(1, SECOND, 1, "original"),
            event(2, 2 * SECOND, 4, "touch"),
        ])
        result = self.poll(6 * SECOND, [event(3, SECOND + 100, 2)], final=True)
        self.assertEqual(result["mapping_gap_reasons"], {"late_timestamp": 1})
        self.assertEqual(result["pairs"], [[2, 3, None, "touch", 1]])

    def test_out_of_order_buffer_stays_bounded(self):
        with patch.object(collector, "HISTORY_LIMIT", 2):
            result = self.poll(5 * SECOND, [
                event(2, SECOND, 1, "ambiguous"),
                event(3, 2 * SECOND, 4, "touch"),
                event(4, 3 * SECOND, 4, "touch"),
            ], final=True)
        self.assertEqual(result["mapping_gap_reasons"], {"history_limit": 1})
        self.assertEqual(result["pairs"], [])

    def test_loss_is_published_without_waiting_for_normal_snapshot_tick(self):
        self.poll(3 * SECOND, [
            event(1, SECOND + 10, 1, "owner"),
            event(2, SECOND + 20, 4, "touch"),
        ])
        result = self.poll(3 * SECOND + 100_000_000, [], issued=3, dropped=1)
        self.assertEqual(result["mapping_gap_reasons"], {"kernel_loss": 1})
        self.assertEqual(result["pairs"], [[1, 2, None, "touch", 1]])
