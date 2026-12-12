"""Durable queue handoff and real OOM archive consumer regression tests."""
from collections import deque
import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

from custom_components.hass_profiler import fault_evidence as faults, profiler
from custom_components.hass_profiler.oom_evidence import archive_confirmed_oom, prune_archives, recover_archive_transactions
from test_oom_evidence import event, identity, marker, KILL


def record(seq, *, boot_ns=None, kind=1, frame="/tmp/custom_components/fault_owner/fixture.py", frames=None):
    if boot_ns is None:boot_ns=int((KILL-identity().boot_wall-1)*1e9)
    return struct.pack("=QQII",seq,boot_ns,73,kind)+b"".join(
        text.encode("ascii").ljust(faults.PATH_BYTES,b"\0") for text in ((frame,"", "") if frames is None else frames))


class DeadQueue:
    def __init__(self, rows, attempted=None):
        self.rows=deque(rows)
        self.attempted=len(rows) if attempted is None else attempted
        self.pops=0

    def peek(self):return self.rows[0] if self.rows else None
    def pop(self):
        self.pops+=1
        return self.rows.popleft() if self.rows else None
    def counters(self):return self.attempted,0,0

    def recover(self,directory,*,event_value=None,map_ids=(17,18),budget=5):
        return faults.recover_fault_queue(directory,event_value or event(),map_ids,identity().boot_wall,
            peek=self.peek,pop=self.pop,counters=self.counters,budget_seconds=budget)


class FaultEvidenceTests(unittest.TestCase):
    def test_checkpoint_commit_interrupted_before_partial_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory=Path(tmp);queue=DeadQueue([record(1),record(2)])
            with patch.object(queue,"pop",side_effect=OSError("interrupted pop")):
                with self.assertRaises(OSError):queue.recover(directory)
            partial,=(directory/"fault-evidence-pending").glob("*.partial")
            unlink=Path.unlink
            def interrupt(path,*args,**kwargs):
                if path==partial:raise OSError("interrupted after checkpoint commit")
                return unlink(path,*args,**kwargs)
            with patch.object(Path,"unlink",interrupt):
                with self.assertRaises(OSError):faults.recover_checkpoint(directory,event(),(17,18),identity().boot_wall,[record(1),record(2)],(2,0,0))
            source,info=faults.pending_artifact(directory,event())
            self.assertTrue(partial.exists())
            self.assertEqual(info["retained"],2)
            dest=archive_confirmed_oom(directory,event(),[])
            self.assertTrue(faults.release_pending_artifact(directory,event(),dest))
            self.assertFalse(source.exists());self.assertFalse(partial.exists())
            self.assertEqual(faults.artifact_info(dest/faults.ARTIFACT_NAME,event()),info)

    def test_before_pop_crash_replays_exactly_once_and_archives(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory=Path(tmp)
            queue=DeadQueue([record(7),record(8,kind=2)],attempted=8)
            original=queue.pop
            with patch.object(queue,"pop",side_effect=OSError("interrupted after durable write")):
                with self.assertRaises(OSError):queue.recover(directory)
            self.assertEqual(len(queue.rows),2)
            partial,=list((directory/"fault-evidence-pending").glob("*.partial"))
            self.assertIsNone(faults.pending_artifact(directory,event()))
            self.assertIn(b'"type":"sample"',partial.read_bytes())
            # Simulate an incomplete second append after the durable first row.
            with partial.open("ab") as file:file.write(b'{"type":"sam')
            path=queue.recover(directory)
            self.assertEqual(queue.pops,2)
            self.assertFalse(partial.exists())
            info,header,samples=faults.archived_samples(path,event())
            self.assertEqual([(s.sequence,s.kind) for s in samples],[(7,1),(8,2)])
            self.assertEqual(info["not_retained"],6)
            self.assertEqual(queue.recover(directory),path)
            self.assertEqual(queue.pops,2)
            raw=marker(directory,"capture-1.bin",KILL-60,KILL-20,incident=True)
            dest=archive_confirmed_oom(directory,event(),[raw])
            manifest=json.loads((dest/"manifest.json").read_text())
            self.assertEqual(manifest["fault_evidence"],info)
            self.assertTrue(faults.release_pending_artifact(directory,event(),dest))
            self.assertFalse(path.exists())
            self.assertFalse(faults.release_pending_artifact(directory,event(),dest))
            with patch.object(profiler,"MAX_RAW_FILES",0):profiler.prune_recordings(directory)
            self.assertFalse(raw.exists())
            self.assertEqual(faults.archived_samples(dest/faults.ARTIFACT_NAME,event())[2],samples)
            self.assertEqual(prune_archives(directory)["protected_incidents"],1)

    def test_budget_and_wrong_map_never_pop(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory=Path(tmp);queue=DeadQueue([record(1)])
            self.assertIsNone(queue.recover(directory,budget=0))
            self.assertEqual(queue.pops,0)
            with self.assertRaises(ValueError):queue.recover(directory,map_ids=(99,100))
            self.assertEqual(queue.pops,0)
            self.assertTrue(queue.recover(directory).is_file())

    def test_after_kill_or_unconfirmed_rejected_before_pop(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory=Path(tmp);queue=DeadQueue([record(1,boot_ns=int((KILL-identity().boot_wall+5)*1e9))])
            with self.assertRaises(ValueError):queue.recover(directory,event_value={**event(),"classification":"unknown"})
            with self.assertRaises(ValueError):queue.recover(directory)
            self.assertEqual(queue.pops,0)

    def test_before_incarnation_rejected_before_pop(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory=Path(tmp)
            early=int((identity().observed_at-identity().boot_wall-10)*1e9)
            queue=DeadQueue([record(1,boot_ns=early)])
            with self.assertRaises(ValueError):queue.recover(directory)
            self.assertEqual(queue.pops,0)

    def test_full_queue_respects_existing_archive_metadata_quota(self):
        import os
        from custom_components.hass_profiler import oom_evidence
        with tempfile.TemporaryDirectory() as tmp:
            directory=Path(tmp)
            queue=DeadQueue([record(i+1) for i in range(faults.CAPACITY)])
            source=queue.recover(directory,budget=20)
            self.assertIsNotNone(source)
            self.assertLessEqual(source.stat().st_size,faults.MAX_ARTIFACT_BYTES)
            first=marker(directory,"capture-1.bin",KILL-60,KILL-20,incident=True)
            second=marker(directory,"capture-2.bin",KILL-10)
            journal=directory/f"incident-{int((KILL-50)*1e9)}-73-1.jsonl"
            journal.write_bytes(b"x"*oom_evidence.MAX_CONTEXT_BYTES)
            os.utime(journal,(KILL-1,KILL-1))
            dest=archive_confirmed_oom(directory,event(),[first,second])
            metadata=sum(p.stat().st_size for p in dest.iterdir() if not p.name.endswith(".bin"))
            self.assertLessEqual(metadata,oom_evidence.MAX_ARCHIVE_METADATA//oom_evidence.MAX_INCIDENTS)
            self.assertEqual(faults.artifact_info(dest/faults.ARTIFACT_NAME,event())["retained"],faults.CAPACITY)
            self.assertEqual(prune_archives(directory)["protected_incidents"],1)

    def test_archive_transaction_retry_preserves_completed_artifact(self):
        from custom_components.hass_profiler import oom_evidence
        with tempfile.TemporaryDirectory() as tmp:
            directory=Path(tmp);queue=DeadQueue([record(1)])
            source=queue.recover(directory)
            write=profiler._atomic_json
            def interrupt(path,value):
                if path.name=="manifest.json":raise OSError("archive interrupted")
                return write(path,value)
            with patch.object(profiler,"_atomic_json",side_effect=interrupt):
                with self.assertRaises(OSError):archive_confirmed_oom(directory,event(),[])
            self.assertTrue(source.is_file())
            self.assertEqual(recover_archive_transactions(directory)["protected_incidents"],1)
            dest=directory/"oom-evidence"/("oom-"+event()["event_id"])
            self.assertEqual((dest/faults.ARTIFACT_NAME).read_bytes(),source.read_bytes())
            self.assertTrue(faults.release_pending_artifact(directory,event(),dest))
            # Corruption cannot silently pass manifest validation.
            with (dest/faults.ARTIFACT_NAME).open("ab") as file:file.write(b"broken\n")
            with self.assertRaises(ValueError):prune_archives(directory)

    def test_out_of_order_concurrent_sequence_is_not_misattributed(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory=Path(tmp)
            queue=DeadQueue([record(3),record(1),record(2)])
            path=queue.recover(directory)
            info,_,samples=faults.archived_samples(path,event())
            self.assertEqual([s.sequence for s in samples],[1,2,3])
            self.assertEqual(info["not_retained"],0)

    def test_archive_summary_uses_post_stop_interval_and_does_not_invent_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory=Path(tmp);boot=identity().boot_wall
            earlier=record(1,boot_ns=int((KILL-100-boot)*1e9),frame="/tmp/custom_components/reserver/fixture.py")
            owner=("/tmp/site-packages/library/touch.py","/tmp/custom_components/toucher/fixture.py", "")
            actor=record(2,frames=owner)
            native=record(3,kind=2,frames=("","",""))
            queue=DeadQueue([earlier,actor,native])
            queue.recover(directory)
            raw=marker(directory,"capture-1.bin",KILL-60,KILL-30,incident=True)
            dest=archive_confirmed_oom(directory,event(),[raw])
            summary=json.loads((dest/"manifest.json").read_text())["fault_context"]
            self.assertEqual(summary["basis"],"after_memray_safety_stop")
            self.assertEqual(summary["start_at"],KILL-30)
            self.assertEqual(summary["samples_in_interval"],2)
            self.assertEqual(summary["retained_in_other_intervals"],1)
            self.assertEqual(summary["integration_contexts"],[{"name":"custom:toucher","samples":1}])
            self.assertEqual(summary["library_contexts"],[{"name":"library","samples":1}])
            self.assertEqual(summary["no_python_context"],1)
            self.assertEqual(summary["unassigned_integration_samples"],1)
            self.assertEqual(summary["major_samples"],1)
            self.assertNotIn("bytes",summary)
