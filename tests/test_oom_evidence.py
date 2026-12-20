"""Kernel victim correlation and archive retention; no live host mutations."""
import json
from datetime import datetime
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from custom_components.hass_profiler import profiler
from custom_components.hass_profiler.oom_evidence import (
    ProcessIdentity, classify_kernel_oom, select_recordings, archive_confirmed_oom,
    recover_archive_transactions, prune_archives,
)
from custom_components.hass_profiler.oom_startup import OomRecovery
from custom_components.hass_profiler.runtime import Runtime, Settings
from custom_components.hass_profiler.detector import Journal


BOOT = "a" * 32
CONTAINER = "b" * 64
OTHER = "c" * 64
PID = 1451353
# Use the timestamp derived from the test log, not the real current clock.
KILL = datetime.fromisoformat("2026-12-11 08:56:45.000-07:00").timestamp()


def identity():
    return ProcessIdentity(BOOT, 73, 123456, "pid:[4026532222]", "python3", PID,
                           CONTAINER, KILL - 3600, KILL - 7200)


def lines(pid=PID, container=CONTAINER, comm="python3", stamp="2026-12-11 08:56:45.000-07:00", scope="global_oom"):
    return [
        f"{stamp} oom-kill:constraint=CONSTRAINT_NONE,nodemask=(null),cpuset=/,mems_allowed=0,{scope},task_memcg=/system.slice/docker-{container}.scope,task={comm},pid={pid},uid=0",
        f"{stamp} Out of memory: Killed process {pid} ({comm}) total-vm:13580632kB, anon-rss:3417188kB, file-rss:7024kB, shmem-rss:0kB, UID:0 pgtables:12264kB oom_score_adj:-300",
    ]


def event(identity_value=None):
    return classify_kernel_oom(identity_value or identity(), BOOT, KILL-10, KILL+10, lines())


def marker(directory, name, start, end=None, session=None, incident=False, size=1024):
    raw_dir = profiler._raw_directory(directory)
    raw = raw_dir / name
    raw.write_bytes(b"a" * size)
    meta = {"engine":"memray", "raw_file":name, "pid":73,
            "session_id":session or identity().session_id,
            "started_at":start, "recording_started_at":start,
            "phase":"recording" if end is None else "analyzed", "incident":incident}
    if end is not None:
        meta.update(finished_at=end, stop_reason="headroom" if incident else "duration")
    report = directory / ("core-profile-" + name.split("-")[1].split(".")[0] + ".json")
    if end is not None:
        meta["report_file"] = report.name
        report.write_text(json.dumps({**meta, "peak":{"total_bytes":1234}}))
    raw.with_suffix(".json").write_text(json.dumps(meta))
    return raw


class StockAttributionArchiveTests(unittest.TestCase):
    def test_only_kernel_confirmation_commits_provisional_attribution(self):
        old=identity()
        # Chronology must use the same boot-wall anchor, not invent a clock step.
        successor=ProcessIdentity(BOOT,73,int((KILL+10-old.boot_wall)*os.sysconf("SC_CLK_TCK")),
                                  "pid:[4026532223]","python3",PID+1,OTHER,KILL+20,old.boot_wall)
        for records in ([],lines()):
            with self.subTest(confirmed=bool(records)), tempfile.TemporaryDirectory() as tmp:
                directory=Path(tmp)
                OomRecovery(directory,old,lambda *_:[]).startup()
                (directory/"status.json").write_text(json.dumps({"ts":KILL-10,"oom_evidence":{"session_id":old.session_id}}))
                pending=directory/"stock-attribution"
                pending.mkdir()
                (pending/("capture-"+old.session_id+".json")).write_text(json.dumps({
                    "session_id":old.session_id,"host_pid":old.host_pid,"boot_id":old.boot_id,
                    "container_id":old.container_id,"boot_wall":old.boot_wall,
                    "registered_ns":3_601_000_000_000,"through_ns":7_199_000_000_000,
                    "mapping_gaps":0,"pairs":[[7197,7198,"reserver","toucher",17]],
                }))
                OomRecovery(directory,successor,lambda *_:records).startup()
                found=list((directory/"oom-evidence").glob("oom-*/manifest.json"))
                self.assertEqual(len(found),int(bool(records)))
                if found:
                    saved=json.loads(found[0].read_text())
                    self.assertEqual(saved["stock_attribution"]["pairs"],[
                        {"reserver":"reserver","page_toucher":"toucher","samples":17}])


class ClassifierTests(unittest.TestCase):
    def test_exact_matching_victim_and_scope(self):
        result = event()
        self.assertIsNotNone(result)
        self.assertEqual(result["host_pid"], PID)
        self.assertEqual(result["container_id"], CONTAINER)
        self.assertEqual(result["timestamp"], KILL)
        self.assertEqual(result["scope"], "global_oom")
        self.assertEqual(result["session_id"], identity().session_id)

    def test_memcg_victim_and_clock_offset(self):
        pair = lines(stamp=datetime.fromtimestamp(KILL).astimezone().isoformat(sep=" ", timespec="milliseconds"), scope="oom_memcg=/test")
        pair[0] = pair[0].replace("CONSTRAINT_NONE", "CONSTRAINT_MEMCG")
        pair[1] = pair[1].replace("Out of memory:", "Memory cgroup out of memory:")
        result = classify_kernel_oom(identity(), BOOT, KILL-10, KILL+10, pair)
        self.assertEqual(result["scope"], "memcg_oom")
        self.assertEqual(result["timestamp"], KILL)

    def test_nonmatching_or_incomplete_evidence_never_confirms(self):
        cases = [lines(pid=PID+1), lines(container=OTHER), lines(comm="node-red"),
                 lines()[:1], lines()[1:], ["python3 invoked oom-killer"],
                 [lines()[0], lines(pid=PID+1)[1]], lines()+lines(stamp="2026-12-11 08:56:46.000-07:00")]
        for case in cases:
            with self.subTest(case=case):
                self.assertIsNone(classify_kernel_oom(identity(), BOOT, KILL-10, KILL+10, case))
        self.assertIsNone(classify_kernel_oom(identity(), "d"*32, KILL-10, KILL+10, lines()))
        self.assertIsNone(classify_kernel_oom(identity(), BOOT, KILL+1, KILL+10, lines()))
        self.assertIsNone(classify_kernel_oom(identity(), BOOT, KILL-10, KILL-1, lines()))
        self.assertIsNone(classify_kernel_oom(identity(), BOOT, KILL-3600, KILL+10, lines()))

    def test_missing_host_identity_never_confirms_local_pid(self):
        old = identity()
        missing = ProcessIdentity(old.boot_id, old.pid, old.start_ticks, old.pid_namespace,
                                  old.comm, None, old.container_id, old.observed_at, old.boot_wall)
        self.assertIsNone(classify_kernel_oom(missing, BOOT, KILL-10, KILL+10, lines(pid=73)))


class ArchiveTests(unittest.TestCase):
    def test_second_interruption_during_archive_retry_preserves_intent(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory=Path(tmp);raw=marker(directory,"capture-1.bin",KILL-60)
            write=profiler._atomic_json
            def interrupt_manifest(path,value):
                if path.name=="manifest.json":raise OSError("first interruption")
                return write(path,value)
            with patch.object(profiler,"_atomic_json",side_effect=interrupt_manifest):
                with self.assertRaises(OSError):archive_confirmed_oom(directory,event(),[raw])
            stage,=(directory/"oom-evidence").glob(".oom-*.tmp")
            intent=(stage/"intent.json").read_bytes()
            unlink=Path.unlink;iterdir=Path.iterdir
            def interrupt_cleanup(path,*args,**kwargs):
                result=unlink(path,*args,**kwargs)
                if path.parent==stage:raise OSError("second interruption during retry cleanup")
                return result
            def intent_first(path):
                paths=list(iterdir(path))
                if path==stage:paths.sort(key=lambda p:p.name!="intent.json")
                return iter(paths)
            with patch.object(Path,"unlink",interrupt_cleanup),patch.object(Path,"iterdir",intent_first):
                with self.assertRaises(OSError):recover_archive_transactions(directory)
            self.assertEqual((stage/"intent.json").read_bytes(),intent)
            self.assertTrue(raw.exists())
            self.assertEqual(recover_archive_transactions(directory)["protected_incidents"],1)
            dest=directory/"oom-evidence"/("oom-"+event()["event_id"])
            self.assertEqual((dest/raw.name).read_bytes(),raw.read_bytes())
            self.assertFalse(stage.exists())

    def test_selects_interrupted_and_pressure_stop_before_rotation(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            pressure = marker(directory, "capture-1.bin", KILL-100, KILL-40, incident=True)
            active = marker(directory, "capture-2.bin", KILL-30)
            unrelated = marker(directory, "capture-3.bin", KILL-10, session="other")
            marker(directory, "capture-4.bin", KILL+20)
            journal = directory/f"incident-{int((KILL-50)*1e9)}-73-1.jsonl"
            journal.write_text('{"type":"sample","core":1234}\n')
            os.utime(journal,(KILL-1,KILL-1))
            selected = select_recordings(directory, identity().session_id, KILL)
            self.assertEqual([p.name for p in selected], [active.name, pressure.name])
            dest = archive_confirmed_oom(directory, event(), selected)
            manifest = json.loads((dest/"manifest.json").read_text())
            self.assertEqual(manifest["classification"], "confirmed_oom")
            self.assertEqual(manifest["recording_bytes"], 2048)
            self.assertEqual((dest/active.name).stat().st_ino, active.stat().st_ino)
            self.assertEqual(json.loads((dest/active.with_suffix(".json").name).read_text())["phase"], "pending")
            self.assertTrue((dest/"core-profile-1.json").is_file())
            self.assertEqual((dest/journal.name).read_bytes(),journal.read_bytes())
            self.assertEqual(archive_confirmed_oom(directory, event(), selected), dest)
            # Actual ordinary retention owner must not evict archived bytes.
            with patch.object(profiler,"MAX_RAW_FILES",0):
                profiler.prune_recordings(directory)
            profiler.prune_reports(directory, time.time()+profiler.REPORT_RETENTION+1)
            self.assertFalse(active.exists())
            self.assertFalse(unrelated.exists())
            self.assertEqual((dest/active.name).read_bytes(), b"a"*1024)
            self.assertEqual((dest/pressure.name).read_bytes(), b"a"*1024)
            self.assertTrue((dest/"core-profile-1.json").is_file())
            journal.unlink()
            self.assertTrue((dest/journal.name).is_file())

    def test_archive_failure_leaves_original_and_retry_is_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            raw = marker(directory, "capture-1.bin", KILL-20)
            with patch("custom_components.hass_profiler.oom_evidence.os.link", side_effect=OSError("disk")):
                with self.assertRaises(OSError):
                    archive_confirmed_oom(directory, event(), [raw])
            self.assertTrue(raw.exists())
            self.assertTrue(raw.with_suffix(".json").exists())
            dest = archive_confirmed_oom(directory, event(), [raw])
            self.assertEqual((dest/raw.name).read_bytes(), raw.read_bytes())

    def test_closed_pressure_stop_and_metadata_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            raw = marker(directory, "capture-1.bin", KILL-180, KILL-100, incident=True)
            other = marker(directory, "capture-2.bin", KILL-4000, KILL-3900)
            self.assertEqual(select_recordings(directory, identity().session_id, KILL), [raw])
            self.assertNotIn(other, select_recordings(directory, identity().session_id, KILL))
            dest = archive_confirmed_oom(directory, event(), [])
            self.assertEqual(json.loads((dest/"manifest.json").read_text())["recording_bytes"], 0)

    def test_oversized_and_symlink_raws_not_archived(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            large = marker(directory, "capture-1.bin", KILL-20, size=1024)
            linked = large.with_name("capture-2.bin")
            linked.symlink_to(large)
            with patch.object(profiler,"MAX_RAW_BYTES",512):
                selected = select_recordings(directory, identity().session_id, KILL)
                dest = archive_confirmed_oom(directory, event(), selected)
            manifest = json.loads((dest/"manifest.json").read_text())
            self.assertEqual(manifest["recording_bytes"],0)
            self.assertFalse((dest/large.name).exists())
            self.assertTrue((dest/large.with_suffix(".json").name).exists())
            self.assertTrue(linked.is_symlink())

    def test_corrupt_summary_does_not_prevent_raw_archive(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            raw = marker(directory, "capture-1.bin", KILL-100, KILL-20)
            (directory/"core-profile-1.json").write_text("broken summary")
            dest = archive_confirmed_oom(directory, event(), [raw])
            self.assertEqual((dest/raw.name).read_bytes(), raw.read_bytes())
            meta = json.loads((dest/raw.with_suffix(".json").name).read_text())
            self.assertEqual(meta["phase"], "pending")
            self.assertFalse((dest/"core-profile-1.json").exists())

    def test_durable_intent_resumes_without_new_kernel_query(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            raw = marker(directory, "capture-1.bin", KILL-20)
            with patch("custom_components.hass_profiler.oom_evidence.os.link", side_effect=OSError("disk")):
                with self.assertRaises(OSError):
                    archive_confirmed_oom(directory, event(), [raw])
            info = recover_archive_transactions(directory)
            self.assertEqual(info["protected_incidents"], 1)
            dest = directory/"oom-evidence"/("oom-"+event()["event_id"])
            self.assertEqual((dest/raw.name).read_bytes(), raw.read_bytes())

    def test_only_new_confirmed_incident_displaces_oldest(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            events = []
            for i in range(3):
                ts = KILL+i*60
                stamp = datetime.fromtimestamp(ts).astimezone().isoformat(sep=" ", timespec="milliseconds")
                e = classify_kernel_oom(identity(), BOOT, ts-10, ts+10, lines(stamp=stamp))
                self.assertIsNotNone(e)
                events.append(archive_confirmed_oom(directory, e, []))
            self.assertFalse(events[0].exists())
            self.assertTrue(events[1].exists() and events[2].exists())
            self.assertEqual(prune_archives(directory)["protected_incidents"], 2)

    def test_interrupted_old_archive_eviction_is_resumable(self):
        from custom_components.hass_profiler import oom_evidence
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            events = []
            for i in range(3):
                ts = KILL+i*60
                stamp = datetime.fromtimestamp(ts).astimezone().isoformat(sep=" ", timespec="milliseconds")
                events.append(classify_kernel_oom(identity(), BOOT, ts-10, ts+10, lines(stamp=stamp)))
            for e in events[:2]:
                archive_confirmed_oom(directory,e,[])
            remove = oom_evidence._remove_owned_dir
            def interrupt(path):
                if path.name.startswith(".evict-"):
                    (path/"manifest.json").unlink()
                    raise OSError("interrupted eviction")
                return remove(path)
            with patch.object(oom_evidence,"_remove_owned_dir",side_effect=interrupt):
                with self.assertRaises(OSError):
                    archive_confirmed_oom(directory,events[2],[])
            info = recover_archive_transactions(directory)
            self.assertEqual(info["protected_incidents"],2)
            root = directory/"oom-evidence"
            self.assertEqual({p.name for p in root.iterdir()},
                             {"oom-"+e["event_id"] for e in events[1:]})

    def test_missing_protected_raw_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory=Path(tmp)
            raw=marker(directory,"capture-1.bin",KILL-20)
            dest=archive_confirmed_oom(directory,event(),[raw])
            (dest/raw.name).unlink()
            with self.assertRaises(ValueError):
                prune_archives(directory)
            self.assertTrue(raw.exists())

    def test_archived_analysis_report_retry_reuses_name(self):
        from custom_components.hass_profiler.oom_evidence import recover_archived
        with tempfile.TemporaryDirectory() as tmp:
            directory=Path(tmp)
            raw=marker(directory,"capture-1.bin",KILL-20)
            dest=archive_confirmed_oom(directory,event(),[raw])
            baseline={"available_kib":3000000,"swap_free_kib":1000000,"rss_kib":1000000,"process_swap_kib":0}
            analysis={"allocation":{"total_bytes":123},"peak":{"total_bytes":123},"native_traces":True}
            original=profiler._atomic_json
            def fail_marker(path,value):
                if path.parent==dest and path.name==raw.with_suffix(".json").name:
                    raise OSError("simulated crash after report persistence")
                return original(path,value)
            with patch.object(profiler,"memory_headroom",return_value=baseline), patch.object(profiler,"_analyze_raw",return_value=(analysis,"complete")):
                with patch.object(profiler,"_atomic_json",side_effect=fail_marker):
                    with self.assertRaises(OSError):
                        recover_archived(directory,threading.Event())
                first,=dest.glob("core-profile-*.json")
                recovered,=recover_archived(directory,threading.Event())
                self.assertEqual(list(dest.glob("core-profile-*.json")),[first])
                self.assertEqual(recovered["file"],first.name)

    def test_expired_temporary_hold_is_not_permanent_protection(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory=Path(tmp)
            raw=marker(directory,"capture-1.bin",KILL-20)
            meta=json.loads(raw.with_suffix(".json").read_text())
            meta["oom_hold_until"]=time.time()-1
            raw.with_suffix(".json").write_text(json.dumps(meta))
            with patch.object(profiler,"MAX_RAW_FILES",0):
                profiler.prune_recordings(directory)
            self.assertFalse(raw.exists())


def successor():
    import os
    old = identity()
    ticks = int((KILL+10-old.boot_wall)*os.sysconf("SC_CLK_TCK"))
    return ProcessIdentity(BOOT, 73, ticks, old.pid_namespace, "python3", PID+10,
                           CONTAINER, KILL+15, old.boot_wall)


class StartupTests(unittest.TestCase):
    def previous(self, directory, clean=False):
        OomRecovery(directory, identity(), lambda *_: []).startup()
        raw = marker(directory, "capture-1.bin", KILL-20)
        (directory/"status.json").write_text(json.dumps({"pid":73,"ts":KILL-10,
            "oom_evidence":{"session_id":identity().session_id,"shutdown_observed":clean}}))
        return raw

    def test_runtime_archives_before_journal_constructor_prunes(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            raw = self.previous(directory)
            recovery = OomRecovery(directory, successor(), lambda *_: lines())
            original = Journal.prune
            observed = []
            def check(journal, *args, **kwargs):
                archive = directory/"oom-evidence"/("oom-"+event()["event_id"])
                self.assertTrue((archive/raw.name).exists())
                observed.append(True)
                return original(journal, *args, **kwargs)
            with patch.object(Journal,"prune",check):
                runtime = Runtime(directory, Settings(automatic_memory_profiling=False), oom_recovery=recovery)
                try:
                    self.assertTrue(observed)
                    self.assertEqual(runtime.status()["oom_evidence"]["previous_termination"],"confirmed_oom")
                    self.assertEqual(runtime.status()["oom_evidence"]["protected_incidents"],1)
                finally:
                    runtime.stop()

    def test_unavailable_kernel_source_holds_then_retry_archives(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            raw = self.previous(directory)
            available = False
            def retrieve(*args):
                return lines() if available else None
            recovery = OomRecovery(directory, successor(), retrieve)
            recovery.startup()
            self.assertEqual(recovery.status()["previous_termination"],"evidence_unavailable")
            ordinary = marker(directory, "capture-2.bin", KILL-15, session=successor().session_id)
            with patch.object(profiler,"MAX_RAW_FILES",1):
                profiler.prune_recordings(directory)
            self.assertTrue(raw.exists())
            self.assertFalse(ordinary.exists())
            available = True
            recovery.reconcile()
            self.assertEqual(recovery.status()["previous_termination"],"confirmed_oom")
            with patch.object(profiler,"MAX_RAW_FILES",0):
                profiler.prune_recordings(directory)
            self.assertFalse(raw.exists())
            self.assertTrue((directory/"oom-evidence"/("oom-"+event()["event_id"])/raw.name).exists())

    def test_retry_finishes_durable_intent_even_if_journal_later_unavailable(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory=Path(tmp)
            raw=self.previous(directory)
            available=False
            def retrieve(*args):
                return lines() if available else None
            recovery=OomRecovery(directory,successor(),retrieve)
            recovery.startup()
            available=True
            with patch("custom_components.hass_profiler.oom_evidence.os.link",side_effect=OSError("disk")):
                with self.assertRaises(OSError):
                    recovery.reconcile()
            available=False
            recovery.reconcile()
            self.assertEqual(recovery.status()["previous_termination"],"confirmed_oom")
            self.assertEqual(recovery.status()["pending_terminations"],0)
            self.assertTrue((directory/"oom-evidence"/("oom-"+event()["event_id"])/raw.name).exists())

    def test_failed_retry_does_not_enter_ordinary_maintenance(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory=Path(tmp)
            self.previous(directory)
            recovery=OomRecovery(directory,successor(),lambda *_:None)
            runtime=Runtime(directory,Settings(automatic_memory_profiling=False),oom_recovery=recovery)
            recovery.next_retry=0
            attempted=threading.Event()
            def failure():
                attempted.set()
                raise OSError("archive transaction failed")
            try:
                with patch.object(recovery,"reconcile",side_effect=failure), \
                     patch.object(runtime,"_recover"), \
                     patch.object(runtime,"_housekeep_locked") as housekeeping, \
                     patch.object(runtime,"observe") as observe, \
                     patch("custom_components.hass_profiler.runtime.INTERVAL",.05):
                    runtime.start()
                    self.assertTrue(attempted.wait(2))
                    time.sleep(.2)
                    housekeeping.assert_not_called()
                    observe.assert_not_called()
            finally:
                runtime.stop()

    def test_previous_boot_uses_its_own_journal(self):
        from dataclasses import replace
        with tempfile.TemporaryDirectory() as tmp:
            directory=Path(tmp)
            self.previous(directory)
            current=replace(successor(),boot_id="f"*32,boot_wall=KILL+5,start_ticks=100,
                            observed_at=KILL+10)
            queries=[]
            def retrieve(boot,last,end):
                queries.append((boot,last,end))
                return lines()
            recovery=OomRecovery(directory,current,retrieve)
            recovery.startup()
            self.assertEqual(queries,[(BOOT,KILL-10,KILL+5)])
            self.assertEqual(recovery.status()["previous_termination"],"confirmed_oom")

    def test_same_process_reload_and_clean_stop_do_not_archive(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            raw = self.previous(directory, clean=True)
            def forbidden(*args):
                self.fail("same process reload must not query previous death")
            same = OomRecovery(directory, identity(), forbidden)
            same.startup()
            self.assertEqual(same.status()["protected_incidents"],0)
            new = OomRecovery(directory, successor(), lambda *_: lines(comm="node-red"))
            new.startup()
            self.assertEqual(new.status()["previous_termination"],"clean_shutdown_observed")
            self.assertEqual(new.status()["protected_incidents"],0)
            self.assertNotIn("oom_hold_until", json.loads(raw.with_suffix(".json").read_text()))
