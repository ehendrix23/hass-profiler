"""Production collector persistence, reconciliation and incident integration."""
from collections import deque
from dataclasses import replace, asdict
from datetime import datetime
import json
import os
from pathlib import Path
import struct
import tempfile
import time
import unittest
from unittest.mock import patch

from custom_components.hass_profiler import fault_evidence as evidence, fault_custody as custody, profiler
from custom_components.hass_profiler.fault_collector import FaultStore, FaultCollector, CHECKPOINT_BYTES, SLOT_BYTES
from custom_components.hass_profiler.oom_startup import OomRecovery
from custom_components.hass_profiler.oom_evidence import ProcessIdentity, archive_confirmed_oom, classify_kernel_oom, prune_archives
from custom_components.hass_profiler.runtime import Runtime, Settings
from test_oom_evidence import identity,event,lines,marker,KILL,BOOT,successor
from test_fault_evidence import record


def native_record(seq,**kwargs):
    return record(seq,**kwargs)+struct.pack("=i20sQq",1,b"x"*20,1234,32)


def descriptor(old):
    return {"schema":1,"session":old.session_id,"boot_id":old.boot_id,"boot_wall":old.boot_wall,
            "token":"a"*64,"map_ids":[11,12],"counters":[0,0,0],"release_requested":False,"sampling_stopped":False}


class CollectorTests(unittest.TestCase):
    def test_confirmed_raw_archive_survives_rotation_before_fault_custody_returns(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory=Path(tmp)
            boot=Path("/proc/sys/kernel/random/boot_id").read_text().strip().replace("-","")
            old=replace(identity(),boot_id=boot)
            newer=replace(old,start_ticks=old.start_ticks+6000,host_pid=old.host_pid+1,observed_at=KILL+10)
            current=replace(newer,start_ticks=newer.start_ticks+6000,host_pid=newer.host_pid+1,observed_at=KILL+70)
            confirmed=classify_kernel_oom(old,boot,KILL-10,KILL+10,lines())
            available=False
            def request(*args,**kwargs):
                if args[1]=="get":
                    if not available:raise OSError("temporary custody failure")
                    raise custody.CustodyMissing("custody lost after restart")
                return {"ok":True}
            store=FaultStore(directory,request=request)
            value=descriptor(old);store.save(value);store.checkpoint(value,[native_record(1)],(1,0,0))
            raws=[marker(directory,f"capture-{i}.bin",KILL-100+i,KILL-20+i,session=old.session_id,incident=True) for i in (1,2)]
            for i in (3,4):marker(directory,f"capture-{i}.bin",KILL+20+i,KILL+30+i,session=newer.session_id,incident=True)
            for i in range(5,11):marker(directory,f"capture-{i}.bin",KILL+60+i,KILL+65+i,session=current.session_id,incident=True)
            for path in (directory/"memray").glob("*.bin"):os.utime(path,(KILL+int(path.stem.split("-")[1]),)*2)
            recovery=OomRecovery(directory,current,lambda *_:None,fault_store=store)
            expiry=time.time()+3600
            recovery.pending=[{"identity":asdict(old),"last_alive":KILL-10,"next_started":KILL+10,"expires_at":expiry,"shutdown_observed":False,"confirmed_event":confirmed},
                              {"identity":asdict(newer),"last_alive":KILL+45,"next_started":KILL+60,"expires_at":expiry,"shutdown_observed":False}]
            recovery._persist();recovery.startup()
            profiler.prune_recordings(directory)
            archive=directory/"oom-evidence"/("oom-"+confirmed["event_id"])
            self.assertTrue(all((archive/raw.name).is_file() for raw in raws))
            self.assertFalse(any(raw.exists() for raw in raws))
            self.assertEqual(json.loads((archive/"manifest.json").read_text())["fault_recovery_status"],"pending")
            self.assertIsNotNone(store.load(old.session_id))
            available=True
            # Interrupt after linking the recovered artifact, before the
            # pending manifest advances. The original rolling files are
            # already gone; restart must complete from the protected archive.
            write=profiler._atomic_json
            def interrupt_completion(path,value):
                if path==archive/"manifest.json" and value.get("fault_evidence"):
                    path.with_name(".manifest.json.tmp").write_bytes(b"interrupted write")
                    raise OSError("interrupted fault-manifest completion")
                return write(path,value)
            with patch.object(profiler,"_atomic_json",side_effect=interrupt_completion):
                with self.assertRaises(OSError):OomRecovery(directory,current,lambda *_:None,fault_store=store).startup()
            self.assertTrue((archive/evidence.ARTIFACT_NAME).is_file())
            self.assertEqual(json.loads((archive/"manifest.json").read_text())["fault_recovery_status"],"pending")
            self.assertIsNotNone(store.load(old.session_id))
            resumed=OomRecovery(directory,current,lambda *_:None,fault_store=store);resumed.startup()
            manifest=json.loads((archive/"manifest.json").read_text())
            self.assertEqual(manifest["fault_evidence"]["coverage"],"checkpoint_only")
            self.assertEqual(manifest["fault_recovery_status"],"checkpoint_only")
            self.assertEqual(len(manifest["recordings"]),2)
            self.assertTrue(all((archive/raw.name).is_file() for raw in raws))
            self.assertIsNone(store.load(old.session_id))
            self.assertFalse((archive/".manifest.json.tmp").exists())
            self.assertEqual(resumed.status()["pending_terminations"],1)

    def test_pending_fault_handoff_retired_only_after_two_newer_confirmed_archives(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory=Path(tmp)
            boot=Path("/proc/sys/kernel/random/boot_id").read_text().strip().replace("-","")
            old=replace(identity(),boot_id=boot)
            confirmed=classify_kernel_oom(old,boot,KILL-10,KILL+10,lines())
            released=[]
            def request(*args,**kwargs):
                if args[1]=="get":raise OSError("custody unavailable")
                if args[1]=="release":released.append(args[2])
                return {"ok":True}
            store=FaultStore(directory,request=request)
            value=descriptor(old);store.save(value);store.checkpoint(value,[native_record(1)],(1,0,0))
            # A bounded, interrupted kernel drain has already written a row.
            row=native_record(1)
            with self.assertRaises(OSError):
                evidence.recover_fault_queue(directory,confirmed,value["map_ids"],old.boot_wall,
                    peek=lambda:row,pop=lambda:(_ for _ in ()).throw(OSError("interrupted pop")),counters=lambda:(1,0,0))
            raw=marker(directory,"capture-1.bin",KILL-60,KILL-20,session=old.session_id,incident=True)
            recovery=OomRecovery(directory,replace(successor(),boot_id=boot),lambda *_:None,fault_store=store)
            def pending(who,ev):return {"identity":asdict(who),"last_alive":ev["timestamp"]-5,"next_started":ev["timestamp"]+5,
                                        "expires_at":time.time()+3600,"shutdown_observed":False,"confirmed_event":ev}
            recovery.pending=[pending(old,confirmed)];recovery._persist();recovery.startup()
            archive=directory/"oom-evidence"/("oom-"+confirmed["event_id"])
            self.assertTrue((archive/raw.name).exists())
            partial,=(directory/"fault-evidence-pending").glob("*.partial")
            for i in (1,2):
                newer=replace(old,host_pid=old.host_pid+i,start_ticks=old.start_ticks+i)
                timestamp=KILL+60*i
                stamp=datetime.fromtimestamp(timestamp).astimezone().isoformat(sep=" ",timespec="milliseconds")
                ev=classify_kernel_oom(newer,boot,timestamp-5,timestamp+5,lines(pid=newer.host_pid,stamp=stamp))
                recovery.pending.append(pending(newer,ev));recovery._persist();recovery.reconcile()
                self.assertEqual(archive.exists(),i==1)
                self.assertEqual(partial.exists(),i==1)
                self.assertEqual(store.load(old.session_id) is not None,i==1)
                self.assertEqual(old.session_id in released,i==2)
            self.assertEqual(recovery.status()["pending_terminations"],0)
            self.assertEqual(prune_archives(directory)["protected_incidents"],2)

    def test_nonfatal_fault_library_survives_live_checkpoint_rotation(self):
        from custom_components.hass_profiler import fault_queues
        class Queues:
            live=3;counter=4;crash=5
            def stop_sampling(self):pass
            def close(self):pass
        with tempfile.TemporaryDirectory() as tmp:
            directory=Path(tmp);old=identity();store=FaultStore(directory,request=lambda *_args,**_kw:{"ok":True})
            value=descriptor(old);store.save(value)
            collector=FaultCollector(store,old,True);collector.value=value;collector.queues=Queues()
            collector.next_refresh=collector.next_catalog=float("inf")
            actor="/usr/local/lib/python3.14/site-packages/known_fault_library/actor.py"
            rows=[native_record(i,frames=(actor,"","")) for i in range(1,65)]
            runtime=Runtime(directory,Settings(automatic_memory_profiling=False))
            try:
                with patch.object(fault_queues,"task_snapshot",return_value={1:1}),patch.object(fault_queues,"drain_live",return_value=rows),patch.object(fault_queues,"read_counter",return_value=(64,0,0)):
                    runtime._record_fault_context(collector.tick())
                journal=runtime.detector.journal.active
                later=[native_record(i,frames=("/tmp/site-packages/other_library/work.py","","")) for i in range(65,65+evidence.CAPACITY)]
                store.checkpoint(value,later,(64+evidence.CAPACITY,0,0))
                self.assertFalse(any(actor in evidence.decode_record(raw).frames for raw in store.read_checkpoint(value)))
                persisted=[json.loads(line) for line in journal.read_text().splitlines() if json.loads(line).get("type")=="fault_context"]
                self.assertEqual(persisted[0]["library_contexts"],[{"name":"known_fault_library","samples":64}])
                self.assertEqual(persisted[0]["unassigned_integration_samples"],64)
                self.assertEqual(persisted[0]["no_python_context"],0)
                self.assertFalse(persisted[0]["integration_contexts"])
            finally:runtime.stop()

    def test_delayed_older_confirmation_finishes_before_retention_eviction(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory=Path(tmp);old=identity();store=FaultStore(directory,request=lambda *_args,**_kw: {"ok":True})
            value=descriptor(old);store.save(value)
            store.checkpoint(value,[native_record(1)],(1,0,0))
            raw=marker(directory,"capture-1.bin",KILL-60,KILL-20,incident=True)
            later_archives=[]
            for i in (1,2):
                newer=replace(old,host_pid=old.host_pid+i,start_ticks=old.start_ticks+i)
                timestamp=KILL+60*i
                stamp=datetime.fromtimestamp(timestamp).astimezone().isoformat(sep=" ",timespec="milliseconds")
                confirmed=classify_kernel_oom(newer,BOOT,timestamp-5,timestamp+5,lines(pid=newer.host_pid,stamp=stamp))
                self.assertIsNotNone(confirmed)
                later_archives.append(archive_confirmed_oom(directory,confirmed,[]))
            # The oldest termination had a durable confirmation while its
            # fault handoff was pending. Both newer archives have committed.
            recovery=OomRecovery(directory,successor(),lambda *_:None,fault_store=store)
            recovery.pending=[{"identity":asdict(old),"last_alive":KILL-10,"next_started":KILL+10,
                               "expires_at":time.time()-1,"shutdown_observed":False,"confirmed_event":event()}]
            recovery._persist()
            resumed=OomRecovery(directory,successor(),lambda *_:None,fault_store=store)
            resumed.startup()
            self.assertEqual(resumed.status()["pending_terminations"],0)
            self.assertIsNone(store.load(old.session_id))
            self.assertIsNone(evidence.pending_artifact(directory,event()))
            self.assertTrue(raw.exists())
            self.assertTrue(all(path.exists() for path in later_archives))
            self.assertEqual(prune_archives(directory)["protected_incidents"],2)
            self.assertFalse((directory/"oom-evidence"/("oom-"+event()["event_id"])).exists())

    def test_same_incarnation_reload_preserves_earlier_fault_lifetime(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory=Path(tmp);old=identity();store=FaultStore(directory,request=lambda *_args,**_kw: {"ok":True})
            OomRecovery(directory,old,lambda *_:[]).startup()
            value=descriptor(old);store.save(value)
            early=KILL-100
            store.checkpoint(value,[native_record(1,boot_ns=int((early-old.boot_wall)*1e9))],(1,0,0))
            # A reload of the integration is not a new Core process, even
            # if the replacement fault sampler cannot start immediately.
            reload=replace(old,observed_at=KILL-30)
            OomRecovery(directory,reload,lambda *_:[],fault_store=store).startup()
            (directory/"status.json").write_text(json.dumps({"ts":KILL-10,"oom_evidence":{"session_id":old.session_id}}))
            recovery=OomRecovery(directory,successor(),lambda *_:lines(),fault_store=store)
            recovery.startup()
            archive=directory/"oom-evidence"/("oom-"+event()["event_id"])
            manifest=json.loads((archive/"manifest.json").read_text())
            self.assertEqual(manifest["session_observed_at"],old.observed_at)
            self.assertEqual(manifest["fault_evidence"]["retained"],1)
            self.assertEqual(evidence.archived_samples(archive/evidence.ARTIFACT_NAME,manifest)[2][0].boot_ns,
                             int((early-old.boot_wall)*1e9))

    def test_restart_after_archive_commit_before_custody_release(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory=Path(tmp);old=identity();store=FaultStore(directory,request=lambda *_args,**_kw: {"ok":True})
            value=descriptor(old);store.save(value)
            store.checkpoint(value,[native_record(1)],(1,0,0))
            for i in (1,2):
                newer=replace(old,host_pid=old.host_pid+i,start_ticks=old.start_ticks+i)
                timestamp=KILL+60*i
                stamp=datetime.fromtimestamp(timestamp).astimezone().isoformat(sep=" ",timespec="milliseconds")
                confirmed=classify_kernel_oom(newer,BOOT,timestamp-5,timestamp+5,lines(pid=newer.host_pid,stamp=stamp))
                archive_confirmed_oom(directory,confirmed,[])
            recovery=OomRecovery(directory,successor(),lambda *_:None,fault_store=store)
            recovery.pending=[{"identity":asdict(old),"last_alive":KILL-10,"next_started":KILL+10,
                               "expires_at":time.time()-1,"shutdown_observed":False,"confirmed_event":event()}]
            recovery._persist()
            finish=store.finish
            def interrupt(confirmed,archive):
                if confirmed["session_id"]==old.session_id:
                    self.assertTrue((archive/evidence.ARTIFACT_NAME).is_file())
                    raise OSError("interrupted after archive commit")
                finish(confirmed,archive)
            with patch.object(store,"finish",side_effect=interrupt):
                with self.assertRaises(OSError):recovery.startup()
            self.assertIsNotNone(evidence.pending_artifact(directory,event()))
            self.assertIsNotNone(store.load(old.session_id))
            resumed=OomRecovery(directory,successor(),lambda *_:None,fault_store=store)
            resumed.startup()
            self.assertEqual(resumed.status()["pending_terminations"],0)
            self.assertIsNone(evidence.pending_artifact(directory,event()))
            self.assertIsNone(store.load(old.session_id))
            self.assertEqual(prune_archives(directory)["protected_incidents"],2)

    def test_disk_ring_wrap_and_checkpoint_only_recovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory=Path(tmp);old=identity();store=FaultStore(directory,request=lambda *_args,**_kw:None)
            value=descriptor(old);store.save(value)
            store.checkpoint(value,[native_record(1),native_record(2)],(2,0,0))
            store.checkpoint(value,[native_record(evidence.CAPACITY+1)],(evidence.CAPACITY+1,0,0))
            path=store.root/(old.session_id+".bin")
            self.assertEqual(path.stat().st_size,CHECKPOINT_BYTES)
            rows=store.read_checkpoint(value)
            self.assertEqual({evidence.decode_record(r).sequence for r in rows},{2,evidence.CAPACITY+1})
            # Torn slot is not silently accepted or assigned to a stale owner.
            with path.open("r+b") as f:f.seek(SLOT_BYTES+100);f.write(b"bad")
            self.assertEqual(len(store.read_checkpoint(value)),1)
            self.assertEqual(store.recover(event(),old,force_checkpoint=True),"checkpoint_only")
            source,info=evidence.pending_artifact(directory,event())
            self.assertEqual(info["coverage"],"checkpoint_only")
            self.assertEqual(info["retained"],1)
            samples=evidence.archived_samples(source,event())[2]
            self.assertEqual(samples[0].native_build_id,(b"x"*20).hex())
            self.assertEqual(samples[0].native_offset,1234)

    def test_confirmed_recovery_retry_survives_unavailable_journal(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory=Path(tmp);old=identity();calls=[];available=False
            def request(_directory,action,session,token,**kwargs):
                calls.append(action)
                if action=="get":
                    if not available:raise OSError("temporary socket failure")
                    raise custody.CustodyMissing("custodian restarted")
                return {"ok":True}
            store=FaultStore(directory,request=request)
            value=descriptor(old);store.save(value);store.checkpoint(value,[native_record(1)],(1,0,0))
            OomRecovery(directory,old,lambda *_:[]).startup()
            raw=marker(directory,"capture-1.bin",KILL-60,KILL-20,incident=True)
            (directory/"status.json").write_text(json.dumps({"ts":KILL-10,"oom_evidence":{"session_id":old.session_id}}))
            # The fixture's boot ID intentionally differs from this machine;
            # emulate the matching boot while testing the transport retry.
            original=Path.read_text
            def boot_read(path,*args,**kw):
                if str(path)=="/proc/sys/kernel/random/boot_id":return BOOT
                return original(path,*args,**kw)
            recovery=OomRecovery(directory,successor(),lambda *_:lines(),fault_store=store)
            with patch.object(Path,"read_text",boot_read):
                recovery.startup()
                self.assertEqual(recovery.status()["previous_termination"],"confirmed_oom_fault_recovery_pending")
                self.assertTrue(raw.exists())
                self.assertTrue(recovery.pending[0]["confirmed_event"])
                available=True
                # A fresh instance resumes the durable positive event; no
                # successful second journal query is necessary.
                resumed=OomRecovery(directory,successor(),lambda *_:None,fault_store=store)
                resumed.startup()
            self.assertEqual(resumed.status()["previous_termination"],"confirmed_oom")
            archive=directory/"oom-evidence"/("oom-"+event()["event_id"])
            manifest=json.loads((archive/"manifest.json").read_text())
            self.assertEqual(manifest["fault_evidence"]["coverage"],"checkpoint_only")
            self.assertEqual(manifest["fault_context"]["integration_contexts"][0]["name"],"custom:fault_owner")
            self.assertIsNone(store.load(old.session_id))
            self.assertIn("release",calls)

    def test_runtime_fault_burst_opens_and_persists_incident(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory=Path(tmp);runtime=Runtime(directory,Settings(automatic_memory_profiling=False))
            try:
                context={"type":"fault_context","minor_samples":64,"major_samples":0,"samples":64,
                         "integration_contexts":[{"name":"custom:actor","samples":64}]}
                runtime._record_fault_context(context)
                journal=runtime.detector.journal.active
                self.assertIsNotNone(journal)
                rows=[json.loads(line) for line in journal.read_text().splitlines()]
                self.assertTrue(any(row.get("type")=="fault_context" and row.get("samples")==64 for row in rows))
            finally:runtime.stop()

    def test_graceful_stop_keeps_evidence_until_classified(self):
        from custom_components.hass_profiler import fault_queues
        class Queues:
            live=3;counter=4
            def stop_sampling(self):pass
            def close(self):pass
        with tempfile.TemporaryDirectory() as tmp:
            store=FaultStore(Path(tmp),request=lambda *_args,**_kw:None)
            value=descriptor(identity());store.save(value)
            collector=FaultCollector(store,identity(),True)
            collector.queues=Queues();collector.value=value
            with patch.object(fault_queues,"drain_live",return_value=[native_record(1)]),patch.object(fault_queues,"read_counter",return_value=(1,0,0)):
                collector.stop()
            self.assertTrue(store.load(identity().session_id)["sampling_stopped"])
            self.assertEqual(len(store.read_checkpoint(value)),1)
            self.assertIsNone(collector.queues)
