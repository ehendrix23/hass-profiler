"""Core-owned fault recorder, bounded disk checkpoint and crash-custody handoff.

The monitor owns this object. The independent App holds only the crash and
counter maps. The live queue is drained to a checksummed fixed-size disk ring
at existing monitoring intervals; no extra profiling thread is required.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
from pathlib import Path
import re
import secrets
import stat
import struct
import time

from . import fault_custody as custody, fault_evidence as evidence, profiler

LOG=logging.getLogger(__name__)
SLOT_BYTES=evidence.NATIVE_RECORD_BYTES+32
CHECKPOINT_BYTES=evidence.CAPACITY*SLOT_BYTES
MAX_SESSIONS=3
SESSION_FILE=re.compile(r"[0-9a-f]{32}\.json")
RETRY_SECONDS=60


def _sync_dir(path):
    fd=os.open(path,os.O_RDONLY|getattr(os,"O_DIRECTORY",0))
    try:os.fsync(fd)
    finally:os.close(fd)


def _private_dir(path):
    path.mkdir(mode=0o700,parents=True,exist_ok=True)
    if path.is_symlink() or not path.is_dir():raise ValueError("unsafe fault checkpoint directory")
    os.chmod(path,0o700)
    return path


class FaultStore:
    """Bounded persistent session descriptors and crash recovery owner."""
    def __init__(self,directory,*,request=custody.request):
        self.directory=directory
        self.root=_private_dir(directory/"fault-checkpoints")
        self.socket_dir=directory/"fault-custody"
        self.request=request

    def _path(self,session,suffix):
        if not isinstance(session,str) or not evidence.SESSION.fullmatch(session):raise ValueError("invalid fault session")
        return self.root/(session+suffix)

    def load(self,session):
        path=self._path(session,".json")
        if not path.exists() and not path.is_symlink():return None
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
        with os.fdopen(fd,"rb") as file:
            if not stat.S_ISREG(os.fstat(file.fileno()).st_mode):raise ValueError("invalid fault descriptor")
            raw=file.read(16385)
        if len(raw)>16384:raise ValueError("fault descriptor exceeds cap")
        value=json.loads(raw)
        if (not isinstance(value,dict) or value.get("schema")!=1 or value.get("session")!=session
                or not isinstance(value.get("boot_id"),str) or not evidence.SESSION.fullmatch(value["boot_id"])
                or not isinstance(value.get("token"),str) or not re.fullmatch(r"[0-9a-f]{64}",value["token"])
                or not isinstance(value.get("map_ids"),list) or len(value["map_ids"])!=2
                or any(type(n) is not int or n<=0 for n in value["map_ids"])
                or len(set(value["map_ids"]))!=2 or not evidence._finite(value.get("boot_wall"))
                or not isinstance(value.get("counters"),list) or len(value["counters"])!=3
                or any(type(n) is not int or n<0 for n in value["counters"])
                or max(value["counters"][1:])>value["counters"][0]):
            raise ValueError("invalid fault descriptor")
        return value

    def save(self,value):
        path=self._path(value["session"],".json")
        temp=path.with_name("."+path.name+".tmp")
        if temp.exists() or temp.is_symlink():
            if temp.is_symlink() or not temp.is_file():raise ValueError("unsafe descriptor temporary")
            temp.unlink()
        profiler._atomic_json(path,value)

    def register(self,identity,crash,counter):
        session=identity.session_id
        self.cleanup_requested()
        existing=self.load(session)
        if existing is not None:
            # Same-process reload may replace a stopped sampler, but must not
            # silently destroy an outstanding registration.
            if not (existing.get("release_requested") or existing.get("sampling_stopped")) or not self.release(session):
                raise RuntimeError("previous fault registration not released")
        if sum(bool(SESSION_FILE.fullmatch(p.name)) for p in self.root.iterdir())>=MAX_SESSIONS:
            raise RuntimeError("fault checkpoint capacity reached")
        value={"schema":1,"session":session,"boot_id":identity.boot_id,"boot_wall":identity.boot_wall,
               "token":secrets.token_hex(32),"map_ids":custody.map_ids((crash,counter)),
               "counters":[0,0,0],"release_requested":False,"sampling_stopped":False}
        # Persist the identity before registering. An interrupted handshake
        # cannot leave an unidentifiable map in custody.
        self.save(value)
        try:
            self.refresh(value,crash,counter)
            return value
        except BaseException:
            self.release(session)
            raise

    def refresh(self,value,crash,counter):
        if custody.map_ids((crash,counter))!=value["map_ids"]:raise ValueError("active fault map identity changed")
        self.request(self.socket_dir,"register",value["session"],value["token"],fds=(crash,counter))

    def checkpoint(self,value,rows,counters):
        """Write only new fixed-size records; one fsync per batch, no full rewrites."""
        if not rows and list(counters)==value["counters"]:return
        path=self._path(value["session"],".bin")
        fd=os.open(path,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
        try:
            info=os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_size not in (0,CHECKPOINT_BYTES):
                raise ValueError("invalid checkpoint file size")
            if info.st_size==0:os.ftruncate(fd,CHECKPOINT_BYTES)
            for raw in rows:
                if len(raw)!=evidence.NATIVE_RECORD_BYTES:raise ValueError("invalid live record size")
                sample=evidence.decode_record(raw)
                offset=((sample.sequence-1)%evidence.CAPACITY)*SLOT_BYTES
                prior=os.pread(fd,SLOT_BYTES,offset)
                if len(prior)==SLOT_BYTES and hashlib.sha256(prior[:-32]).digest()==prior[-32:]:
                    if struct.unpack_from("=Q",prior)[0]>sample.sequence:continue
                block=raw+hashlib.sha256(raw).digest()
                if os.pwrite(fd,block,offset)!=len(block):raise OSError("short fault checkpoint write")
            os.fsync(fd)
        finally:os.close(fd)
        _sync_dir(self.root)
        value["counters"]=list(counters)
        self.save(value)

    def read_checkpoint(self,value):
        path=self._path(value["session"],".bin")
        if not path.exists() and not path.is_symlink():return []
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
        try:
            info=os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_size!=CHECKPOINT_BYTES:raise ValueError("invalid fault checkpoint size")
            rows=[]
            for index in range(evidence.CAPACITY):
                block=os.pread(fd,SLOT_BYTES,index*SLOT_BYTES)
                if len(block)!=SLOT_BYTES or hashlib.sha256(block[:-32]).digest()!=block[-32:]:continue
                try:sample=evidence.decode_record(block[:-32])
                except ValueError:continue
                if (sample.sequence-1)%evidence.CAPACITY==index:rows.append(block[:-32])
            return rows
        finally:os.close(fd)

    def recover(self,event,old,*,force_checkpoint=False):
        """Called only after exact kernel confirmation, before archive commit."""
        value=self.load(old.session_id)
        if value is None:return "not_recorded"
        if value["boot_id"]!=old.boot_id or abs(value["boot_wall"]-old.boot_wall)>1:
            raise ValueError("fault descriptor does not match victim incarnation")
        pending=evidence.pending_artifact(self.directory,event)
        if pending is not None:
            return "checkpoint_only" if pending[1]["coverage"]=="checkpoint_only" else "complete"
        from . import fault_queues as queues
        fds=[]
        try:
            current_boot=Path("/proc/sys/kernel/random/boot_id").read_text().strip().replace("-","")
            if force_checkpoint or current_boot!=old.boot_id:raise custody.CustodyMissing("previous host boot")
            fds=self.request(self.socket_dir,"get",value["session"],value["token"],expected_ids=value["map_ids"])
        except custody.CustodyMissing:
            # The independent App or host may have restarted. The last disk
            # checkpoint is useful, but its missing final tail is unknowable.
            evidence.recover_checkpoint(self.directory,event,value["map_ids"],value["boot_wall"],
                                         self.read_checkpoint(value),tuple(value["counters"]))
            return "checkpoint_only"
        except (OSError,RuntimeError):
            # Temporary transport failure must not discard a possibly intact
            # crash map. The confirmed event/ordinary-file holds are durable.
            return "pending"
        try:
            crash,counter=fds
            queues.validate_maps(crash,counter)
            path=evidence.recover_fault_queue(self.directory,event,value["map_ids"],value["boot_wall"],
                peek=lambda:queues.queue_read(crash,pop=False),pop=lambda:queues.queue_read(crash,pop=True),
                counters=lambda:queues.read_counter(counter))
            return "complete" if path is not None else "pending"
        finally:
            for fd in fds:os.close(fd)

    def native_catalog(self,session,*,event=None):
        value=self.load(session)
        catalog=value.get("native_catalog",{}) if value else {}
        if not isinstance(catalog,dict) or len(catalog)>64:return {}
        result={k:v for k,v in catalog.items() if isinstance(k,str) and re.fullmatch(r"[0-9a-f]{40}",k)
                and isinstance(v,str) and re.fullmatch(r"[A-Za-z0-9_.+-]{1,100}",v)}
        if event is not None:
            try:
                pending=evidence.pending_artifact(self.directory,event)
                if pending is not None and profiler.can_start(profiler.memory_headroom()):
                    from .fault_native import mapped_catalog
                    _,_,rows=evidence.archived_samples(pending[0],event)
                    ids={s.native_build_id for s in rows if s.native_build_id and s.native_build_id not in result}
                    if ids:
                        mapped=mapped_catalog()
                        for build in sorted(ids):
                            if build in mapped and len(result)<64:result[build]=mapped[build]
            except (OSError,ValueError,RuntimeError):
                # Names are optional; the exact build IDs remain in the trace.
                LOG.debug("Native fault library-name resolution unavailable")
        return result

    def finish(self,event,archive):
        # Source is released only after archive validation; no new source
        # may overwrite the committed event during a cleanup retry.
        if event.get("fault_evidence") is not None:
            evidence.release_pending_artifact(self.directory,event,archive)
        self.release(event["session_id"])

    def retire_superseded(self,event):
        """The archive owner must prove the event is outside retention."""
        from .oom_evidence import superseded_by_retention
        if not superseded_by_retention(self.directory,event):raise ValueError("confirmed event is still retained")
        value=self.load(event["session_id"])
        if value is not None:
            evidence.discard_superseded_handoff(self.directory,event,value["map_ids"],value["boot_wall"])
            self.release(event["session_id"])

    def release(self,session):
        value=self.load(session)
        if value is None:return True
        value["release_requested"]=True;self.save(value)
        try:self.request(self.socket_dir,"release",session,value["token"])
        except (OSError,RuntimeError):return False
        self._path(session,".bin").unlink(missing_ok=True)
        self._path(session,".json").unlink(missing_ok=True)
        _sync_dir(self.root)
        return True

    def cleanup_requested(self):
        for path in self.root.iterdir():
            if SESSION_FILE.fullmatch(path.name):
                value=self.load(path.stem)
                if value is not None and value.get("release_requested") is True:self.release(path.stem)


def batch_context(rows, *, catalog=None):
    samples=[evidence.decode_record(raw) for raw in rows]
    if not samples:return None
    return {"type":"fault_context","basis":"sampled_fault_execution_context",
            "first_boot_ns":min(s.boot_ns for s in samples),"last_boot_ns":max(s.boot_ns for s in samples),
            **evidence.summarize_samples(samples,catalog=catalog)}


class FaultCollector:
    """Monitor-thread lifecycle. Keep the safe sampler running after Memray stops."""
    def __init__(self,store,identity,enabled,*,queue_factory=None):
        self.store=store;self.identity=identity;self.enabled=enabled
        self.queue_factory=queue_factory;self.queues=None;self.value=None
        self.next_retry=0.;self.next_refresh=0.
        self.next_poll=0.
        self.next_catalog=0.;self.catalog={}
        self.state={"status":"pending" if enabled else "disabled"}

    def _status(self,status,**fields):
        if status!=self.state.get("status") and status not in {"active","disabled","stopped","deferred_headroom"}:
            LOG.warning("Fault sampler coverage unavailable: %s",status)
        self.state={"status":status,**fields}

    def tick(self):
        if not self.enabled:return None
        now=time.monotonic()
        if self.queues is None:
            if now<self.next_retry:return None
            self.next_retry=now+RETRY_SECONDS
            if not self.identity or not self.identity.exact:
                self._status("identity_unavailable");return None
            try:
                from . import fault_kernel, fault_queues
                if not fault_kernel.supported():
                    self._status("unsupported_build");return None
                if not profiler.can_start(profiler.memory_headroom()):
                    self._status("deferred_headroom");return None
                if not (self.store.socket_dir/custody.SOCKET_NAME).is_socket():
                    self._status("custodian_unavailable");return None
                def register(crash,counter):self.value=self.store.register(self.identity,crash,counter)
                q=(self.queue_factory or fault_queues.FaultQueues)(register)
                q.start();self.queues=q;self.next_refresh=now+RETRY_SECONDS
                self._status("active",custody="registered",checkpoint="pending",
                             minor_sample_period=fault_queues.MINOR_PERIOD,major_sample_period=fault_queues.MAJOR_PERIOD)
            except (OSError,ValueError,RuntimeError,AttributeError,ImportError):
                self._status("start_failed")
                if self.value is not None:
                    try:self.store.release(self.identity.session_id)
                    except (OSError,ValueError,RuntimeError):pass
                self.value=None
                return None
        from . import fault_queues
        q=self.queues
        if now<self.next_poll:return None
        self.next_poll=now+15
        if now>=self.next_refresh:
            self.next_refresh=now+RETRY_SECONDS
            try:
                self.store.refresh(self.value,q.crash,q.counter)
                self.store.cleanup_requested()
                self.state={**self.state,"custody":"registered"}
            except (OSError,ValueError,RuntimeError):self.state={**self.state,"custody":"unavailable"}
        try:
            # Bound inherited-event growth as well as initial attachment.
            fault_queues.task_snapshot()
            rows=fault_queues.drain_live(q.live)
            counts=fault_queues.read_counter(q.counter)
            if now>=self.next_catalog and profiler.can_start(profiler.memory_headroom()):
                self.next_catalog=now+60
                from .fault_native import mapped_catalog
                self.catalog=mapped_catalog()
            known=self.store.native_catalog(self.identity.session_id)
            updated=False
            for raw in rows:
                build=evidence.decode_record(raw).native_build_id
                if build and build in self.catalog and build not in known and len(known)<64:
                    known[build]=self.catalog[build];updated=True
            if updated:self.value["native_catalog"]=known
            self.store.checkpoint(self.value,rows,counts)
            self.state={**self.state,"checkpoint":"durable" if counts[0] else "empty","attempted":counts[0],
                        "crash_publication_failures":counts[1],"live_publication_failures":counts[2]}
            result=batch_context(rows,catalog=known)
            if result:
                result.update(session_id=self.identity.session_id,boot_wall=self.identity.boot_wall,
                              minor_sample_period=fault_queues.MINOR_PERIOD,major_sample_period=fault_queues.MAJOR_PERIOD)
            return result
        except RuntimeError:
            q.stop_sampling()
            self.state={**self.state,"status":"thread_inventory_limit","checkpoint":"failed"}
            return None
        except (OSError,ValueError):
            self.state={**self.state,"checkpoint":"failed"}
            return None

    def stop(self):
        q=self.queues
        if q is None:return
        from . import fault_queues
        try:
            q.stop_sampling()
            self.store.checkpoint(self.value,fault_queues.drain_live(q.live),fault_queues.read_counter(q.counter))
            # Keep the last checkpoint and independent maps until a later
            # incarnation reconciles the termination. OOM during shutdown
            # must not lose the evidence just because unload has started.
            self.value["sampling_stopped"]=True
            self.store.save(self.value)
        except (OSError,ValueError,RuntimeError):
            LOG.warning("Fault sampler final checkpoint/custody release incomplete")
        finally:
            q.close();self.queues=None;self.value=None
            self.state={"status":"stopped"}
