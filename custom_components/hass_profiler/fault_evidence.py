"""Bounded durable handoff of sampled page-fault context after a confirmed OOM.

This module does not enable a kernel sampler, acquire privileges, or inspect
live process memory. It owns only the validated on-disk representation and
the non-destructive-to-durable handoff from an already retained, dead queue.
"""
from __future__ import annotations

import base64
from collections import Counter
from dataclasses import dataclass
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat
import struct
import time
from typing import Callable

from .memray_analysis import integration_owner

CAPACITY = 1024
PATH_BYTES = 128
FRAME_COUNT = 3
RECORD_BYTES = 24 + PATH_BYTES * FRAME_COUNT
NATIVE_RECORD_BYTES = RECORD_BYTES + 40
MAX_ARTIFACT_BYTES = 768 * 1024
MAX_LINE_BYTES = 1024
MAX_PENDING = 2
ARTIFACT_NAME = "fault-samples.jsonl"
SESSION = re.compile(r"[0-9a-f]{32}")
PENDING_NAME = re.compile(r"fault-[0-9a-f]{32}\.jsonl(?:\.partial)?")


@dataclass(frozen=True, slots=True)
class FaultSample:
    sequence: int
    boot_ns: int
    tid: int
    kind: int
    frames: tuple[str, ...]
    native_build_id: str | None = None
    native_offset: int | None = None


def decode_record(raw: bytes) -> FaultSample:
    """Decode only a complete, fixed-layout sample; paths are not ownership."""
    if not isinstance(raw,bytes) or len(raw) not in (RECORD_BYTES,NATIVE_RECORD_BYTES):
        raise ValueError("invalid fault record length")
    sequence, stamp, tid, kind=struct.unpack_from("=QQII",raw)
    if not sequence or not stamp or not tid or kind not in (1,2):
        raise ValueError("invalid fault record fields")
    frames=[]
    for i in range(FRAME_COUNT):
        block=raw[24+i*PATH_BYTES:24+(i+1)*PATH_BYTES]
        value, sep, _=block.partition(b"\0")
        if not sep:
            raise ValueError("unterminated fault frame")
        frame=value.decode("ascii",errors="strict")
        if any(ord(c)<32 or ord(c)==127 for c in frame):
            raise ValueError("invalid fault frame characters")
        frames.append(frame)
    build_id=offset=None
    if len(raw)==NATIVE_RECORD_BYTES:
        status,binary,position,result=struct.unpack_from("=i20sQq",raw,RECORD_BYTES)
        if result==32 and status==1 and any(binary):
            build_id=binary.hex();offset=position
    return FaultSample(sequence,stamp,tid,kind,tuple(frames),build_id,offset)


def _finite(value):
    return type(value) in (float,int) and math.isfinite(value)


def _identity(event, map_ids, boot_wall):
    if (not isinstance(event,dict) or event.get("classification")!="confirmed_oom"
            or not isinstance(event.get("session_id"),str) or not SESSION.fullmatch(event["session_id"])
            or not isinstance(event.get("boot_id"),str) or not SESSION.fullmatch(event["boot_id"])
            or not isinstance(event.get("event_id"),str) or not SESSION.fullmatch(event["event_id"])
            or not _finite(event.get("timestamp")) or not _finite(boot_wall)
            or not _finite(event.get("session_observed_at"))
            or not 0 < boot_wall < event["timestamp"] or not isinstance(map_ids,(list,tuple))
            or not boot_wall <= event["session_observed_at"] <= event["timestamp"]
            or len(map_ids)!=2 or any(type(v) is not int or v<=0 for v in map_ids)
            or len(set(map_ids))!=2):
        raise ValueError("fault evidence requires exact confirmed event and map identity")
    return {"schema":1,"session_id":event["session_id"],"boot_id":event["boot_id"],
            "event_id":event["event_id"],"kill_at":event["timestamp"],"boot_wall":boot_wall,
            "session_observed_at":event["session_observed_at"],"map_ids":list(map_ids),"clock":"boottime_ns"}


def _root(directory):
    root=directory/"fault-evidence-pending"
    root.mkdir(mode=0o700,parents=True,exist_ok=True)
    if root.is_symlink() or not root.is_dir():
        raise ValueError("unsafe fault evidence directory")
    os.chmod(root,0o700)
    return root


def _sync_dir(path):
    fd=os.open(path,os.O_RDONLY|getattr(os,"O_DIRECTORY",0))
    try:os.fsync(fd)
    finally:os.close(fd)


def _line(value):
    raw=(json.dumps(value,separators=(",",":"),allow_nan=False)+"\n").encode()
    if len(raw)>MAX_LINE_BYTES:
        raise ValueError("fault evidence row exceeds cap")
    return raw


def _validate_sample(sample, header, total):
    if sample.sequence>total:
        raise ValueError("sample exceeds recorded sequence counter")
    # Wall-clock conversion is correlation only. A sample beyond the kill
    # time (with one-second allowance for journal precision) is not evidence
    # of this event. Boot/session/map identity must match independently.
    if not (header["session_observed_at"]-header["boot_wall"]-1 <= sample.boot_ns/1e9
            <= header["kill_at"]-header["boot_wall"]+1):
        raise ValueError("sample outside confirmed process lifetime")


def _read(path, *, repair_tail=False):
    flags=os.O_RDWR if repair_tail else os.O_RDONLY
    fd=os.open(path,flags|getattr(os,"O_NOFOLLOW",0))
    with os.fdopen(fd,"r+b" if repair_tail else "rb") as file:
        info=os.fstat(file.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size>MAX_ARTIFACT_BYTES:
            raise ValueError("invalid fault evidence size")
        header=None;records={};final=None
        while True:
            start=file.tell();raw=file.readline(MAX_LINE_BYTES+1)
            if not raw:break
            if len(raw)>MAX_LINE_BYTES:
                raise ValueError("fault evidence row exceeds cap")
            if not raw.endswith(b"\n"):
                if not repair_tail:
                    raise ValueError("incomplete fault evidence tail")
                # A partial append cannot have been acknowledged by a pop.
                file.truncate(start);file.flush();os.fsync(file.fileno());break
            row=json.loads(raw)
            if not isinstance(row,dict):raise ValueError("invalid fault evidence row")
            if header is None:
                header=row
                if row.get("type")!="header" or row.get("schema")!=1:
                    raise ValueError("invalid fault evidence header")
                continue
            if final is not None:
                raise ValueError("data after fault evidence completion")
            if row.get("type")=="complete":
                final=row;continue
            if row.get("type")!="sample" or len(records)>=CAPACITY:
                raise ValueError("invalid fault sample inventory")
            sample_raw=base64.b64decode(row["record"],validate=True)
            if hashlib.sha256(sample_raw).hexdigest()!=row.get("sha256"):
                raise ValueError("fault evidence sample checksum mismatch")
            sample=decode_record(sample_raw)
            if sample.sequence in records:
                raise ValueError("duplicate durable fault sample")
            records[sample.sequence]=sample_raw
        if header is None:
            return None,records,final
        if final is not None:
            total,failed,live_failed=(final.get(k) for k in ("attempted","crash_publication_failures","live_publication_failures"))
            if (any(type(v) is not int or v<0 for v in (total,failed,live_failed))
                    or failed>total or live_failed>total or final.get("retained")!=len(records)
                    or final.get("not_retained")!=total-len(records)
                    or len(records)>total-failed):
                raise ValueError("invalid fault evidence completion counts")
            for sample_raw in records.values():_validate_sample(decode_record(sample_raw),header,total)
        return header,records,final


def _append(path,value):
    raw=_line(value)
    fd=os.open(path,os.O_WRONLY|os.O_APPEND|getattr(os,"O_NOFOLLOW",0))
    with os.fdopen(fd,"ab") as file:
        if os.fstat(file.fileno()).st_size+len(raw)>MAX_ARTIFACT_BYTES:
            raise ValueError("fault evidence exceeds cap")
        file.write(raw);file.flush();os.fsync(file.fileno())


def recover_fault_queue(directory:Path,event:dict,map_ids,boot_wall:float,*,
                        peek:Callable[[],bytes|None],pop:Callable[[],bytes|None],
                        counters:Callable[[],tuple[int,int,int]],budget_seconds:float=5.0):
    """Drain a confirmed dead producer with durable write-before-pop ordering.

    A timed-out caller keeps the same queue in custody and retries later.
    The caller must retain custody until a completed artifact is committed
    into the OOM archive. A live queue is never eligible for this operation.
    """
    header={"type":"header",**_identity(event,map_ids,boot_wall)}
    root=_root(directory)
    complete=root/f"fault-{header['session_id']}.jsonl"
    path=complete.with_name(complete.name+".partial")
    if complete.exists() or complete.is_symlink():
        artifact_info(complete,event)
        old,_,_=_read(complete)
        if old!=header:raise ValueError("fault evidence map mismatch")
        return complete
    if not path.exists() and not path.is_symlink():
        if sum(bool(PENDING_NAME.fullmatch(p.name)) for p in root.iterdir())>=MAX_PENDING:
            raise ValueError("pending fault evidence capacity reached")
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,"O_NOFOLLOW",0),0o600)
        with os.fdopen(fd,"wb") as file:
            file.write(_line(header));file.flush();os.fsync(file.fileno())
        _sync_dir(root)
    old,records,final=_read(path,repair_tail=True)
    if old is None:
        # Only an interrupted initial header write can leave an empty file;
        # no destructive read was possible before the header was durable.
        _append(path,header);old=header
    if old!=header:
        raise ValueError("fault evidence session or map mismatch")
    if final is not None:
        os.replace(path,complete);_sync_dir(root)
        return complete
    total,failed,live_failed=counters()
    if (any(type(v) is not int or v<0 for v in (total,failed,live_failed))
            or failed>total or live_failed>total):
        raise ValueError("invalid kernel fault counters")
    deadline=time.monotonic()+max(0,budget_seconds)
    for _ in range(CAPACITY+1):
        if time.monotonic()>=deadline:
            return None
        raw=peek()
        if raw is None:
            if counters()!=(total,failed,live_failed):
                raise ValueError("fault producer still active")
            if len(records)>total-failed:
                raise ValueError("fault queue counter mismatch")
            _append(path,{"type":"complete","attempted":total,"crash_publication_failures":failed,
                          "live_publication_failures":live_failed,"retained":len(records),
                          "not_retained":total-len(records)})
            os.replace(path,complete);_sync_dir(root)
            return complete
        sample=decode_record(raw);_validate_sample(sample,header,total)
        if sample.sequence in records:
            if records[sample.sequence]!=raw:raise ValueError("conflicting sample sequence")
        else:
            if len(records)>=CAPACITY:raise ValueError("fault queue exceeds capacity")
            _append(path,{"type":"sample","record":base64.b64encode(raw).decode("ascii"),
                          "sha256":hashlib.sha256(raw).hexdigest()})
            records[sample.sequence]=raw
        # Even a crash here cannot lose this sample. On retry, the existing
        # byte-exact row makes the pending pop idempotent.
        if pop()!=raw:
            raise ValueError("fault queue changed during dead-producer recovery")
    raise ValueError("fault queue exceeds capacity")


def recover_checkpoint(directory:Path,event:dict,map_ids,boot_wall:float,rows,counters):
    """Seal the last durable disk observations when kernel custody is lost.

    Never represent a checkpoint as the final kernel queue. Include already
    fsynced recovery rows, if any, and explicitly mark the unknown final tail.
    """
    header={"type":"header",**_identity(event,map_ids,boot_wall)}
    root=_root(directory)
    complete=root/f"fault-{header['session_id']}.jsonl"
    partial=complete.with_name(complete.name+".partial")
    if complete.exists() or complete.is_symlink():
        artifact_info(complete,event)
        return complete
    records={}
    if partial.exists() or partial.is_symlink():
        old,records,final=_read(partial,repair_tail=True)
        if old is not None and old!=header:raise ValueError("checkpoint identity mismatch")
        if final is not None:
            os.replace(partial,complete);_sync_dir(root);return complete
    elif sum(bool(PENDING_NAME.fullmatch(p.name)) for p in root.iterdir())>=MAX_PENDING:
        raise ValueError("pending fault evidence capacity reached")
    total,failed,live_failed=counters
    if any(type(v) is not int or v<0 for v in counters) or failed>total or live_failed>total:
        raise ValueError("invalid checkpoint counters")
    for raw in rows:
        sample=decode_record(raw)
        if sample.sequence in records and records[sample.sequence]!=raw:
            raise ValueError("conflicting checkpoint sample")
        records[sample.sequence]=raw
    # A partial final-queue drain may contain samples newer than the last
    # live checkpoint. Its sequence counter is only a lower bound here.
    total=max(total,max(records,default=0),len(records)+failed)
    for raw in records.values():_validate_sample(decode_record(raw),header,total)
    selected=sorted(records.values(),key=lambda raw:(decode_record(raw).boot_ns,decode_record(raw).sequence))[-CAPACITY:]
    # Keep the old partial intact until the replacement is durable. This
    # temp is bounded and owned; a failed write is safely retried.
    temp=complete.with_name(complete.name+".checkpoint.tmp")
    if temp.exists() or temp.is_symlink():
        if temp.is_symlink() or not temp.is_file():raise ValueError("unsafe checkpoint temporary")
        temp.unlink()
    fd=os.open(temp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,"O_NOFOLLOW",0),0o600)
    try:
        with os.fdopen(fd,"wb") as file:
            file.write(_line(header))
            for raw in selected:
                file.write(_line({"type":"sample","record":base64.b64encode(raw).decode("ascii"),"sha256":hashlib.sha256(raw).hexdigest()}))
            file.write(_line({"type":"complete","attempted":total,"crash_publication_failures":failed,
                              "live_publication_failures":live_failed,"retained":len(selected),
                              "not_retained":total-len(selected),"coverage":"checkpoint_only"}))
            if file.tell()>MAX_ARTIFACT_BYTES:raise ValueError("checkpoint artifact exceeds cap")
            file.flush();os.fsync(file.fileno())
        os.replace(temp,complete);_sync_dir(root)
        partial.unlink(missing_ok=True);_sync_dir(root)
    finally:temp.unlink(missing_ok=True)
    return complete


def artifact_info(path:Path,event:dict):
    header,records,final=_read(path)
    if header is None or final is None:
        raise ValueError("fault evidence not complete")
    expected={"type":"header",**_identity(event,header.get("map_ids"),header.get("boot_wall"))}
    if expected!=header:raise ValueError("fault evidence belongs to another event")
    # The size was validated by _read; recheck on the exact open file.
    fd=os.open(path,os.O_RDONLY|getattr(os,"O_NOFOLLOW",0))
    with os.fdopen(fd,"rb") as file:
        raw=file.read(MAX_ARTIFACT_BYTES+1)
    if len(raw)>MAX_ARTIFACT_BYTES:raise ValueError("fault evidence exceeds cap")
    return {"file":ARTIFACT_NAME,"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
            "retained":len(records),"attempted":final["attempted"],"not_retained":final["not_retained"],
            "crash_publication_failures":final["crash_publication_failures"],
            "coverage":final.get("coverage","retained_kernel_queue")}


def pending_artifact(directory:Path,event:dict):
    if not isinstance(event.get("session_id"),str) or not SESSION.fullmatch(event["session_id"]):
        raise ValueError("invalid fault evidence session")
    root=directory/"fault-evidence-pending"
    if not root.exists() and not root.is_symlink():return None
    if root.is_symlink() or not root.is_dir():raise ValueError("unsafe fault evidence directory")
    path=root/f"fault-{event['session_id']}.jsonl"
    if not path.exists() and not path.is_symlink():return None
    info=artifact_info(path,event)
    return path,info


def archived_samples(path:Path,event:dict):
    """Read verified fault execution context; never infer allocated bytes."""
    info=artifact_info(path,event)
    header,records,final=_read(path)
    return info,header,tuple(sorted((decode_record(raw) for raw in records.values()),
                                     key=lambda row:(row.boot_ns,row.sequence)))


def summarize_samples(samples, *, catalog=None):
    """Shared live/archive context ranking; sampled faults, not owned bytes.

    Count samples, not bytes or allocation ownership. Do not equate a native
    thread without Python frames with whichever integration happens to be
    active elsewhere. A library and its nearest integration can both appear.
    """
    integrations=Counter();libraries=Counter();native=Counter();minor=major=unknown=unassigned=count=0
    for sample in samples:
        count+=1
        if sample.kind==1:minor+=1
        else:major+=1
        frames=[frame for frame in sample.frames if frame]
        if not frames:unknown+=1
        if sample.native_build_id is not None:native[sample.native_build_id]+=1
        owner=next((owner for frame in frames if (owner:=integration_owner(frame)) is not None),None)
        if owner is None:unassigned+=1
        else:integrations[owner]+=1
        for frame in frames:
            match=re.search(r"/(?:site-packages|dist-packages)/([A-Za-z0-9_.-]{1,100})(?:/|$)",frame)
            if match:
                libraries[match[1].removesuffix(".py")]+=1
                break
    def ranking(values):
        return [{"name":name,"samples":n} for name,n in sorted(values.items(),key=lambda row:(-row[1],row[0]))[:8]]
    native_ranking=ranking(native)
    if isinstance(catalog,dict):
        for row in native_ranking:
            name=catalog.get(row["name"])
            if isinstance(name,str) and re.fullmatch(r"[A-Za-z0-9_.+-]{1,100}",name):row["library"]=name
    return {"samples":count,"minor_samples":minor,"major_samples":major,"no_python_context":unknown,
            "unassigned_integration_samples":unassigned,"integration_contexts":ranking(integrations),
            "library_contexts":ranking(libraries),"native_build_id_contexts":native_ranking}


def summarize_context(path:Path,event:dict,*,start_at:float,basis:str):
    """Rank the retained fault context in the specified incident interval."""
    if (basis not in {"after_memray_safety_stop","last_60s_before_kill"}
            or not _finite(start_at) or not event["session_observed_at"] <= start_at <= event["timestamp"]):
        raise ValueError("invalid fault-context interval")
    info,header,samples=archived_samples(path,event)
    summary=summarize_samples((sample for sample in samples
        if start_at<=header["boot_wall"]+sample.boot_ns/1e9<=event["timestamp"]+1),
        catalog=event.get("fault_native_catalog"))
    count=summary.pop("samples")
    return {"kind":"sampled_fault_execution_context","basis":basis,"start_at":start_at,
            "end_at":event["timestamp"],"clock_uncertainty_seconds":1,"samples_in_interval":count,**summary,
            "retained_in_other_intervals":info["retained"]-count,
            "not_retained_total":info["not_retained"]}


def release_pending_artifact(directory:Path,event:dict,archive:Path):
    """Release a completed source only after verifying the committed archive."""
    if (not isinstance(event,dict) or event.get("classification")!="confirmed_oom"
            or not isinstance(event.get("event_id"),str) or not SESSION.fullmatch(event["event_id"])):
        raise ValueError("invalid confirmed event identity")
    expected=directory/"oom-evidence"/("oom-"+event["event_id"])
    if archive!=expected or archive.is_symlink() or not archive.is_dir() or archive.parent.is_symlink():
        raise ValueError("not the committed OOM archive")
    manifest=archive/"manifest.json"
    fd=os.open(manifest,os.O_RDONLY|getattr(os,"O_NOFOLLOW",0))
    with os.fdopen(fd,"rb") as file:
        raw=file.read(65537)
    if len(raw)>65536:raise ValueError("archive manifest exceeds cap")
    value=json.loads(raw)
    if any(value.get(k)!=event.get(k) for k in ("classification","event_id","session_id","boot_id","timestamp")):
        raise ValueError("committed archive identity mismatch")
    retained=artifact_info(archive/ARTIFACT_NAME,event)
    if value.get("fault_evidence")!=retained:
        raise ValueError("committed archive fault evidence mismatch")
    pending=pending_artifact(directory,event)
    if pending is not None and pending[1]!=retained:
        raise ValueError("pending and archived fault evidence differ")
    header,_,_=_read(archive/ARTIFACT_NAME)
    # Fallback completion can die after publishing the complete artifact
    # but before removing the old partial file. Commit proves that all such
    # source names for this exact identity may be retired together.
    return _remove_handoff_files(directory,event,header["map_ids"],header["boot_wall"])


def _remove_handoff_files(directory:Path,event:dict,map_ids,boot_wall):
    """Remove only the exact confirmed handoff after the retention owner permits it.

    Caller has verified either the complete committed archive or positive
    supersession by two newer retained confirmed incidents.
    """
    expected={"type":"header",**_identity(event,map_ids,boot_wall)}
    root=directory/"fault-evidence-pending"
    if not root.exists() and not root.is_symlink():return False
    if root.is_symlink() or not root.is_dir():raise ValueError("unsafe fault evidence directory")
    complete=root/f"fault-{event['session_id']}.jsonl"
    paths=[complete,complete.with_name(complete.name+".partial"),complete.with_name(complete.name+".checkpoint.tmp")]
    owned=[]
    for path in paths:
        if not path.exists() and not path.is_symlink():continue
        if path.is_symlink() or not path.is_file():raise ValueError("unsafe superseded handoff")
        header,_,_=_read(path,repair_tail=path!=complete)
        if header is not None and header!=expected:raise ValueError("superseded handoff identity mismatch")
        if path==complete and header is None:raise ValueError("empty completed handoff")
        owned.append(path)
    for path in owned:path.unlink()
    if owned:_sync_dir(root)
    return bool(owned)


def discard_superseded_handoff(directory:Path,event:dict,map_ids,boot_wall):
    return _remove_handoff_files(directory,event,map_ids,boot_wall)
