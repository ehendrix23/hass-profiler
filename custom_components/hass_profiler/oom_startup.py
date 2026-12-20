"""Reconcile previous process termination before ordinary diagnostic cleanup."""
from __future__ import annotations

import asyncio
from dataclasses import asdict, replace
import json
import logging
import math
from pathlib import Path
import time

from . import profiler
from .stock_attribution import SUBDIR, confirmed_summary
from .oom_evidence import (MAX_IDENTITY_GAP, MAX_LOG_BYTES, MAX_LOG_LINES, ProcessIdentity,
                           _number, _read_text, archive_confirmed_oom, classify_kernel_oom, confirmed_sessions,
                           local_identity, prune_archives, recover_archive_transactions,
                           resolve_host_pid, select_recordings, superseded_by_retention, FAULT_PENDING)

LOG = logging.getLogger(__name__)
STATE_FILE = "oom-state.json"
HOLD_SECONDS = 86400
MAX_PENDING_SESSIONS = 2
MAX_HELD_RECORDINGS = 2
RETRY_SECONDS = 300
QUERY_SECONDS = 5


async def collect_identity(hass):
    """Read local identity in an executor, resolving host PID in this process."""
    try:
        identity = await hass.async_add_executor_job(local_identity)
    except (OSError, ValueError, AttributeError):
        return None
    try:
        host_pid = await resolve_host_pid()
    except Exception as exc:
        LOG.debug("Host PID unavailable: %s", type(exc).__name__)
        return identity
    return replace(identity, host_pid=host_pid)


async def read_kernel_log(client, boot_id, last_alive, next_started):
    """Bounded timestamped host kernel records through the real Supervisor API."""
    from aiohasupervisor.models.host import LogFormat, LogsOptions

    if not (_number(last_alive) and _number(next_started) and 0 < next_started-last_alive <= MAX_IDENTITY_GAP):
        return None
    stream = None
    try:
        async with asyncio.timeout(QUERY_SECONDS):
            stream = await client.host.logs(LogsOptions(format=LogFormat.TIMESTAMP, no_colors=True,
                range=f"realtime={math.floor(last_alive)}:{math.ceil(next_started)}:{MAX_LOG_LINES+1}"),
                boot=boot_id, identifier="kernel", read_timeout=2)
            lines = []
            total = 0
            async for line in stream:
                total += len(line.encode("utf-8"))
                if len(lines) >= MAX_LOG_LINES or total > MAX_LOG_BYTES or len(line) > 16384:
                    return None
                lines.append(line)
            return lines
    except Exception as exc:
        # A provider failure is not evidence of a normal or abnormal death.
        LOG.debug("Kernel journal query unavailable: %s", type(exc).__name__)
        return None
    finally:
        if stream is not None:
            stream.close()


def make_retriever(client, loop):
    """Worker-only bridge to HA's existing async Supervisor client."""
    def retrieve(boot_id, last_alive, next_started):
        future = asyncio.run_coroutine_threadsafe(read_kernel_log(client, boot_id, last_alive, next_started), loop)
        try:
            return future.result(timeout=QUERY_SECONDS+1)
        except Exception:
            future.cancel()
            return None
    return retrieve


class OomRecovery:
    """One runtime-owned, bounded reconciliation state; no additional worker."""
    def __init__(self, directory: Path, identity: ProcessIdentity | None, retrieve, *, fault_store=None):
        self.directory = directory
        self.identity = identity
        self.retrieve = retrieve
        self.fault_store = fault_store
        self.pending = []
        self.previous_termination = "not_checked"
        self.archive_stats = {"protected_incidents":0, "protected_recordings":0, "protected_bytes":0}
        self.next_retry = 0.0
        self.shutdown_observed = False

    @property
    def session_id(self):
        return self.identity.session_id if self.identity is not None else None

    def _load(self):
        path = self.directory/STATE_FILE
        if not path.exists() and not path.is_symlink():
            return {}
        if path.is_symlink() or not path.is_file():
            raise ValueError("unsafe OOM reconciliation state")
        data = json.loads(_read_text(path))
        if (not isinstance(data, dict) or data.get("schema_version") != 1
                or not isinstance(data.get("pending"), list) or len(data["pending"]) > MAX_PENDING_SESSIONS):
            raise ValueError("invalid OOM reconciliation state")
        return data

    def _persist(self):
        path = self.directory/STATE_FILE
        temp = path.with_name("."+path.name+".tmp")
        if temp.exists() or temp.is_symlink():
            if temp.is_symlink() or not temp.is_file():
                raise ValueError("unsafe OOM state temporary")
            temp.unlink()
        profiler._atomic_json(path, {"schema_version":1,
            "current":asdict(self.identity) if self.identity else None,
            "pending":self.pending, "previous_termination":self.previous_termination})

    def _previous(self, old):
        last_alive = old.observed_at
        shutdown = False
        status_path = self.directory/"status.json"
        if status_path.is_file() and not status_path.is_symlink():
            try:
                status = json.loads(_read_text(status_path))
                evidence = status.get("oom_evidence", {})
                if evidence.get("session_id") == old.session_id and _number(status.get("ts")):
                    last_alive = max(last_alive, status["ts"])
                    shutdown = evidence.get("shutdown_observed") is True
            except (OSError, ValueError, AttributeError):
                pass
        for path in profiler._raw_directory(self.directory).glob("capture-*.json"):
            meta = profiler._read_meta(path)
            if not meta or meta.get("session_id") != old.session_id:
                continue
            for key in ("started_at", "recording_started_at", "finished_at"):
                if key == "finished_at" and meta.get("interrupted"):
                    continue
                if _number(meta.get(key)):
                    last_alive = max(last_alive, meta[key])
        end = self.identity.process_started_at if self.identity is not None else None
        # Do not infer a precise lifetime across an unverified clock step.
        if self.identity is None:
            end = None
        elif old.boot_id != self.identity.boot_id:
            # A previous-boot kernel event can only precede the new boot.
            # A long/ambiguous wall-clock gap is still rejected by classifier.
            end = self.identity.boot_wall
        elif abs(old.boot_wall-self.identity.boot_wall)>2:
            end = None
        return {"identity":asdict(old), "last_alive":last_alive, "next_started":end,
                "expires_at":time.time()+HOLD_SECONDS, "shutdown_observed":shutdown}

    def _update_holds(self):
        holds = {}
        now = time.time()
        protected=confirmed_sessions(self.directory)
        for pending in reversed(self.pending):
            old = ProcessIdentity(**pending["identity"])
            # Committed confirmed archives already protect these inodes. Do
            # not spend uncertain-termination holds on their rolling names.
            if old.session_id in protected:continue
            end = (pending.get("confirmed_event") or {}).get("timestamp") or pending.get("next_started") or pending["last_alive"]
            for path in select_recordings(self.directory, old.session_id, end):
                if len(holds)>=MAX_HELD_RECORDINGS:
                    break
                if path.stat().st_size <= profiler.MAX_RAW_BYTES:
                    holds[path.name] = min(pending["expires_at"], now+HOLD_SECONDS)
        for path in profiler._raw_directory(self.directory).glob("capture-*.json"):
            meta = profiler._read_meta(path)
            if not meta:
                continue
            hold = holds.get(meta["raw_file"])
            if hold is None and "oom_hold_until" in meta:
                del meta["oom_hold_until"]
                profiler._atomic_json(path, meta)
            elif hold is not None and meta.get("oom_hold_until") != hold:
                meta["oom_hold_until"] = hold
                profiler._atomic_json(path, meta)

    def startup(self):
        """Must run before Journal construction, recovery, and capture admission."""
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        finish=self.fault_store.finish if self.fault_store is not None else None
        self.archive_stats = recover_archive_transactions(self.directory,before_prune=finish)
        state = self._load()
        self.pending = state.get("pending", [])
        self.previous_termination = state.get("previous_termination", "no_previous_identity")
        old = ProcessIdentity(**state["current"]) if state.get("current") is not None else None
        if old is not None:
            if self.identity is not None and old.session_id == self.session_id:
                # Reload within the same Core incarnation is not a death.
                # Preserve the first verified observation and its wall-clock
                # anchor: existing checkpoint samples predate a reload.
                if old.exact:
                    if self.identity.exact and (old.host_pid!=self.identity.host_pid or old.container_id!=self.identity.container_id):
                        raise ValueError("conflicting host identity for the same Core incarnation")
                    self.identity = old
            else:
                self.pending.append(self._previous(old))
                for item in self.pending[:-MAX_PENDING_SESSIONS]:
                    # Never silently discard a positively confirmed event.
                    confirmed=item.get("confirmed_event")
                    victim=ProcessIdentity(**item["identity"])
                    if confirmed is not None:
                        if item.get("fault_archive_pending") and superseded_by_retention(self.directory,confirmed):
                            if self.fault_store is not None:self.fault_store.retire_superseded(confirmed)
                            continue
                        if self.fault_store is not None:
                            confirmed={**confirmed,"fault_recovery_status":self.fault_store.recover(confirmed,victim,force_checkpoint=True),
                                       "fault_native_catalog":self.fault_store.native_catalog(victim.session_id,event=confirmed)}
                        archive_confirmed_oom(self.directory,confirmed,select_recordings(self.directory,victim.session_id,confirmed["timestamp"]),before_prune=finish)
                    elif self.fault_store is not None:self.fault_store.release(victim.session_id)
                self.pending = self.pending[-MAX_PENDING_SESSIONS:]
        self.reconcile()

    def reconcile(self):
        """Run only before startup or while the capture/storage owners are idle."""
        finish=self.fault_store.finish if self.fault_store is not None else None
        self.archive_stats = recover_archive_transactions(self.directory,before_prune=finish)
        committed = confirmed_sessions(self.directory,completed_only=True)
        now = time.time()
        remaining = []
        for item in self.pending:
            old = ProcessIdentity(**item["identity"])
            if old.session_id in committed:
                self.previous_termination = "confirmed_oom"
                continue
            expired=not _number(item.get("expires_at")) or item["expires_at"] <= now
            if expired and item.get("confirmed_event") is None:
                self.previous_termination = "evidence_unavailable_expired"
                if self.fault_store is not None:self.fault_store.release(old.session_id)
                continue
            last, end = item.get("last_alive"), item.get("next_started")
            records = None
            if item.get("confirmed_event") is None and old.exact and _number(last) and _number(end) and 0 < end-last <= MAX_IDENTITY_GAP:
                records = self.retrieve(old.boot_id, last, end)
            event = item.get("confirmed_event")
            if event is None and records is not None:
                event=classify_kernel_oom(old,old.boot_id,last,end,records)
            if event is not None:
                if "stock_attribution" not in event:
                    summary = confirmed_summary(self.directory / SUBDIR, event)
                    if summary is not None:
                        event = {**event, "stock_attribution": summary}
                if self.fault_store is not None:
                    if item.get("fault_archive_pending") and superseded_by_retention(self.directory,event):
                        self.fault_store.retire_superseded(event)
                        self.previous_termination="confirmed_oom_superseded"
                        continue
                    # Confirmed identity must survive an interrupted destructive
                    # queue recovery without another journal lookup.
                    item["confirmed_event"]=event
                    self._persist()
                    state=self.fault_store.recover(event,old,force_checkpoint=expired)
                    if state=="pending":
                        # Kernel confirmation is sufficient to archive raw
                        # recordings NOW. Never wait for the fault custodian
                        # before securing them against ordinary rotation.
                        item["fault_archive_pending"]=True
                        self._persist()
                        selected=select_recordings(self.directory,old.session_id,event["timestamp"])
                        archive_confirmed_oom(self.directory,{**event,"fault_recovery_status":FAULT_PENDING},selected,before_prune=finish)
                        self.previous_termination="confirmed_oom_fault_recovery_pending"
                        remaining.append(item)
                        continue
                    event={**event,"fault_recovery_status":state,"fault_native_catalog":self.fault_store.native_catalog(old.session_id,event=event)}
                selected = select_recordings(self.directory, old.session_id, event["timestamp"])
                archive_confirmed_oom(self.directory, event, selected,before_prune=finish)
                self.previous_termination = "confirmed_oom"
                continue
            if records is not None and item.get("shutdown_observed") is True:
                self.previous_termination = "clean_shutdown_observed"
                if self.fault_store is not None:self.fault_store.release(old.session_id)
                continue
            self.previous_termination = "evidence_unavailable" if records is None else "unknown_termination"
            remaining.append(item)
        # A newer confirmation in this same pass can supersede an older
        # pending archive. Retire its handoff only under the existing
        # newest-two confirmed incident policy, not because custody is slow.
        kept=[]
        for item in remaining:
            event=item.get("confirmed_event")
            if event is not None and item.get("fault_archive_pending") and superseded_by_retention(self.directory,event):
                if self.fault_store is not None:self.fault_store.retire_superseded(event)
            else:kept.append(item)
        self.pending=kept
        self._update_holds()
        self.archive_stats = prune_archives(self.directory)
        self._persist()
        self.next_retry = time.monotonic()+RETRY_SECONDS

    def retry_due(self):
        return bool(self.pending) and time.monotonic()>=self.next_retry

    def status(self):
        return {"session_id":self.session_id, "identity_verified":bool(self.identity and self.identity.exact),
                "previous_termination":self.previous_termination, "pending_terminations":len(self.pending),
                "shutdown_observed":self.shutdown_observed, **self.archive_stats}
