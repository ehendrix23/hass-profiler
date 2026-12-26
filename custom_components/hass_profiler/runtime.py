"""Own native monitoring, profile dispatch, durable evidence, and thread lifecycle."""
from __future__ import annotations

from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import asdict, dataclass
import json
import logging
import os
from pathlib import Path
import re
import threading
import time

from .detector import Detector, Journal, Sample, STALE
from . import profiler
from .telemetry import LinuxSampler

LOG = logging.getLogger(__name__)
VERSION = "0.4.7"
GROWTH_FLAGS = {"rapid_60s", "rapid_5min", "rising_high_core"}
REPORT_NAME = re.compile(r"core-profile-[0-9]{1,24}\.json")
RATE_WINDOW = 300
MAX_ATTEMPTS = 3
CONTROL_CAP = 16384
INTERVAL = 15
HOUSEKEEP_INTERVAL = 86400
HOUSEKEEP_RETRY = 60
AUTO_SECONDS = 60
INCIDENT_FLAGS = GROWTH_FLAGS | {"absolute_core", "critical_available", "critical_swap_free", "absolute_swap"}


@dataclass(frozen=True, slots=True)
class Settings:
    automatic_memory_profiling: bool = True
    websocket_metadata: bool = False
    profile_seconds: int = 15
    rapid_mib: int = 150
    rapid_5min_mib: int = 300
    rising_high_mib: int = 2300
    absolute_mib: int = 2500
    cooldown_seconds: int = 60

    def __post_init__(self):
        limits = (("profile_seconds", 5, 60), ("rapid_mib", 20, 1000),
                  ("rapid_5min_mib", 50, 2000), ("rising_high_mib", 500, 16000),
                  ("absolute_mib", 500, 16000), ("cooldown_seconds", 60, 3600))
        if type(self.websocket_metadata) is not bool:
            raise ValueError("invalid WebSocket metadata option")
        if type(self.automatic_memory_profiling) is not bool:
            raise ValueError("invalid automatic profiling option")
        for name, minimum, maximum in limits:
            value = getattr(self, name)
            if type(value) is not int or not minimum <= value <= maximum:
                raise ValueError("invalid " + name)
        if self.absolute_mib < self.rising_high_mib:
            raise ValueError("absolute threshold must not be below rising-high threshold")


def atomic_json(directory: Path, name: str, value: dict, limit: int = CONTROL_CAP) -> None:
    raw = (json.dumps(value, separators=(",", ":"), allow_nan=False) + "\n").encode()
    if len(raw) > limit:
        raise ValueError("diagnostic metadata exceeds storage limit")
    temp = directory / ("." + name + ".tmp")
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        with os.fdopen(fd, "wb") as file:
            file.write(raw)
            file.flush()
            os.fsync(file.fileno())
        os.replace(temp, directory / name)
        fd = os.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        temp.unlink(missing_ok=True)


def verified_report(directory: Path, result: dict) -> bool:
    name = result.get("file")
    if not isinstance(name, str) or not REPORT_NAME.fullmatch(name):
        return False
    try:
        fd = os.open(directory / name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(fd, "rb") as file:
            raw = file.read(profiler.MAX_REPORT_BYTES + 1)
        return (len(raw) <= profiler.MAX_REPORT_BYTES
                and json.loads(raw) == result and result.get("trace_stopped") is True)
    except (OSError, ValueError):
        return False


def completed(status: str) -> Future:
    future = Future()
    future.set_result({"status": status})
    return future


class Runtime:
    """One monitor thread, one profile worker; all journal/control writes serialized.

    All blocking calls are made by workers or by HA's executor, never by the HA
    event loop. stop() prevents further requests, cancels capture cooperatively
    and joins both workers before returning.
    """
    def __init__(self, directory: Path, settings: Settings, root_provider=None, *, oom_recovery=None):
        self.directory = directory
        self.settings = settings
        self.root_provider = root_provider
        self.oom_recovery = oom_recovery
        self.oom_reconciliation_blocked = False
        # Journal construction itself prunes old evidence. Reconcile before
        # constructing it or exposing any service that can dispatch capture.
        if oom_recovery is not None:
            oom_recovery.startup()
        self.fault_collector = None
        if oom_recovery is not None and oom_recovery.fault_store is not None:
            from .fault_collector import FaultCollector
            self.fault_collector=FaultCollector(oom_recovery.fault_store,oom_recovery.identity,
                                               settings.automatic_memory_profiling)
        self.lock = threading.RLock()
        self.stopping = threading.Event()
        self.stopped = threading.Event()
        self.monitor_wake = threading.Event()
        self.sampler = LinuxSampler()
        self.detector = Detector(Journal(directory), rapid_mib=settings.rapid_mib,
                                 rapid_5min_mib=settings.rapid_5min_mib,
                                 rising_high_mib=settings.rising_high_mib,
                                 absolute_mib=settings.absolute_mib)
        self.detector.arm(time.time())
        self.attempts: list[float] = []
        self.last: dict = {"status": "idle"}
        self.last_manual_at = None
        self.last_skip = None
        self.storage_ok = True
        self.active: Future | None = None
        self.active_mode = None
        self.active_cancel = None
        self.active_incident = None
        self.manual_pending = False
        self.recovery_last = []
        self.next_auto_at = 0.0
        self.previous_window_end = None
        self.next_recovery = 0.0
        self.worker = ThreadPoolExecutor(max_workers=1, thread_name_prefix="hass-profiler-capture")
        self.monitor: threading.Thread | None = None
        self.last_status_write = 0.0
        self.next_housekeeping = 0.0
        self.housekeeping = {"status": "pending"}
        self._restore()

    def _restore(self):
        path = self.directory / "profile-control.json"
        try:
            if not path.exists():
                return
            with path.open("rb") as file:
                raw = file.read(CONTROL_CAP + 1)
            if len(raw) > CONTROL_CAP:
                raise ValueError("control state too large")
            value = json.loads(raw)
            attempts, last = value["attempts"], value["last"]
            if (not isinstance(attempts, list) or len(attempts) > MAX_ATTEMPTS
                    or not all(type(t) in (float, int) and 0 <= t <= time.time() + 5 for t in attempts)
                    or not isinstance(last, dict)):
                raise ValueError("invalid control state")
            self.attempts = sorted(attempts)
            self.last = last
            finished = last.get("recording_finished_at")
            if type(finished) in (int, float) and 0 <= finished <= time.time()+5:
                self.previous_window_end = finished
            manual = value.get("last_manual_at", self.attempts[-1] if self.attempts else None)
            if manual is not None and (type(manual) not in (float, int) or not 0 <= manual <= time.time()+5):
                raise ValueError("invalid manual cooldown")
            self.last_manual_at = manual
            if last.get("status") == "running":
                self.last = {**last, "status": "interrupted"}
        except (OSError, ValueError, TypeError, KeyError):
            self.storage_ok = False
            self.last = {"status": "control_state_unreadable"}
            LOG.warning("Profile control state unreadable; profiling disabled")

    def _persist(self):
        atomic_json(self.directory, "profile-control.json", {
            "attempts": self.attempts, "last": self.last, "last_manual_at": self.last_manual_at})

    def _status_locked(self) -> dict:
        sample = self.detector.ring[-1] if self.detector.ring else None
        age = time.time() - sample.ts if sample else None
        return {"version": VERSION, "ts": time.time(), "running": not self.stopping.is_set(),
                "pid": os.getpid(), "memory_metric": "core_process_rss_plus_swap_mib",
                "source_fresh": age is not None and -5 <= age <= STALE and not self.detector.gap,
                "source_age_s": round(age, 1) if age is not None else None,
                "sample": asdict(sample) if sample else None, "flags": sorted(self.detector.flags),
                "recording": self.detector.journal.active is not None,
                "buffer_samples": len(self.detector.ring),
                "profiling": "automatic" if self.settings.automatic_memory_profiling and self.storage_ok else "manual_or_disabled",
                "profile_last": dict(self.last), "storage_ok": self.storage_ok,
                "profile_skip": self.last_skip,
                "profile_worker_mode": self.active_mode if self.active is not None and not self.active.done() else None,
                "automatic_window_seconds": AUTO_SECONDS,
                "recovery_last": list(self.recovery_last),
                "housekeeping": dict(self.housekeeping),
                **({"fault_sampler":dict(self.fault_collector.state)} if self.fault_collector else {}),
                **({"oom_evidence":self.oom_recovery.status()} if self.oom_recovery else {})}

    def status(self) -> dict:
        with self.lock:
            return self._status_locked()

    def _write_status_locked(self, force=False):
        now = time.monotonic()
        if not force and now - self.last_status_write < 60:
            return
        self.last_status_write = now
        try:
            atomic_json(self.directory, "status.json", self._status_locked())
        except (OSError, ValueError):
            LOG.warning("Health status write failed")

    def start(self):
        with self.lock:
            if self.monitor is not None or self.stopping.is_set():
                raise RuntimeError("runtime cannot be started twice")
            self.monitor = threading.Thread(target=self._monitor, name="hass-profiler-monitor", daemon=True)
            self.monitor.start()

    def _housekeep_locked(self):
        """Run due maintenance without touching a profile being written."""
        if self.oom_reconciliation_blocked or time.monotonic() < self.next_housekeeping:
            return
        if self.active is not None and not self.active.done():
            return
        now = time.time()
        try:
            if self.oom_recovery is not None:
                from .oom_evidence import prune_archives
                self.oom_recovery.archive_stats = prune_archives(self.directory)
            if not self.detector.journal.prune(now):
                raise ValueError("incident retention limit could not be enforced")
            result = profiler.prune_reports(self.directory, now)
            result["removed_temporaries"] = profiler.prune_orphan_temporaries(self.directory)
            result.update(profiler.prune_recordings(self.directory))
            journals = self.detector.journal.files()
            self.housekeeping = {"status": "complete", "last_run_at": now,
                                 "incident_count": len(journals),
                                 "incident_bytes": sum(path.stat().st_size for path in journals),
                                 **result}
            self.next_housekeeping = time.monotonic() + HOUSEKEEP_INTERVAL
        except (OSError, ValueError, RuntimeError):
            self.storage_ok = False
            self.housekeeping = {"status": "failed", "last_run_at": now}
            self.next_housekeeping = time.monotonic() + HOUSEKEEP_RETRY
            LOG.warning("Diagnostic housekeeping failed; new profiles disabled until reload")
        self._write_status_locked(force=True)

    def _monitor(self):
        # Recover interrupted files without risking a new heap census. The
        # parser has an independent admission check and subprocess budget.
        self._recover()
        while not self.stopping.is_set():
            self.monitor_wake.clear()
            with self.lock:
                if not self.stopping.is_set():
                    if (self.oom_recovery is not None and (self.oom_recovery.retry_due()
                            or (self.oom_reconciliation_blocked and time.monotonic() >= self.oom_recovery.next_retry))
                            and not self.manual_pending and (self.active is None or self.active.done())):
                        try:
                            self.oom_recovery.reconcile()
                            self.oom_reconciliation_blocked = False
                        except (OSError, ValueError, TypeError, KeyError, RuntimeError):
                            self.storage_ok = False
                            self.oom_reconciliation_blocked = True
                            self.oom_recovery.next_retry = time.monotonic()+60
                            LOG.warning("OOM reconciliation failed; new captures disabled")
                    if not self.oom_reconciliation_blocked:
                        self._housekeep_locked()
                blocked = self.oom_reconciliation_blocked
                if blocked:
                    self._write_status_locked()
            if blocked:
                # Journal append itself can prune. Do not enter any ordinary
                # evidence-writing path until the failed transaction resolves.
                self.monitor_wake.wait(INTERVAL)
                continue
            try:
                fault_context=None
                if self.fault_collector is not None:
                    try:fault_context=self.fault_collector.tick()
                    except Exception as exc:
                        # Optional fault diagnostics must not disable existing
                        # memory telemetry, Memray or the incident state machine.
                        LOG.warning("Fault sampler failed: %s",type(exc).__name__)
                        self.fault_collector.state={"status":"collector_failed"}
                sample = self.sampler.read()
                self.observe(sample, time.time())
                if fault_context is not None:
                    self._record_fault_context(fault_context)
            except (OSError, ValueError, RuntimeError):
                with self.lock:
                    try:
                        self.detector.check_gap(time.time())
                        self._write_status_locked()
                    except (OSError, ValueError, RuntimeError):
                        self.storage_ok = False
                LOG.warning("Native monitoring sample or journal unavailable")
            # With automatic recording disabled, retry deferred interrupted
            # files periodically after headroom returns; avoid a busy retry loop.
            if not self.settings.automatic_memory_profiling and time.monotonic() >= self.next_recovery:
                with self.lock:
                    idle = not self.manual_pending and (self.active is None or self.active.done())
                if idle:
                    self._recover()
                    self.next_recovery = time.monotonic()+60
            self.monitor_wake.wait(INTERVAL)

    def _record_fault_context(self,context):
        """Persist fault bursts even when the 15-second RSS sample missed them."""
        with self.lock:
            if self.stopping.is_set() or self.oom_reconciliation_blocked:return
            # Sample counts are activity evidence, not an estimate of RSS bytes.
            burst=context["minor_samples"]>=64 or context["major_samples"]>=16
            if self.detector.journal.active is None and not burst:return
            if self.detector.journal.active is None:
                self.detector.transition(time.time(),{"sampled_fault_burst"})
            self.detector.record({**context,"ts":time.time(),"memray_stop_reason":self.last.get("stop_reason")})

    def _recover(self):
        if self.oom_reconciliation_blocked:
            return
        try:
            if self.oom_recovery is not None:
                from .oom_evidence import recover_archived
                results = recover_archived(self.directory, self.stopping, limit=1)
            else:
                results = []
            if not results:
                results = profiler.recover_pending(self.directory, self.stopping, limit=1)
            if results:
                with self.lock:
                    self.recovery_last = [{"file": x.get("file"), "raw_file": x.get("raw_file"),
                                           "status": x.get("status"), "interrupted": x.get("interrupted"),
                                           **({"archive": "oom-evidence/oom-"+x["oom_event_id"]}
                                              if x.get("oom_event_id") else {})}
                                          for x in results]
                    self._write_status_locked(force=True)
        except Exception:
            LOG.warning("Memray recording recovery failed; raw evidence retained where available")

    def observe(self, sample: Sample, now: float) -> Future | None:
        with self.lock:
            if self.stopping.is_set() or self.oom_reconciliation_blocked:
                return None
            if not self.detector.feed(sample, now):
                return None
            flags = self.detector.flags
            reasons = flags & INCIDENT_FLAGS
            future = None
            if self.active is not None and not self.active.done() and reasons and self.active_incident is not None:
                self.active_incident.set()
                entered = reasons - set(self.last.get("reasons", []))
                if entered and self.detector.journal.active is not None:
                    self.last["reasons"] = sorted(set(self.last.get("reasons", [])) | reasons)
                    try:
                        self.detector.record({"type": "profile_incident", "ts": now,
                                              "raw_file": self.last.get("raw_file"), "reasons": sorted(entered)})
                        self._persist()
                    except (OSError, ValueError, RuntimeError):
                        self.storage_ok = False
                        self.active_cancel.set()
            if self.settings.automatic_memory_profiling and self.storage_ok and not self.manual_pending:
                if (sample.available is None or sample.available < 1800
                        or sample.swap_free is None or sample.swap_free < 800
                        or sample.process_rss is not None and not 0 < sample.process_rss < 2800
                        or sample.core is None or "headroom_unknown" in flags):
                    self._record_skip("insufficient_headroom", now, flags)
                elif (self.active is None or self.active.done()) and time.monotonic() < self.next_auto_at:
                    self._record_skip("recorder_backoff", now, flags)
                elif self.active is None or self.active.done():
                    future = self._request_locked(AUTO_SECONDS, False, reasons | {"pretrigger_recording"}, now, sample, automatic=True)
                    if future is not None:
                        self.last_skip = None
            else:
                self.last_skip = None
            self._write_status_locked()
            return future

    def _record_skip(self, reason, now, flags):
        """Persist changed suppression decisions, not a new row every sample."""
        if self.last_skip == reason:
            return
        try:
            if self.detector.journal.active is None:
                self.detector.transition(now, {"profile_coverage_gap"})
            self.detector.record({"type": "profile_skip", "ts": now,
                                  "reason": reason, "flags": sorted(flags)})
            self.last_skip = reason
        except (OSError, ValueError, RuntimeError):
            self.storage_ok = False
            if self.active_cancel is not None:
                self.active_cancel.set()
            LOG.warning("Profile suppression metadata persistence failed")

    def request_manual(self, seconds: int, include_census: bool) -> Future:
        if type(seconds) is not int or not 5 <= seconds <= 60 or type(include_census) is not bool:
            return completed("invalid_duration")
        with self.lock:
            rejection = self._rejection(time.time(), allow_automatic=True)
            if rejection:
                return completed(rejection)
            self.manual_pending = True
            active = self.active if self.active is not None and not self.active.done() else None
            if active is not None:
                self.active_cancel.set()
        try:
            if active is not None:
                try:
                    active.result(timeout=25)
                except Exception:
                    return completed("automatic_stop_failed")
            with self.lock:
                future = self._request_locked(seconds, include_census, {"manual_memory_profile"}, time.time(), None)
                return future if future is not None else completed(self._rejection(time.time()) or "not_dispatched")
        finally:
            with self.lock:
                self.manual_pending = False

    def _rejection(self, now: float, allow_automatic=False) -> str | None:
        if self.stopping.is_set():
            return "stopped"
        if not self.storage_ok:
            return "storage_unavailable"
        if self.manual_pending and allow_automatic:
            return "busy"
        if self.active is not None and not self.active.done() and not (allow_automatic and self.active_mode == "automatic"):
            return "busy"
        self.attempts = [t for t in self.attempts if now - t < RATE_WINDOW]
        if (len(self.attempts) >= MAX_ATTEMPTS
                or self.last_manual_at is not None and now - self.last_manual_at < self.settings.cooldown_seconds
                or self.attempts and now - self.attempts[-1] < self.settings.cooldown_seconds):
            return "cooldown"
        return None

    def _request_locked(self, seconds, include_census, reasons, now, sample, automatic=False) -> Future | None:
        if automatic:
            if self.stopping.is_set() or not self.storage_ok or self.manual_pending or (self.active is not None and not self.active.done()):
                return None
        else:
            if self._rejection(now):
                return None
            self.attempts.append(now)
            self.last_manual_at = now
        cancel = threading.Event()
        incident = threading.Event()
        if reasons & INCIDENT_FLAGS:
            incident.set()
        self.active_mode = "automatic" if automatic else "manual"
        self.active_cancel = cancel
        self.active_incident = incident
        self.last = {"status": "running", "requested_at": now, "reasons": sorted(reasons),
                     "mode": self.active_mode, "seconds": seconds, "sample": asdict(sample) if sample else None}
        try:
            self._persist()
            if self.detector.journal.active is None and not automatic:
                self.detector.transition(now, reasons)
            if self.detector.journal.active is not None:
                self.detector.record({"type": "profile_start", **self.last})
            self._write_status_locked(force=True)
        except (OSError, ValueError, RuntimeError):
            self.storage_ok = False
            self.last = {"status": "control_storage_failed"}
            LOG.warning("Profile request not dispatched: persistence failed")
            return None
        LOG.info("Native memory profile requested: %s", ",".join(sorted(reasons)))
        self.active = self.worker.submit(self._execute, seconds, include_census, automatic, cancel, incident)
        self.active.add_done_callback(lambda _: self.monitor_wake.set())
        return self.active

    def _publish_checkpoint(self, checkpoint):
        name = checkpoint.get("raw_file")
        if not isinstance(name, str) or not profiler.RAW_NAME.fullmatch(name):
            raise ValueError("invalid allocation checkpoint name")
        raw = self.directory / "memray" / name
        if raw.is_symlink() or not raw.is_file() or profiler._read_meta(raw.with_suffix(".json")) is None:
            raise ValueError("census checkpoint not verified")
        with self.lock:
            try:
                if self.previous_window_end is not None:
                    checkpoint = {**checkpoint, "coverage_gap_seconds": round(max(0, checkpoint["started_at"]-self.previous_window_end), 3)}
                self.last = {**self.last, **checkpoint}
                self._persist()
                if self.detector.journal.active is not None:
                    self.detector.record({"type": "profile_checkpoint", **self.last})
                self._write_status_locked(force=True)
            except (OSError, ValueError, RuntimeError):
                self.storage_ok = False
                raise

    def _execute(self, seconds: int, include_census: bool, automatic, cancel, incident) -> dict:
        try:
            result = profiler.capture_profile(seconds, include_census, self.directory, cancel,
                                              self.root_provider, self._publish_checkpoint, automatic,
                                              incident.is_set,
                                              session_id=self.oom_recovery.session_id if self.oom_recovery else None)
            status = result.get("status")
            if result.get("file") and not verified_report(self.directory, result):
                result = {"status": "report_unverified"}
            elif status in {"complete", "partial_interrupted", "partial_reader_warning", "analysis_deferred"} and not result.get("file"):
                result = {"status": "report_unverified"}
        except Exception as exc:
            LOG.warning("Native profile failed: %s", type(exc).__name__)
            result = {"status": "capture_failed", "error_type": type(exc).__name__}
        outcome = {"status": result["status"], "finished_at": time.time(),
                   "raw_file": result.get("raw_file"), "stop_reason": result.get("stop_reason")}
        if "file" in result:
            outcome.update(file=result["file"], pid=result.get("pid"))
        ranking = (result.get("allocation") or {}).get("integrations") or []
        if ranking:
            outcome.update(top_integration=ranking[0]["integration"], top_bytes=ranking[0]["bytes"])
        # Keep bounded evidence in the incident journal even after report rotation.
        evidence = result.get("attribution_evidence")
        if evidence is not None:
            outcome["attribution_evidence"] = evidence
        if result.get("memray_residency") is not None:
            outcome["memray_residency"] = result["memray_residency"]
        aligned = result.get("rss_peak_allocations")
        if aligned is not None:
            # Keep the actual RSS-aligned ranking in the incident journal, not
            # only in an ordinary report that can rotate within an hour.
            outcome["rss_peak_allocations"] = {
                key: aligned[key] for key in ("status", "attribution_status", "timestamp_ms", "total_bytes",
                    "rss_growth_bytes", "rss_growth_above_tracked_bytes", "unattributed_bytes",
                    "tracked_heap_bytes", "decoded_bytes") if key in aligned
            }
            for key in ("integrations", "unattributed_native_sites", "unattributed_python_sites"):
                if aligned.get(key):
                    outcome["rss_peak_allocations"][key] = aligned[key][:3]
        if result.get("headroom_stop") is not None:
            outcome["headroom_stop"] = result["headroom_stop"]
        peak = result.get("peak") or {}
        for key in ("integrations", "unattributed_native_sites", "unattributed_python_sites"):
            if peak.get(key):
                outcome["peak_" + key] = peak[key][:3]
        census = result.get("census") or {}
        if census:
            outcome.update(census_status=census["status"], census_heap_bytes=census.get("heap_bytes"),
                           census_process_bytes=census.get("process_bytes"))
            if census.get("integrations"):
                top = census["integrations"][0]
                outcome.update(top_census_integration=top["integration"], top_census_bytes=top["bytes"])
        with self.lock:
            finished = result.get("finished_at")
            if type(finished) in (int, float) and result.get("raw_file"):
                self.previous_window_end = finished
                outcome["recording_finished_at"] = finished
            if automatic:
                # Normal rollovers have no intentional cooldown; failed or
                # prematurely exhausted windows back off to avoid churn.
                reason = result.get("stop_reason")
                if reason in {"headroom", "file_budget", "pressure_extension_limit"}:
                    self.next_auto_at = time.monotonic()+INTERVAL
                elif reason == "capture_error" or result["status"] in {"capture_failed", "insufficient_disk", "skipped_existing_tracer", "busy", "report_unverified"}:
                    self.next_auto_at = time.monotonic()+60
            self.last = {**self.last, **outcome}
            try:
                self._persist()
                if self.detector.journal.active is not None:
                    self.detector.record({"type": "profile_result", **self.last})
                self._write_status_locked(force=True)
            except (OSError, ValueError, RuntimeError):
                self.storage_ok = False
                self.last = {**outcome, "status": "control_storage_failed"}
                LOG.warning("Profile result metadata persistence failed")
        LOG.info("Native memory profile outcome: %s", outcome["status"])
        if not cancel.is_set() and not self.stopping.is_set():
            self._recover()
        return result

    def stop(self, shutdown_observed=False):
        with self.lock:
            if shutdown_observed and self.oom_recovery is not None:
                self.oom_recovery.shutdown_observed = True
            first = not self.stopping.is_set()
            self.stopping.set()
            self.monitor_wake.set()
            if self.active_cancel is not None:
                self.active_cancel.set()
            monitor = self.monitor
        if not first:
            self.stopped.wait()
            return
        try:
            if monitor is not None:
                monitor.join()
            self.worker.shutdown(wait=True, cancel_futures=False)
            if self.fault_collector is not None:self.fault_collector.stop()
            with self.lock:
                self.detector.journal.close()
                self._write_status_locked(force=True)
        finally:
            self.stopped.set()
