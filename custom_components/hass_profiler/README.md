## Native HASS Profiler — 0.4.3

HASS Profiler runs directly inside Home Assistant Core and requires Linux procfs and HA 2026.11 or newer. It uses pinned Memray 1.21.0 and Guppy3 3.1.7 instead of custom heap traversal. No Pyscript, add-on, privilege changes, debugger injection, or automatic Core restart is used by the profiler. For an upgrade, first disable automatic profiling, install the release and restart Core; validate a short manual Memray capture before enabling rolling recording. Leave heap census off during initial production activation.

### Automatic allocation recording

The existing 15-second Linux telemetry sampler records Core RSS + process swap, available host RAM, swap, CPU and I/O. Automatic mode starts a standard, uncompressed Memray recording on the first healthy sample **before** an alarm, then rolls 60-second windows. Recording begins when the config entry starts, not before Python/HA initialization; allocations before each window are not retrospectively attributed. The monitor wakes at worker completion to minimize rotation gaps, and records actual window times and coverage gaps. Analysis and recovery are serialized with capture, so gaps remain possible and no continuous-coverage guarantee is made.

The existing 150 MiB/60s, 300 MiB/5min, 2300 MiB rising and 2500 MiB absolute defaults classify incident windows. They no longer initiate the first trace. Admission requires 1800 MiB available RAM, 800 MiB free swap and RSS below 2800 MiB. A running recording checks actual headroom every 250 ms, stops below 1200 MiB available or 600 MiB free swap, at RSS >=3000 MiB or growth >220 MiB over its start, on cancellation, or at the file-size threshold. If the regular end lands below new-window admission but the active tracker remains within all original running limits, only automatic mode keeps that same tracker recording for up to 120 additional seconds. It still stops on the original RSS baseline, free-memory, swap, cancellation, and file guards, and rotates as soon as normal admission returns. This narrows the rollover gap without admitting a fresh tracker during pressure. A 15-second backoff follows pressure/file stops or an exhausted extension; failures back off 60 seconds. Thresholds are cooperative, not hard instantaneous bounds. Automatic mode **never** runs Heapy. Native stack capture is enabled; tracing individual Python allocators is disabled to reduce overhead.

### Manual actions

Administrator-only `hass_profiler.profile_memory` accepts `seconds` (5–60) and `include_census` (false by default). A manual request can stop an automatic window, preserving its raw evidence, before starting its own capture. A single shared capture lock and Memray's process-wide exclusivity prevent overlapping owned recorders. The existing persisted minimum 60-second/configurable cooldown and three requests per five minutes apply to manual requests; routine automatic rollovers are intentionally exempt from manual rate limits. Do not run competing profilers.

If explicitly requested, Heapy performs an absolute Python heap census, disjoint type-size classification, and selected-root dominator measurements (up to eight domains). It requires at least 2200 MiB host available memory and Core RSS below 2200 MiB in addition to normal admission. It can run native heap traversal, internal GC and first-use referrer initialization and can pause the event loop. The five-second cooperative budget is checked between native operations; it cannot interrupt a single native call. Heapy root domination is exclusive reachability evidence for selected roots, not a full integration ownership census. Shared/unselected/opaque memory must not be assigned arbitrarily. Census evidence is saved before attempting Memray. Do not run a manual census during critical pressure.

### Evidence and crash recovery

- `status.json`, `profile-control.json` and incident journals preserve request, suppression, incident and coverage information. The existing 30-minute prebuffer, 15-minute postbuffer, 100 MiB/30-day incident policy and report retention remain.
- Private `memray/` directory holds `capture-*.json` durable markers and corresponding `capture-*.bin` standard-format files. Write the marker before starting tracking; retain an interrupted file across restart, label it partial, and recover when safe. The recorder stops at 48 MiB sampled file size, the closed-file analysis limit is 64 MiB, and rolling storage targets 256 MiB / eight recordings / 30 days. Closed-recording retention prefers incident/interrupted evidence over routine windows. These are cooperative file limits, not a hard cap on mmap expansion between checks. Preserve raw data locally; it may contain source paths and execution metadata. Do not upload it to GitHub. Only profiler-owned names are pruned, and unrelated files/symlinks are not followed or deleted.
- A separate Python subprocess decodes closed recordings with a 15-second parent deadline, CPU/output limits, and a Linux address-space allowance of 512 MiB above its measured startup virtual mappings (maximum startup baseline 2 GiB). The parent checks child RSS against 384 MiB approximately every 100 ms while analysis runs. This accounts for Python 3.14's existing virtual reservations without treating them as resident RAM. These are cooperative RSS checks, not hard instantaneous bounds. Defer analysis on low headroom or cancellation; recover at startup and after later healthy captures (periodically in manual-only mode). Failed analyses are retried once per new analyzer version. Reader warnings and interrupted files are explicitly partial, never guaranteed exact crash-end heap. The raw file remains available within its rolling retention lifetime, even if a summary remains longer.
- Bounded `core-profile-*.json` summaries preserve allocation-at-end (not proof of a leak), process allocation high-watermark, nearest recognized integration call paths, unassigned native stack locations, process RSS/swap changes, and explicitly unattributed/omitted bytes. These quantities are not interchangeable: per-window Memray allocations do not sum to total existing RSS or to independent windows, and Heapy heap size cannot be equated with resident memory. No object values or locals are stored in summaries.
- Unload cancels the owned capture and joins workers. No automatic remediation, restart, or integration disable is performed. Filesystem failures fail closed rather than allowing uncontrolled capture.

### Validation

Run the native regression on a private Mac/isolated HA process:

```sh
uv run --no-project --python 3.14 --with 'homeassistant==2026.11.3' --with 'memray==1.21.0' --with 'guppy3==3.1.7' python -m unittest discover -s tests -v
```

See `experiments/README.md` for the engine and rollover tests. macOS tests replace the Linux procfs boundary only; actual engine libraries, HA service paths, disk persistence and interrupted-process recovery execute. The 20-test regression also passed in the official HA 2026.11.3 x86-64/musl container running Python 3.14.10 on the Mac's Docker Linux VM. This verifies the target user-space engines and test paths under CPU emulation, not the long-running overhead on a native HAOS host. The rejected 0.3.2 custom census is not active.

### Recorded allocations and process growth are separate measurements

On Linux, a report includes the highest RSS-plus-process-swap sample seen
by the existing recording-loop samples and its anonymous, file, and shared
memory changes. This is a sampled maximum, not a guarantee that a short
peak was observed. The incident journal keeps the comparison and bounded
peak allocation rankings even when the ordinary report rotates.

Memray's high-water mark is for *tracked live allocations*, not process
RSS. Bytes of process growth above that tracked peak are evidence of a
measurement gap, not evidence against or for a particular integration. For
example, bringing already reserved pages into RAM can raise RSS without a
new allocation event. A failed analysis has no tracked peak, not a zero
tracked peak. The existing end-of-window retained totals answer a different
question and can be near zero when a real peak unwinds before the window
ends.

The analyzer also keeps the first and highest-RSS samples from Memray's
existing 100 ms RSS/heap snapshots, with tracked heap at the **same**
timestamp. It does not enable new production sampling. The Linux-only
`experiments/residency_replay.py` exercises prior-window mapping ownership
on synthetic workloads; it is not called by the integration.

### Development candidate: RSS-peak attribution (not a released version)

For RSS growth of at least 64 MiB, the decoder additionally ranks tracked
allocations alive at the observed RSS peak, using the existing Memray
snapshot and temporal allocation intervals. The allocation totals must
reconcile to the recorded tracked heap at that snapshot. This is separate
from the largest tracked allocation peak. Neither ranking measures the
physical residency of individual allocations. A complete temporal decode
does not establish causation; unexplained growth remains explicitly marked
as unresolved residency. Non-integration Python and native call sites are
reported separately, without assigning them to an integration by guesswork.

The optional ranking is limited to 8 KiB, and the existing report size,
decoder time, headroom, and memory safeguards remain in place. The primary
decode is checkpointed before the optional temporal replay, so a timeout or
resource guard during replay can preserve the original allocation evidence.
Normal windows below the growth threshold skip temporal replay. Compact
RSS-peak rankings and their status are also written to the incident journal
when an incident is recorded; this survives ordinary report rotation, not
indefinite journal retention.

### Development candidate: confirmed kernel OOM retention

On supervised Home Assistant, startup resolves the Core incarnation using
Linux boot ID, PID namespace and start ticks, the host D-Bus connection's
host PID, and the full Docker container identity. Before ordinary journal
and recording cleanup, query the previous boot's timestamped kernel log.
Require a matching OOM victim and kill message in a bounded last-alive to
next-start interval (at most 300 seconds); missing or ambiguous evidence
does not establish a kill. No host privileges are added. Availability of
these identity and journal interfaces was verified on HAOS 18.4 and
Supervisor 2026.12.2. A short interval reduces PID-reuse ambiguity; it
is not an independent host process-lifetime audit.

`oom-evidence/oom-<event-id>/` retains a manifest, up to two relevant raw
recordings, their metadata, available summaries and bounded incident
context. A durable staging intent and same-filesystem hard links protect
the raw evidence before normal rotation. Retry cleanup preserves that intent
until the archive commits, including a second interruption during recovery.
Keep the two newest confirmed incidents, with up to
256 MiB of additional raw storage and 4 MiB of metadata/context. Ordinary
age or count rotation does not remove these archives. Decode protected
recordings only within the existing decoder and headroom limits. The
`oom_evidence` status reports identity and reconciliation state and archive
counts; recovered reports identify their archive directory.

If the kernel source is unavailable or termination is unconfirmed, hold
at most two existing recordings within ordinary retention limits for up
to 24 hours. Retry reconciliation at bounded idle intervals. A failed
archive transaction blocks ordinary pruning and new captures; profiling
may require reload after a storage failure. Evidence from before an
identity-bearing version cannot be retrospectively certified as a kill.

Release acceptance is documented in `experiments/PEAK_ACCEPTANCE.md` at
the repository root. Prior-window address reuse must never be mistaken for
ownership. The protected OOM archive passed a real disposable kernel-OOM
replay using a captured kernel response and the actual Supervisor client.
The additional fault recorder described below passed the native production
Runtime replay for cross-window resident growth after the Memray stop.

The later development round adds an optional **completed fault artifact**
to the protected OOM archive, with verified checksums, bounded sample
inventory and a compact execution-context ranking for the interval after
the last selected Memray safety stop (or the last 60 seconds before the
kill). This ranking counts sampled faults; it is not an allocation-owner
ranking or a measure of allocated/resident bytes. Native-only samples
without Python frames remain explicitly unassigned. The dead-queue disk
handoff writes and fsyncs each sample before acknowledging removal, is
resumable after interruption, and releases the source only after verified
archive commit. Existing archive storage quotas are unchanged. The
production-source BPF collector is wired into Runtime's existing monitoring
thread and OOM startup recovery. The matching independent Evidence Custodian
App must be running before fault sampling can start. The App holds at most
three crash/counter map pairs, requests no additional Linux capabilities,
and has no Docker access or network listener. Core registers before enabling
the events and refreshes custody every 60 seconds. Two preallocated 1,024
record queues separate live reads from final crash evidence. Minor/major
fault sampling periods are 128/32; the raw counts are not allocated bytes.
The initial attachment and subsequent inventory checks limit monitored
threads to 128 (cooperative sampled limit for inherited threads). CPython
3.14.10 native x86-64 is the validated backend; unsupported builds fail
closed, explicitly report degraded coverage, and leave Memray available.

The monitor drains the live queue at most every 15 seconds into a checksummed
491,520-byte fixed disk ring per session, with one fsync per changed batch.
The three-session inventory therefore adds at most about 1.41 MiB of ring
files, plus bounded descriptors and at most two 768 KiB pending handoffs.
Neither routine rotation nor a live reader consumes the independent crash
queue. If custody is positively lost, or the host boot changes, recover the
last durable checkpoint and mark `coverage=checkpoint_only`; the final
uncheckpointed tail cannot be reconstructed. Temporary transport failures
commit the confirmed raw archive immediately with pending fault recovery;
later recovery attaches the completed fault artifact to that same archive
and atomically advances its manifest without reselecting rolling recordings.
The fault artifact and manifest-update space are reserved within the existing
metadata quota. Custody is released only after verified completion, or when
two newer confirmed incidents supersede the pending archive under the existing
retention policy. Unconfirmed terminations cannot displace protected recordings.
Graceful unload closes perf FDs
but preserves the last evidence until termination reconciliation. The
existing protected-archive raw and metadata budgets are unchanged.

Native ELF build IDs and offsets are captured at the sampled fault. A
bounded executable mapping inventory associates exact build IDs with file
names when verified. Missing Python frames or unmatched build IDs remain
unassigned; three sampled Python frames are not an exhaustive stack. Minor
and major faults do not establish net physical page ownership, so combine
their timestamps with measured RSS/guard evidence and Memray context. Live
nonfatal incident summaries and archived OOM summaries share the same
integration, Python library, native build-ID and unknown-context ranking,
so Python library evidence survives live checkpoint-ring rotation as well.
The native HAOS OOM replay archived 362 samples, including 331 identifying
the post-stop integration and library, with zero missing samples; a native
pthread test also identified libc. Production installation and post-cutover
observation remain separate from these isolated tests.

### Optional WebSocket message metadata (v0.4.7)

Enable **WebSocket message metadata (diagnostics)** in the integration options. This opt-in observer instruments new WebSocket connections on validated stock HA Core 2026.12.2/2026.12.3. It does not change frame size limits, message coalescing, or application behavior. It records queue byte thresholds, command types, contributing entity IDs when identifiable, frame sizes, and disconnects; for bulk state snapshots it identifies the largest already-serialized entities. It never records full message bodies or credentials, and leaves unknown sources unknown. The quiet path does not reserialize messages. A bounded asynchronous writer retains two rolling 512 KiB metadata files alongside existing profiler diagnostics; these files persist across Core process exits but are not automatically copied into confirmed-OOM archives. Status reports enabled, observed active connections, dropped records, and write failures. Disabling stops collection; existing connections created before enable are observed only after reconnect. Unsupported Core versions leave the ordinary profiler available and report the observer unavailable.

Isolated stock HA validation reproduced a 70.3 MiB coalesced frame exceeding the 64 MiB receiver limit from 80 synthetic state changes; without coalescing, all messages were delivered. Single oversized results and bulk state snapshots were distinguished. A real HA config flow, status, unload, bounded storage, and ordinary profiler lifecycle passed. This demonstrates the mechanism, not the cause of any particular production OOM. No change to the existing Memray, Stock Attribution, or Evidence Custodian safety/retention protocols.
