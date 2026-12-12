# Sudden memory peak diagnosis: development acceptance gate

Baseline: 0.4.3 (`3eea0cdd6f1506c172ce61b0513cf1d9e35cc1a3`).
Release candidate: 0.4.4, Evidence Custodian App 0.1.0.

## Current 0.4.4 implementation acceptance — 2026-12-12

### Consolidated review repair and final verification

The subsequent read-only review reproduced three release defects. All three
were captured as failing regressions before repair and now pass:

- A second interruption during staging cleanup must not erase the original
  durable archive intent. Retries now preserve the intent and rebuild only
  owned derived files.
- A confirmed OOM must not depend on temporary fault-custodian availability
  for raw protection. The bounded archive commits with pending fault status;
  the later completed handoff is attached without reselecting ordinary files.
  Restart after attachment but before manifest commit is recoverable. A
  pending handoff can be retired only after two newer retained confirmed
  events positively supersede it. Partial checkpoint sources left by an
  interrupted fallback are removed only after verified commit or supersession.
- Nonfatal incident journals now use the same bounded ranking as OOM archive
  summaries, retaining Python library names and explicitly unknown context
  after live checkpoint rotation.

Final production-version image regression: **79 tests and 10 subtests passed
in 104.31 seconds** (Core 2026.12.2, Python 3.14.10, Memray 1.21.0,
Guppy3 3.1.7). All 41 focused fault/OOM tests passed. No changes to existing
Memray safety thresholds or two-incident archive storage quotas.

Final-source real-kernel delayed-custody replay also passed in the isolated
Mac Docker Linux VM with the matching x86-64 Core image under emulation:
actual 192 MiB no-swap cgroup OOM, old container removed, independent
custodian paused, new Runtime committed the protected raw archive, ordinary
rotation deleted the original, custodian resumed, and the same archive
completed with all 69 fault samples retained. Of the 32 samples in the
post-safety-stop interval, 31 identified the intended integration and Python
library. Zero publication failures or missing samples. The emulated replay
does not require native build IDs; the previous actual HAOS native replay
and native-library attribution receipts remain separately recorded below.
No kernel backend, custody protocol or add-on package change in this repair.

GitHub main was read-only checked at the unchanged 0.4.3 baseline
`3eea0cdd6f1506c172ce61b0513cf1d9e35cc1a3`. All temporary lab resources
were removed. The implementation and tested repair scope are complete.
The operator explicitly authorized a second self-review in place of the
unavailable independent review. That review found no additional blocking
defects, reran all 41 focused tests, and exercised the full 1,024-record
production-format fault artifact (723,366 bytes, with two protected raw
recordings and metadata below the existing 2 MiB per-incident limit).
Repeated interruption during source cleanup also passed. The reviewed source
was unchanged throughout the review. The operator authorized a controlled
release and deployment of both components. Production activation and
post-install verification remain distinct from these acceptance results.

The earlier acceptance rounds below are historical receipts; their defect
statuses and test counts are superseded by this section.

### Deployment-readiness review — 2026-12-12, 13:15 MST round

The operator authorized deployment only if ready. A fresh release-path
self-review reproduced two previously untested defects: a delayed older
confirmed OOM could evict its own newly committed archive before custody
release, and a same-process integration reload could advance the original
observation time and invalidate earlier fault samples. Both failures were
reproduced through `OomRecovery.startup()` before repair. Custody handoff
now executes on the verified committed archive before eviction, including
restart after commit; same-incarnation reload retains the first verified
identity and rejects contradictory host/container identity. Three new
regression tests cover these paths. Existing two-incident retention and
memory safeguards are unchanged.

Final source regression on Core 2026.12.2, Python 3.14.10, Memray 1.21.0,
Guppy3 3.1.7: **74 tests and 10 subtests passed in 104.23 seconds**. The
focused fault/OOM tests also passed after the initial two repairs. The
actual installed Core's Supervisor client getter and connection singleton
were checked against the matching image. Production was read-only verified
loaded, running 0.4.3 with automatic capture and healthy storage. No
release, commit, push, App installation, or Core restart was performed.

**Deployment decision: HOLD.** Independent read-only review of the frozen
high-risk diff is still required by the project's review discipline; no
independent reviewer tool is available under the operator's no-Codex
constraint. The previous SSH control socket has also expired; this does
not invalidate the prior native-kernel evidence. Do not label the complete
candidate production-ready until the remaining review gate is satisfied
or the operator explicitly approves an exception. The prior native replay
and App package receipts below remain valid for their tested snapshot and
unchanged kernel/transport components; the new regressions prove the
changed recovery/retention paths.


This section supersedes the earlier feasibility-round status and historical
open gates below. The candidate now includes production-source
`fault_kernel.py`, `fault_queues.py`, `fault_collector.py`, `fault_custody.py`,
`fault_native.py`, `fault_evidence.py` and the matching `fault_custodian/`
App. Runtime starts the collector only after OOM reconciliation, with a
verified incarnation, supported native build, healthy initial admission and
acknowledged crash-map custody. The ordinary Memray safeguards are unchanged.
The existing monitor drains/checkpoints the independent live queue; the
crash queue stays in custody until confirmed recovery commits its archive.

| Acceptance scenario | Current evidence |
| --- | --- |
| Previously allocated pages becoming resident | PASS on native HAOS: 128 MiB, 32,771 minor faults, 256 matching Python samples. Production backend additionally retained valid native build IDs. |
| Continued growth after Memray guard | PASS through actual production Runtime on native HAOS: guard stops Memray, fault sampler stays armed. |
| Genuine OOM and full container recreation | PASS: 192 MiB disposable cgroup, Docker OOMKilled, old container removed, real timestamped Supervisor kernel lines matched host PID/container/boot. New Runtime archived all 362 retained fault samples; 331 after the safety stop identified `custom:post_stop_owner`, `faulting_library` and `mmap.cpython-314-x86_64-linux-musl.so`. Zero missing samples or crash publication failures. Ordinary raw rotation did not evict protected evidence. |
| Native-only execution context | PASS on native HAOS: native pthread, 4,096 major faults, 128 sampled native-only frames, exact ELF build ID resolved to `ld-musl-x86_64.so.1`; no invented Python owner. |
| Custodian restart | PASS: real server restart while the collector owned its maps; same map IDs re-registered, then graceful close and release. |
| Whole-host reboot / simultaneous custody loss | PASS for durable disk-checkpoint fallback tests (including torn slot, bounded ring and explicit checkpoint-only coverage). Actual HAOS reboot was not performed. The final uncheckpointed tail is irrecoverable when all kernel references are lost. |
| Nonfatal fault burst | PASS: Runtime opens an incident and persists bounded fault context even if the normal RSS sample misses the transient. |
| Interrupted handoff and unavailable journal | PASS: durable confirmed event, write-before-pop, pending retry without a second successful kernel query, checkpoint fallback and source release only after archive commit. |
| App package | PASS: amd64 image built from HA Alpine 3.23 base; repository, App config and build config validated by the actual Supervisor 2026.12.2 schemas. Separate native test custodian ran with all capabilities dropped. |

Final 0.4.4 regression on the Core 2026.12.2 image with Python 3.14.10,
Memray 1.21.0 and Guppy3 3.1.7: **71 tests and 10 subtests passed in
103.96 seconds**. The final packaged App also started successfully under
Python 3.12 with a 64 MiB memory limit, read-only root filesystem, no network,
all capabilities dropped and no-new-privileges; its private socket returned
the expected absent-session response and graceful shutdown passed.

Native workload comparison on HAOS 18.4 / Linux 6.18.58-haos, using the
actual Core 2026.12.2 image, 60 seconds per arm: 1,200 HA state updates,
1,200 HA service calls, and an 8 MiB resident-fault workload once per second.
Baseline/armed process CPU 0.4651/0.5687 seconds (+0.1036 seconds per minute,
about 0.173% of one CPU core; +22.27% relative to this low CPU baseline).
Median event delay 0.765/0.839 ms; maximum 1.627/1.702 ms. Peak measured
RSS growth 144/384 KiB; 897 samples checkpointed in the armed run. This is
an isolated representative workload, not a day-long production guarantee.

Production configuration, privilege settings, mounts, installed Core and
Apps remain unchanged. Native disposable containers and their dedicated
volumes were used, then removed. No deliberate OOM was induced in actual
Core. Source versions are aligned to 0.4.4; App version is 0.1.0.

**Release boundary:** the implementation and controlled acceptance scenarios
are complete. Independent reviewer execution was unavailable without using
Codex, which the operator prohibited. Actual Supervisor installation,
production activation and long-running post-cutover observation are not
claimed; the original instruction forbade deployment. Sampling is not an
exhaustive byte-level or full-stack ownership audit. A future unsupported
Python build, unavailable custody, incomplete kernel journal, or storage
failure must be visible in status, not silently represented as successful
coverage. Re-run the full suite and the native replays before changing
the supported Python version, queue protocol, safety guards, or recovery
order. Never relax these acceptance checks to publish a release.

The required outcome is identifying the cause of a sudden Core memory peak
and retaining the evidence after the memory subsides, recovery or restart.
A successful capture or passing decoder regression alone is insufficient.

| Scenario | Evidence / remaining gate |
| --- | --- |
| Largest tracked allocation peak differs from RSS peak | Real Memray trace: separate temporal ranking at RSS peak must identify the correct tracked allocation context. |
| Large allocation without an integration frame | Real trace: preserve Python/native call-site evidence without inventing integration ownership. |
| Old resident pages with unrelated new allocations | Real Linux replay: explicitly report unresolved residency rather than attributing growth to unrelated allocations. This is a negative-control pass, not a successful diagnosis of the old pages. |
| Same virtual address reused between windows | Real Linux replay: a prior owner cannot establish ownership of the replacement mapping. |
| Report rotation after incident | Runtime test: compact aligned rankings survive ordinary report rotation in the existing incident journal. |
| Optional temporal replay timeout | Real primary decode remains usable and the optional result reports its failure. |
| Normal window | Skip temporal replay below 64 MiB of RSS growth; unchanged capture sampling. |
| Actual Linux OOM interruption | Disposable cgroup capped at 192 MiB, no swap: kernel oom_kill counter increments, interrupted trace recovers known 320 MiB allocation and report. This is not proof of the production termination classifier or protected archive. |
| Delayed residency and previously allocated pages | FEASIBILITY PASS, NOT WIRED: self-only eBPF samples the faulting task's actual CPython frame context, using the version-checked 3.14.10 debug-offset layout. The known touching integration is distinguished from the earlier reservation owner. Python allocator tracing and ordinary perf Python stack trampolines do not solve this. |
| Memory growth after capture guard stops recording | FEASIBILITY PASS, NOT WIRED: actual Memray capture obeys the availability guard; independent sampled kernel faults identify the calling integration and library in five successive post-stop replays. Three subsequent genuine 192 MiB cgroup OOM replays recover 22, 22 and 26 matching fault samples from a pinned map after victim death, with zero reported buffer gaps. The private lab mount survives process death only, not necessarily a recreated Core container or host reboot. |
| Confirmed Core OOM, startup and later rotation | LAB PASS: actual cgroup OOM, host D-Bus PID mapping, matching real kernel messages, real Supervisor client against captured-response endpoint, archive before startup pruning, rotate original, decode protected trace and recover known 320 MiB allocation. Focused tests cover ambiguity, unrelated kills, previous boot, repeated restart, transaction recovery, corrupted summary, holds and bounds. OPEN: direct production HAOS identity and journal access, and process-lifetime limitations in the correlation window. |
| Sustained production-like resource consumption | OPEN: compare long-running overhead and headroom under representative HA workloads. |

## Fault-attribution feasibility round (2026-12-12)

Experimental files: `fault_bpf_probe.py`, `fault_bpf_replay.py`,
`fault_bpf_validation.py`. These are deliberately excluded from runtime
imports and require an isolated, memory-capped Docker environment with no
swap. The lab used Core 2026.12.2, Python 3.14.10, the pinned Memray 1.21.0
and an emulated x86-64 userspace on the Mac Docker Linux VM. No production
capabilities, kernel mounts, Python hooks, or safety thresholds were changed.

- A scoped `sys.monitoring` fault-accounting prototype identified the actor
  but consumed approximately 33x CPU on the synthetic callback-intensive
  workload. Do not enable it as the continuous recorder.
- Linux perf alone exposed fault addresses, but the installed Python build
  reports `PY_HAVE_PERF_TRAMPOLINE=0`. The experimental eBPF program reads
  only the sampled task's own verified Python thread/frame/code filename
  structure; no locals or data values, no cross-process attachment. It
  captures up to three frame filenames at one sampled minor fault per 128
  events, not the original allocation owner or exact resident byte totals.
- Existing and newly created threads (including a native C call from a
  Python integration) produced four matching samples each. A separate
  forked process produced zero samples. Bounded initial thread inventory
  and the namespace-local process-ID check prevent accidental cross-process
  attribution. Missing/unavailable Python stack context is not ownership.
- Fixed 1,024-slot rolling array buffer with monotonic timestamps and sequence
  numbers: forced lab period-one stress produced 1,765 samples, retained
  1,024 newest records, and reported 741 overwritten or missing records.
  No stale older actor remained in the retained window. The production
  sample period must not be changed to the stress-test period.
- Five post-stop tests grew RSS by 129,524–131,576 KiB; each identified the
  correct touching integration and library, not the earlier reserver or
  decoy thread. Three real OOM tests subsequently recovered 22/22/26 matching
  samples after SIGKILL and a positive kernel `oom_kill` increment; only the
  disposable container's private bpffs was mounted. The recovered sample
  timestamps and sequences are strictly after the actual Memray stop.
- Eight paired runs per workload: callback-heavy baseline/armed median
  process CPU 19.221/19.155 ms; 128 MiB burst 2.540/2.595 ms. These short
  measurements include running the armed kernel sampler but not its one-time
  setup, and are not a native HAOS day-long overhead guarantee.

## Atomic queue, cross-container custody and archive handoff (2026-12-12)

This subsequent development round replaces the *experimental* array publication
mechanism with kernel-preallocated, lock-protected FIFO queues. A separate
live-drain queue prevents a healthy reader from consuming crash evidence.
Each queue holds 1,024 complete records; a separate fixed array counts sample
attempts and publication failures. `BPF_EXIST` overwrites the oldest queue
entry when full. Minor faults are sampled every 128 events; the experimental
major-fault period is one. Records use boot-clock nanoseconds, native TID,
fault kind and up to three Python filenames. The array probe remains a lab
comparison, not an alternate production implementation.

The isolated Core 2026.12.2 / CPython 3.14.10 lab verified:

- Four simultaneous workers: 1,362 attempted samples, 1,024 retained in the
  crash queue, 338 not retained, zero publication failures, 1,205 live
  samples drained concurrently, four correctly distinguished actors, zero
  samples after disabling the events. Sequence numbers need not reflect
  timestamp order across CPUs; the durable reader does not assume that.
- A real file-backed workload produced 4,096 major faults; the newest 1,024
  were attributed to the known Python integration, with zero publication
  failures. The period-one stress test is not a normal production workload.
- A genuinely native pthread running libc `strlen` produced 4,096 major
  faults and 1,024 retained samples with **no Python context**. The kernel
  build-ID stack probe returned 1,024 raw-IP-only frames and no valid build
  IDs under x86 userspace emulation. Native-only library identification is
  therefore still unverified; never substitute an unrelated Python owner.
- Eight paired short runs with the new two-queue backend: callback baseline
  / armed median process CPU 19.039 / 19.084 ms; 128 MiB fault burst
  3.208 / 3.159 ms. Noise and short workloads preclude an overhead guarantee.

The independent descriptor custodian (`fault_custody_lab.py`) runs in a
separate Docker container with all Linux capabilities dropped, no network,
no Docker socket or host mount, and a 64 MiB memory cap. It validates the
two map schemas from its own fdinfo and uses a private Unix socket with
session credentials; it keeps no more than two map pairs, refusing new
registrations rather than silently evicting existing evidence. It does not
execute BPF or inspect target process memory. This is a lab alternative if
the actual HAOS Core has no existing persistent bpffs mount; it is not an
approved or installed add-on. It cannot survive its own death or host reboot
without another durable mechanism. Registration/custodian restart recovery
and continuous live disk checkpointing remain implementation gates.

Three real disposable 192 MiB cgroup OOM/container-removal replays passed.
Docker reported `OOMKilled=true`, exit 137, and the controller removed the
victim container before creating the successor. The first retained 140
fault samples, including 34 from the post-stop actor. The next two used
real host-PID D-Bus identity, captured kernel kill messages, and the normal
`OomRecovery` archive path. They retained 138/124 samples and identified
32/25 samples from the intended post-stop library and calling integration.
Both injected a failure after durable append but before queue pop, then
resumed without duplication and removed the ordinary raw recording while
preserving its protected archive link. The final manifest reports the
post-safety-stop interval, 25 samples from `custom:post_stop_owner` and
`faulting_library`, one unassigned sample, and zero missing samples.

New production-source *development* module `fault_evidence.py` implements
the bounded, validated disk handoff of a confirmed dead queue, fsync before
pop, interrupted-tail repair, identity and lifetime checks, an atomic
completion rename and byte-level checksum verification. It does not arm a
sampler. The existing OOM archive consumes completed source artifacts and
verifies a compact time-correlated fault-context summary on reopen. The
same existing per-incident metadata quota is enforced; context journals
are admitted only if room remains for the fault artifact and reports. The
source is released only after verified archive commit. Eight focused tests
cover interruption, budget, identity, lifetime, full capacity, out-of-order
publication, archive recovery and context selection. The full suite ran
with the exact Core image. Final production-source diff regression:
**67 passed, 10 subtests passed in 103.03 seconds**, Core 2026.12.2,
Python 3.14.10, Memray 1.21.0, Guppy3 3.1.7. The final real-kernel
cross-container replay ran immediately before that suite and passed.
`git diff --check` passed. No staged changes, commits, pushes or deployment;
the temporary lab containers/volumes were removed. Independent review has
not been performed.

**Historical activation boundary:** direct inspection of the actual Core
mount namespace and kernel BPF access was initially unavailable. No
production permission, mount, container, integration, or configuration
change was made. Native x86 kernel/build-ID attribution, the actual Core
capabilities and durable mount choice, the production collector lifecycle
and ongoing disk checkpoint path, independent review, and sustained
representative HA resource overhead remain open. Do not equate successful
lab OOM replays with a deployed profiler.

### Live read-only HAOS verification — 2026-12-12 (supersedes SSH blocker above)

An authorized read-only inspection of the actual Core environment succeeded.
No account, permission, kernel, mount or container setting was
changed. The actual running Core process and a short read-only Python probe
in the same mount/PID namespaces were inspected:

- Native x86-64, Linux `6.18.58-haos`, Python `3.14.10`, no Python perf
  trampoline (`PY_HAVE_PERF_TRAMPOLINE=0`). Core is root, privileged,
  seccomp-unconfined, with BPF, PERFMON, SYS_ADMIN and SYS_PTRACE effective.
  Core had 66 threads at inspection (below the experimental 128-thread cap;
  this is not proof of the maximum under load).
- Actual kernel `/proc/config.gz`: `CONFIG_BPF`, `CONFIG_BPF_SYSCALL`,
  `CONFIG_HAVE_EBPF_JIT`, `CONFIG_PERF_EVENTS`, and `CONFIG_BPF_EVENTS` are
  enabled. `/proc/filesystems` advertises `bpf`. Runtime sysctls are
  `perf_event_paranoid=2` and `unprivileged_bpf_disabled=2`; do not change
  them. Actual BPF program load/attachment remains untested on production.
- Core mount inventory contains **no bpffs mount**. `/sys/fs/bpf` is a
  directory on sysfs, not persistent BPF storage. No supported existing
  writable persistent BPF mount was established. `/share` is a writable
  persistent bind mount backed by ext4; an independent Unix-socket custodian
  is the demonstrated alternative, subject to production lifecycle/security
  review and approval of the additional service. Do not mount bpffs or
  modify Supervisor's Core container configuration as part of this check.
- Host D-Bus socket query `GetConnectionUnixProcessID` succeeded from the
  read-only Core-container probe, returning a host PID different from the
  namespace-local PID. This verifies interface availability, not a persisted
  incarnation marker from the running integration.
- The actual installed Supervisor client uses its existing Unix socket.
  Current journal boot ID matched procfs; five kernel lines were returned,
  all matching the proposed ISO timestamp parser (milliseconds and UTC
  offset); a bounded realtime-range query also completed successfully.
  No kernel logs fell within that particular five-minute query. No
  production OOM was induced and the full production classifier/recovery
  path remains unexercised.

Production remains unchanged. Native BPF verifier/stack coverage and
end-to-end collector lifecycle, independent review, sustained overhead,
and durable recovery if the custodian itself dies or the host reboots
remain release gates. The lack of an existing persistent bpffs mount
requires an explicit design decision; do not silently introduce a service
or a host mount.

### Historical release blockers for fault attribution (superseded by current acceptance above)

The lab mechanism proves a possible solution, but is not a production-ready
kernel profiler. Do not move the raw experimental instruction builder into
the integration merely because the synthetic cases pass. Required before
activation:

1. Confirm the actual HAOS 18.4 / Supervisor 2026.12.2 Core process can use
   the required perf and BPF interfaces without privilege changes. The
   matching upstream Docker kernel fragment enables `CONFIG_BPF_SYSCALL`
   and the Supervisor source starts Core privileged; neither proves runtime
   helper availability or a writable persistent bpffs mount.
2. Establish the lifetime of the pin across real Core process and Docker
   container restarts. A private mount does not guarantee survival of a
   destroyed mount namespace; kernel reboot also loses maps. Do not create
   or expose a host mount without authorization. A separate collector or
   a safe disk checkpoint may be necessary if the existing mount is unsuitable.
3. Validate native x86-64 execution, kernel verifier compatibility, safe
   concurrent record publication/reading (double reads alone are not a
   complete concurrency proof), thread exit and TID reuse, stack-depth and
   unsupported-build failure paths, major faults, native-only worker
   attribution, sampling sufficiency, and lifecycle/cleanup of attachments.
4. Wire a production-quality bounded collector to the existing Runtime and
   OOM archive only after those checks. Recovered fault evidence must be
   identity-bound, time-correlated to actual RSS growth, independently
   retained across rotation, and distinguish sampled fault execution context
   from allocation provenance and physical memory ownership.
5. Re-run the complete end-to-end and regression acceptance suite, independent
   review, and sustained representative HA overhead measurement. No release
   or deployment based only on the feasibility tests.

Tests: `tests/test_peak_diagnosis.py` (real pinned engine and runtime),
`tests/test_oom_evidence.py` (classifier, persistence, startup and rotation),
`experiments/kernel_oom_replay.py`, and `experiments/kernel_oom_archive_replay.py`
(only run in isolated constrained Docker containers; the scripts refuse
an incompatible memory/swap environment). The latter uses a separate lab
D-Bus daemon in the Docker VM host PID namespace and reads the lab kernel
log; it does not connect to the production HAOS host.

The initial candidate passed 35 tests and two subtests in the Core 2026.12.2
Linux image using Python 3.14.10, Memray 1.21.0 and Guppy3 3.1.7. Subsequent
focused tests also covered same-address reuse, replay timeout and the
below-threshold fast path. The pre-archive candidate passed 38 tests and
two subtests in the Core 2026.12.2 image. Two actual kernel-to-archive
replays in that image passed, retaining and decoding the known 320 MiB
allocation after ordinary raw retention removed the original name.

The expanded Core 2026.12.2 regression completed with 58 tests and 10
subtests passing (103.27 seconds). A subsequent archive-eviction hardening
uses a durable rename before unlinking old archive contents; all 21 focused
OOM tests passed in the pinned-engine Linux image, including simulated
interruption after deletion of the old manifest. A complete final-diff
production-image regression and independent review remain release gates.

An initial decoder-only benchmark of the same approximately 0.84 MB trace
gave median wall times of 0.2051 s baseline / 0.2095 s candidate for normal
work and 0.2071 s / 0.2252 s for a peak. This is not evidence of bounded
overhead over a production day or of performance on large traces.

Do not publish a release as a complete peak diagnosis solution until the
open gates are resolved and the applicable end-to-end tests pass. This
checklist is a documented release criterion, not an automated CI gate.
