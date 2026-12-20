# HASS Profiler Stock Attribution

Optional companion for the HASS Profiler integration on the tested x86-64
HAOS/Core CPython 3.14.10 combination. This is a Supervisor App, not a
replacement Core image. It exposes no ports, has no Docker socket or host PID
namespace, and requests only BPF and PERFMON in its app configuration. It
does not replace or add permissions to the existing Evidence Custodian.
The App image reuses the stock 2026.12.2 image layers and replaces the entry
point with the observer only.

Install/start the App before loading HASS Profiler 0.4.6. The App starts in
Supervisor's initialize phase. The native integration registers its own
independently resolved host PID, local PID/namespace, container and verified
CPython interpreter layout after the integration loads. Early reservations
before this registration are not attributed to a Python owner. No scripts
are injected into Core. Restarting the App uses the current Core registration;
a different Core generation gets an independent ledger.

The observer keeps address ownership for large anonymous mappings while
tracking successful unmaps and remaps. It samples page faults rather than
tracing every Python allocation. Unknown/missing owners and drops are not
replaced with guesses. Sample counts are not RSS bytes. The mounted
diagnostics folder is a private local handoff: the App writes bounded,
provisional reports, never classifies a termination and never writes to the
OOM archive. Only the integration's existing positive kernel OOM
confirmation can include a matching provisional report in a permanent
archive. A manual kill does not result in a protected archive.

## Mapping coverage

The collector checks delivery completeness by sequence number and applies
complete events in kernel timestamp order. A brief cross-CPU reorder does
not clear ownership. If delivery cannot be verified within the existing
bounded handoff, or a kernel loss or late mapping is detected, the collector
clears uncertain ownership and retains independent page-touch counts.
New, verified mappings can establish ownership again.

Capture JSON keeps the existing `mapping_gaps` total and records
`mapping_gap_reasons` and `kernel_event_losses` separately. The latter
distinguishes rejected queue pushes from syscall entry/exit pairing errors.
A single reset can cover many dropped records; none of these counters are
bytes. The Core integration and kernel-confirmed archive contract are unchanged.

## Release validation

The x86-64 HAOS lab used unmodified Home Assistant Core 2026.12.2 and
CPython 3.14.10. The packaged observer automatically registered each Core
generation. After a kernel-confirmed Core cgroup OOM, the integration archived
609 samples naming the fixture that reserved the memory and the fixture that
made it resident, with zero mapping gaps. A manual SIGKILL created no OOM
archive. Core recovered with the same observer still running.

Three paired on/off runs repeatedly reserved and touched 20 MiB regions.
The observer used about 16 MiB of resident memory. Median paired workload
wall time increased 4.5%, and thread CPU time increased 4.4%. This is a
synthetic stress workload on an emulated lab CPU, not an estimate of ongoing
overhead on a production host.

Operational check: the admin `hass_profiler.status` action should report
`stock_attribution.state=recording`, with a fresh Core session. A stopped or
unsupported observer leaves the regular profiler and recovery independent.
Stopping the App disables the additional probes without restarting Core.
Reinstall the prior integration version only if a rollback of the Core
integration itself is needed. Never delete the existing protected evidence
or stop its separate Evidence Custodian for this rollback.
