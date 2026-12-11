# hass-profiler

## HASS Profiler 0.4.3 — Memray allocation recording and Heapy census

Install **HASS Profiler** as a custom integration using HACS/Marketplace: add this repository (`https://github.com/ehendrix23/hass-profiler`) in the Integration category, download the release, restart Core when required by the integration loader, then add HASS Profiler in Settings > Devices & Services. The native integration needs neither a Supervisor App nor Pyscript, and reads Linux process/host measurements without Glances or REST polling. For upgrades from 0.3.1, disable automatic profiling in the existing integration options before updating and restarting. Validate a short manual Memray capture without a heap census while Core has sufficient headroom, then re-enable automatic recording. This avoids enabling the new rolling recorder during the initial upgrade startup.

The process memory metric is current Core RSS plus its swapped pages, in MiB, not container working set. CPU telemetry measures process CPU seconds over wall time (100% represents one logical CPU). CPU stack profiling remains outside this release. The native worker runs inside Core, so it stops when Core exits; persisted reports and raw interrupted recordings survive. On HAOS it writes `/share/Logs/hass-profiler/` (otherwise `hass-profiler-diagnostics/` in the configuration directory).

**Actions:** `hass_profiler.profile_memory` accepts `seconds` (5–60) and `include_census` (false by default), returns the saved report, and can preempt an automatic recording without overlapping trackers. `hass_profiler.status` returns current telemetry, recording status and the last result. Both require administrator privileges. Automatic mode never runs Heapy. See `custom_components/hass_profiler/README.md` for the operational and evidence contract.

Version 0.4.0 retains the existing 150 MiB/60 seconds and 300 MiB/5 minutes growth thresholds, but now starts bounded 60-second automatic recordings on healthy samples before memory alarms. The thresholds classify incident windows. Manual cooldown/rate limits remain; routine automatic rollovers are exempt. Housekeeping runs at startup and every 24 hours, even without an incident, and exposes its result in `hass_profiler.status` and `status.json`. Existing config-entry options are preserved. Do not run competing automatic profilers.

## Attribution, safety and release validation

Version 0.4.3 records the sampled process high-water mark, tracked heap at Memray's RSS peak, bounded peak attribution, and the exact sample and guards that stopped a recording. These measurements distinguish new tracked allocations from resident-memory growth the current window cannot attribute. It does not add production sampling, relax safety limits, or change normal rotation. If rollback is needed, download v0.4.2 in Marketplace and restart Core; preserve the diagnostic directory.

Version 0.4.2 keeps an existing automatic recording open briefly when a replacement cannot start, without changing the running safety limits or recording retention.

Version 0.4.1 corrects a production-specific analyzer import failure: the Python 3.14 subprocess already reserved approximately 1 GiB of virtual address space with only about 12 MiB RSS. It now has a bounded 512 MiB additional address-space allowance above a verified startup baseline (maximum 2 GiB baseline), plus a parent-side 384 MiB sampled RSS guard. The prior failed recording is eligible for one recovery attempt with the new analyzer version. The corrected analyzer was verified directly against that preserved production recording without a heap census.

Memray provides rolling native-allocation recording before memory alarms; manual-only Heapy provides an absolute Python heap census and limited root ownership evidence. Raw interrupted recordings survive Core exit and are decoded by a resource-limited subprocess when headroom permits. The previous unreleased 0.3.2 custom traversal was rejected after inadequate live attribution. Memray cannot retrospectively attribute allocations made before a recording window, and neither engine establishes exclusive ownership of all RSS. The Mac tests and the 20-test regression in the official HA 2026.11.3 Linux x86-64/musl container passed; see the integration README and experiments for limits and reproducible tests. Long-running production overhead is not yet established. Upgrade in stages as described above; if the new integration is unstable, disable automatic profiling and reinstall v0.3.1 through Marketplace followed by a Core restart. Keep the existing diagnostic files.

## Updates

Commit tested native integration changes, keep the manifest and runtime/report versions aligned for releases, and publish a corresponding GitHub release for Marketplace. A source-only documentation or repository cleanup does not require a runtime version change. No tokens, credentials, live configuration, or real incident recordings belong in this repository.

## Experiments

The `experiments/` directory contains a separate, undeployed manual process-probe candidate for future investigation. It is not a runtime dependency or an alternative installation. Do not deploy privileged process profiling until target identity, permissions, and overhead are independently verified. See `experiments/README.md`.
