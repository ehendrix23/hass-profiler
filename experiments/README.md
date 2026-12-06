# Experimental process probe (not deployed)

This is a manual, standalone Linux diagnostic proof of concept. It verifies a caller-supplied PID and start time before and after collecting bounded numeric `/proc` data, including RSS, anonymous/file-backed memory, swap, threads, and counts of open file descriptors/sockets. It never writes live process memory, retrieves locals, or logs raw command lines. The experimental py-spy command wrapper samples nonblocking at 10 Hz for 5 seconds, checks host memory headroom and PID identity during the run, caps output at 256 KiB, kills the sampler at a 10-second deadline, and returns only result metadata. It discards raw stack files; safe stack-label persistence and automatic trigger integration are not implemented.

Run tests from this directory: `python -m unittest -v test_process_probe`. The process metadata test uses a real local PID; sampler tests use an executable stub, not real py-spy. The binary could not be downloaded into the test environment. Do not treat the wrapper as a validated production sampler.

Next gates: identify the actual Core process and verify host PID/start-time identity, use a separate experimental environment with no HA API token or Docker socket, confirm the minimum needed host PID and tracing permissions, validate real sampling of a disposable Python 3.14 process, then perform a short headroom-gated Core sampling POC only after explicit approval. This experiment is separate from the native integration; do not change production privileges. No automated stack profiling, privilege changes or heap attachment have been enabled by this experiment.

Stack sampling is activity evidence, not allocation provenance. Allocation attribution requires a separate controlled POC, e.g. tracemalloc or a supported native allocator tracer, including real memory/CPU overhead and capture of short-lived growth. Never automatically enumerate the entire heap when memory pressure is already critical.

Reference: https://github.com/benfred/py-spy (nonblocking stack sampling); https://contributors.home-assistant.io/apps/guides/security/ (host access and protection).

## Heapy and Memray validation on macOS (2026-12-05)

`profiler_engine_probe.py` creates a fresh, disposable Home Assistant Core process and configuration for each case. The fixture integrations are loaded through HA's own component loader, allocate known Python and OS-backed native buffers through HA services, and exercise real input-boolean service calls and state changes. Nothing connects to the household, reads the existing test instance's configuration, changes the running instance on port 8124, or deploys to production. Dependencies are installed only in the isolated `uv run` environment. The supervisor limits the disposable process to a sampled 800 MiB RSS, 256 MiB capture file, and 60 seconds; it can terminate only its own child. These are experiment limits, not proven hard real-time bounds.

Reproduce on the Mac:

```sh
uv run --no-project --python 3.14 \
  --with 'homeassistant==2026.11.3' \
  --with 'memray==1.21.0' \
  --with 'guppy3==3.1.7' \
  --with 'psutil==7.2.2' \
  python experiments/profiler_engine_probe.py baseline heap native python worker startup kill heap-stress worker-pressure worker-file worker-kill sustained-baseline sustained-worker
```

Every result includes an explicit acceptance check; the command exits nonzero if any scenario fails. The tested environment is Apple Silicon macOS, CPython 3.14.2, HA 2026.11.3. Full HAOS/Linux and musl compatibility has **not** been demonstrated by this experiment.

Observed results:

- Absolute Heapy census found the 24 MiB Python buffer allocated before profiling, and distinguished the 8 MiB buffer shared by both roots from exclusively dominated objects. It did not count the 12/20 MiB native mappings as Python heap. The large census completed with about 2.39 million reachable objects; the observed maximum loop delay was 418 ms. A census is not safe to automate as an emergency action merely because it succeeded on the Mac. It does not reconcile all process RSS or provide exhaustive ownership for every integration.
- Memray native capture attributed a newly allocated 20 MiB OS-backed mapping to `probe_beta`, retained Python buffers and small allocations to `probe_alpha`, and recorded a 48 MiB temporary allocation at the process allocation high-water mark. Starting before HA imports also captured the preexisting fixture allocations and import/initialization call paths. Call-path attribution does not prove exclusive retained ownership, especially for shared allocator arenas. Capture windows cannot retrospectively recover allocations made before tracing starts.
- The worker-thread path captured allocations on the HA event loop. In one matched 6,000-toggle/state-update run, baseline versus worker capture: 5.347 vs 5.436 seconds wall time, 0.181 vs 0.319 CPU seconds, approximately 350.1 vs 360.2 MiB sampled peak RSS, 12.44 vs 16.33 ms maximum heartbeat delay, and 118,913 bytes final uncompressed recording. These are short test-specific measurements, not continuous-production budgets; individual runs vary.
- The growth guard stopped after a deliberate 32 MiB allocation crossed a 16 MiB sampled growth threshold, preserved that allocation's attribution, and did not record the subsequent 20 MiB mapping. The deliberately tiny file threshold stopped the worker before test allocations. File size and RSS guards are cooperative; Memray's initial file allocation and allocations between checks can overshoot them. Do not claim a hard cap.
- Both direct and worker-thread `SIGKILL` tests recovered the expected known allocations from the standard recording in a separate process. The reader emitted `Invalid record type` for the interrupted tail. Treat such captures as partial evidence, not an exact final live-allocation census or guaranteed recovery in every crash. The aggregate recording format was intentionally not used.

Decision: keep this experiment separate from the active native integration. Use Memray worker-thread pre-trigger recording as the preferred next candidate; validate longer capture duration, aggregate storage budgets, recording gaps, cancellation, restart recovery, isolated parsing, and real Linux/HAOS resource overhead before wiring or enabling continuous automatic production capture. Use Heapy only for deliberately requested, headroom-gated baseline diagnostics after additional platform-specific safety testing. Do not install either engine or change production thresholds based on this experiment. The previously tested 0.3.2 root-census candidate remains unaccepted for production.

## Integrated 0.4.0 candidate validation (2026-12-05)

The development candidate now wires both engines into the existing config-entry controller. `integrated_rollover.py` loads a copy of the exact candidate through HA's actual component loader into a disposable configuration; the existing HA test listener on port 8124 and production remain unchanged. It uses actual Mac process RSS/available memory via psutil and substitutes Linux-only swap/procfs measurements. It executes the unshortened automatic recording duration, real HA service/state workload, next-window rollover, manual preemption, persisted report, cooldown, and config-entry unload. The supervising process limits only its own disposable child.

```sh
uv run --no-project --python 3.14 \
  --with 'homeassistant==2026.11.3' --with 'memray==1.21.0' \
  --with 'guppy3==3.1.7' --with 'psutil==7.2.2' \
  python -u experiments/integrated_rollover.py
```

Observed passing run: 60.171 s first recording; 0.184 s rollover gap; 1,180 real input-boolean service calls and 1,180 state updates; 33,554,433 bytes attributed to `custom:probe_alpha`; 20,971,520 bytes to `custom:probe_beta`; incident flagged; 148,970-byte first recording; manual capture attributed 8,388,608 additional native bytes; cooldown and unload passed. Sampled child peak RSS 254,754,816 bytes, maximum observed heartbeat delay 62.48 ms, workload-window CPU 0.617 s. These numbers describe this controlled Mac test only. The final 20-test native regression passed, including actual abrupt process termination and Runtime startup recovery, pressure-stop/deferred parsing, existing tracker preservation, raw retention, manual preemption, and Heapy shared-root handling. The regression uses procfs fixtures where macOS lacks Linux metrics. The integrated rollover was run before the final checkpoint-persistence error-handling hardening; the final regression includes that source revision.

The full HA 2026.11.3 + Memray 1.21.0 + Guppy3 3.1.7 dependency set resolved for `x86_64-unknown-linux-musl`, Python 3.14.10, with wheels required for both profiling packages (`uv pip compile ... --only-binary memray --only-binary guppy3`). This does not execute either engine on the target. The Mac Docker daemon was not running and no alternate local Linux runtime was present; the separate Linux execution environment could not download Python 3.14. Target HAOS runtime validation and prolonged resource-overhead validation remain blocked, so 0.4.0 is not released or deployed.

### Linux release validation (2026-12-05)

The earlier Docker availability blocker was resolved by starting the installed Docker Desktop. The official `ghcr.io/home-assistant/home-assistant:2026.11.3` x86-64 image (digest `sha256:24e541ddae5818bf8eb27898b9ba00d0c344a655aa5097e9e9bd4b19356be847`) reported CPython 3.14.10 and musl libc 1.2.6. Pinned Memray/Guppy3 installed and imported successfully. All 20 native regression tests passed in 44.873 seconds inside a disposable, network-isolated container with a read-only source mount and 1536 MiB memory limit. The full-duration integrated rollover also passed: 60.105 seconds first capture, 0.382 seconds rollover gap, 1130 HA service calls and 1130 state updates, 33,554,433 Python allocation bytes attributed to probe_alpha, 20,971,520 native allocation bytes to probe_beta, 8,388,608 native bytes in the manual capture, incident flagged, 124,389-byte first recording, and successful manual preemption and unload. Observed maximum heartbeat delay was 19.394 ms and sampled peak child RSS was 323,833,856 bytes. The Mac uses x86 CPU emulation for this image; the tests do not establish the native HAOS host's long-duration overhead. With user authorization, the release can proceed via a staged live activation (manual-only first, then automatic after successful short Memray capture). Keep v0.3.1 available for rollback. Do not interpret this as acceptance of unattended automatic Heapy scans.

### Production canary finding and 0.4.1 correction (2026-12-05)

The first manual 0.4.0 native recording succeeded, but its analysis subprocess failed during Memray import with OSError 12 because the fixed 512 MiB RLIMIT_AS was smaller than its pre-existing 1,056,004 KiB virtual address space (11,928 KiB RSS). The corrected analyzer allows 512 MiB above a startup VMS baseline bounded at 2 GiB and adds a parent-side sampled 384 MiB RSS guard; the original CPU, duration and storage limits remain. The new large-virtual-mapping and prior failed-recording recovery tests failed before the fix and passed afterward in the exact Linux test image. The corrected analyzer also successfully decoded the original preserved production capture with native traces, no reader warnings, and 112,024 KiB sampled peak analyzer RSS, using a temporary bounded subprocess launcher that was removed afterward. No new heap scan was performed. The recorded bytes describe only that capture interval, not total existing Core RSS. Raw production captures and local diagnostic details are not included in this repository.
