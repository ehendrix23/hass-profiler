# HASS Profiler evidence custodian (development candidate)

This App holds at most three pairs of bounded BPF map descriptors: the active
Core incarnation and up to two pending terminations. It uses a private Unix
socket in the existing shared diagnostics directory. It needs no additional
Linux capabilities, privileged mode, host mounts, network listener, Supervisor
API token or Docker socket. It does not execute BPF or inspect target memory.

The integration creates the self-only fault sampler using Core's existing
permissions, validates and registers the map descriptors before enabling
sampling, and retries registration periodically after an App restart. Core
also checkpoints the recent samples on disk. Loss of the App and Core, or
host reboot, can lose the final not-yet-checkpointed tail; that limitation
must be recorded explicitly in the recovered evidence.

Only install alongside the matching HASS Profiler collector. The App itself
does not classify OOMs or delete archived incidents. The shared diagnostics
directory is inside the existing trusted HAOS Apps boundary; root Apps with
share access are not isolated from each other by UNIX owner permissions.
