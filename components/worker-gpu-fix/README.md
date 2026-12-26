# Aegis Worker Posture + GPU Telemetry Fix

Research additive Linux x86-64 candidate for RED TEAM 1 TOOLKIT. Maintainer Riely-James Glen Dionne / JIMNET / Aegis Forge.

The previously tested bare process correctly failed the minimum restricted-worker profile (NoNewPrivs=0, seccomp=0). Do not suppress that warning or claim it was a test of all JIMNET processes. `aegis-guarded-worker --verify` installs the exact existing Foundation native process/network syscall restriction into its own dedicated short-lived worker, then verifies non-root identity, zero effective/permitted/ambient capabilities, NoNewPrivs, kernel seccomp filter, and denied local socket/socketpair operations. The worker never changes system services. This is a restricted native test worker, not complete namespace/filesystem isolation and not live JIMNET integration.

`aegis-gpu-telemetry snapshot` is a separate trusted collector prototype that uses NVIDIA NVML read-only queries, including device memory totals, free and used, GPU and memory activity, and driver-buffered GPU utilization sample timestamps when available. It never allocates GPU memory, enumerates user processes, changes device settings, or runs compute. Three fixed samples at 1.1-second intervals, maximum 16 devices and 4,096 driver samples. A cached/unavailable/unreasonable sample cannot count as fresh. Memory occupancy is distinct from memory activity; the memory-info API does not provide a device source timestamp, so its timestamp qualification remains explicit. Collector output is unsigned, not an authenticated broker input or a proof of guard enforcement. No host exhaustion or stealth experiment.

## Use

    bash build.sh
    ./bin/aegis-guarded-worker --verify
    ./bin/aegis-gpu-telemetry selftest
    ./bin/aegis-gpu-telemetry snapshot

For the snapshot exit 0 means all three memory/utilization read sets succeeded, not that independent source freshness, enforcement or all GPUs qualified. Exit 2 is unavailable/incomplete. Non-NVIDIA hosts are unsupported in this prototype. The trusted supervisor should time-bound this collector and run it with the actual approved vendor library in a trusted environment. Do not assume it resides in the same constrained decision process; the collector may need driver device access and the decision worker should retain its restrictive posture.

Cloud build passed strict C++20 warning flags. Native guard profile and local denial checks passed; 13/13 GPU freshness/math fixture controls passed. Cloud has no accessible NVIDIA driver, so actual GPU snapshot returned unavailable (exit 2). Subsequent actual Fedora validation is summarized in the root QUALIFICATION.md; original receipts are retained by the maintainer.

Official ABI references:
- [NVML Device Queries](https://docs.nvidia.com/deploy/nvml-api/latest/api/group__nvmlDeviceQueries.html)
- [NVML device structures and sampling types](https://docs.nvidia.com/deploy/nvml-api/latest/api/group__nvmlDeviceStructs.html)
- [Memory info structure](https://docs.nvidia.com/deploy/nvml-api/latest/api/structnvmlMemory__t.html)

Existing production services, privileges, configurations, and deployments remain unchanged. Refer to the root RELEASE-STATUS.md for license and disclosure status.
