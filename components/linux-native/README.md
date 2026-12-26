# Aegis Forge / JIMNET Linux native security add-on

Research release candidate. Maintainer: Riely-James Glen Dionne, Aegis Forge / JIMNET. AI-assisted implementation and independently checked runtime evidence. This additive kit is separate from the earlier C++ integrity and filesystem auditor; the supplied Foundation archive remains unchanged. No release, external target, credentials, network probing, or live configuration changes.

## Linux-native tools

- `aegis-linux surface`: read-only discovery of TCP listeners and unconnected bound UDP sockets in the current Linux network namespace, using kernel proc tables. Reports protocol, local port and wildcard/interface/loopback binding class; non-loopback bindings are review candidates, not proof of firewall reachability. Reads IPv4 and IPv6; failed/malformed tables produce incomplete status. No network connections or packet sending. It omits IPs, process IDs, usernames, remote endpoints, and payloads.
- `aegis-linux posture`: checks the current process's effective identity, effective/permitted/ambient capability sets, NoNewPrivs and seccomp mode against a minimal restricted-worker profile. Passing that profile is NOT proof of network, mount, or filesystem isolation. Does not change process privileges.
- `aegis-linux ipc-selftest`: actual Linux AF_UNIX socketpair and kernel SO_PEERCRED checks, including identity mismatch and invalid descriptor controls. The socketpair is unnamed and private to the process; no listener, no remote endpoint. Does not simulate a separate OS user's credentials.
- `aegis-resource kernel-selftest`: two fixed tests on sacrificial local children, with positive RAM control, OS-enforced virtual-memory over-budget rejection, and OS-enforced one-second CPU limit. The RAM child has a 64 MiB address-space limit; the oversize attempt is an unmapped/rejected 65 MiB virtual mapping, not host exhaustion. CPU test uses one child and one core with a hard bound and a five-second parent timeout. If the required kernel limit cannot be established, report not executed. This test does not use the GPU.
- `aegis-resource selftest` and `include/resource_gate.hpp`: reusable C++ admission-control component. Atomically reserves RAM bytes, VRAM bytes and CPU slots against explicit caps, using overflow-safe subtraction and a limited reservation inventory. Rejected requests have no partial allocation, cross-gate and duplicate release are rejected, and concurrent requests cannot exceed budgets. GPU free-capacity arithmetic retains fixed headroom. No actual GPU allocation or device manipulation; GPU accounting is not an operating-system or driver quota.

## Build and run

Linux x86-64 executables included. Built and actually run on Linux, GCC 14.2; source uses C++20, POSIX/Linux APIs, pthreads, no additional libraries. Source build on Fedora recommended; not actually tested on Fedora or Windows.

    bash build.sh
    ./bin/aegis-linux selftest
    ./bin/aegis-linux surface
    ./bin/aegis-linux posture
    ./bin/aegis-linux ipc-selftest
    ./bin/aegis-resource selftest
    ./bin/aegis-resource kernel-selftest

Return 0 for pass/no review findings, 1 for failures/review findings, 2 for usage or incomplete check. The compiled tools do not accept arbitrary remote targets or arbitrary resource pressure values. Kernel tests perform a short, fixed local process test only. Use only within a designated lab; no live production changes.

## Evidence

- 21/21 Linux parser/posture controls passed with release executable and UBSan-instrumented build. Native runtime read all four proc tables. The first runtime detected a real IPv6 header difference; parser fixed to accept both actual Linux variants and regression added. Two loopback endpoints, no non-loopback review candidates in this cloud namespace. Ephemeral ports removed from the saved receipt; no conclusion about Forge's deployed host.
- Restricted-process posture met the stated minimum profile in the cloud runtime. Actual local IPC kernel credentials: 5/5 checks passed. Separate OS users were not created/tested.
- 19/19 admission controls passed in the release and UBSan-instrumented builds, including exact limits, overflow, cross-gate token rejection, receipt ceiling and 16 concurrent attempts for 8 slots.
- Both real Linux kernel resource controls passed: small RAM mapping accepted; larger mapping rejected with ENOMEM; the CPU child stopped on SIGXCPU. 47 distinct controls in total across the four suites (21 parser/posture + 5 IPC + 19 admission + 2 actual kernel). No GPU allocation test.

## Integration requirements before using these as production AI defenses

The header is a component for a trusted local broker. It does not yet call JIMNET's runtime or enforce actual GPU memory. Each independent GPU needs a separate gate tied to fresh driver telemetry and a common scheduler. The broker must reserve model weights, KV cache, scratch space, and projected batch/context growth before dispatch; use checked arithmetic for sizes and deny any stale/uncertain telemetry or over-budget request. Keep real headroom; release tickets only after physical allocation is confirmed freed. Never expose ticket objects as caller authority; authenticate job identity and bind internal tickets to that job.

For host RAM and CPU, install per-worker cgroup v2 resource controls in the supervised runtime (memory.max, memory.high, cpu.max, pids.max as suitable), plus cancellation deadlines and byte/queue bounds. RLIMIT_AS limits virtual address space, not physical RSS; RLIMIT_CPU limits process CPU time, not a whole descendant tree. The tests here validate Linux's local process limits, not complete cgroup isolation, GPU memory quotas or failure recovery. Keep independent host telemetry and a guarded scheduler; avoid concurrent stress on a shared production model. The full GPU admission, telemetry, actual accepted/refused allocation, release, and crash-reconciliation integration must be separately verified on isolated GPU hardware before claiming GPU protections.

No claim about prevalence of AI attacks or resistance to all resource-exhaustion attacks. Nothing has been published or signed.
