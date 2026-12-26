# Aegis / JIMNET bounded resource pressure lab

Research isolated C++ Linux x86-64 test utility. Maintainer Riely-James Glen Dionne, Aegis Forge / JIMNET. Additive research candidate; no publication or live-system changes. Source and native executable included.

The test intentionally sends resource-overflow **requests** to the same reusable resource admission gate delivered with the previous Linux add-on. It is a small scoped validation tool, not a host-crash or unrestricted hardware-exhaustion utility.

## Run

    bash build.sh
    ./bin/aegis-pressure-lab admission
    ./bin/aegis-pressure-lab native-limits

The admission mode uses fixed budgets: 16 KiB logical RAM, 8 KiB logical VRAM, and two logical CPU slots. It challenges each separately with one-unit-over-remaining and one-unit-over-full requests, maximum uint64 requests, and mixed-resource requests. The independent expected-outcome table checks actual gate decisions, exact counters and whether each rejected request reached a dispatch boundary. It then releases all tickets, checks zero counters and verifies legitimate work is admitted again. These requests are never passed to a GPU allocation API.

The native mode separately spawns one bounded child at a time and applies genuine Linux resource limits before exercising them:
- RAM: 64 MiB virtual-address limit. Positive one-page allocation, then a 65 MiB virtual-map attempt rejected with ENOMEM. No host RAM exhaustion.
- CPU: one core, one child, one-second soft CPU limit and two-second hard limit; SIGXCPU is the tested containment condition. Parent wall timeout kills only its own test child if termination fails.

Return 0 for verified controls, 1 failure, 2 incomplete/usage. Do not treat a missing capability or unexecuted check as a pass.

## Results
Actual release executable: 15/15 admission/recovery controls passed (11 over-budget requests denied, zero denied requests reached the dispatch boundary, recovery and legitimate subsequent admission both succeeded). Independent UBSan-instrumented admission rerun also passed 15/15. Native Linux limits: 2/2 controls passed. Those are actual RAM/CPU containment results; GPU hardware allocation was **not** attempted or verified.

The VRAM portion currently tests gate-level logical overflow and defense, not CUDA/ROCm driver enforcement or physical GPU exhaustion. For physical GPU qualification, use a dedicated idle lab GPU and an actual authenticated allocator broker with explicit tiny hard budgets and fresh memory telemetry. Verify a permitted small allocation, denial of an over-budget request *before* device allocation, actual release, cancellation/recovery, and maintenance of headroom, without overrunning physical VRAM or other users/jobs. The user's current running JIMNET model was not disturbed. Production integration remains pending.
