# Aegis Saturation Watch — research Linux C++ add-on

Maintainer: Riely-James Glen Dionne, Aegis Forge / JIMNET. AI-assisted implementation. This is a research lab candidate. It is not wired into the production JIMNET, Forge, GPU allocator, or firewall.

Goal: preserve defensive visibility while AI workloads are under resource pressure, and treat missing visibility as a failure instead of interpreting missing data as a clean bill of health.

## Functions
- Watch sequenced, monotonic-timestamped, bounded CPU/RAM/VRAM occupancy data, queue capacity, cumulative lost-event count, and independently expected canary IDs with deadlines.
- Pressure above a fixed lab threshold closes the admission decision. Lower pressure must remain healthy for three samples before automatic pressure recovery.
- Missing, stale, future, duplicate, rolled-back, malformed or dropped telemetry, unknown resource metrics, and unexpected or missing canaries latch blindness. No automatic clearance for blind state. The admission call independently checks heartbeat and canary deadlines.
- A missing canary means "visibility not proven", not an actual attacker or compromise. Canary payloads are harmless, explicitly labeled, fixed and synthetic.
- An actual anonymous local pipe carries eight fixed labeled test records during simulated high pressure. A separate explicit omission is used to verify missing-event detection. No stealth, hiding, external communication, exploit execution, or arbitrary target support.
- Two supervised disposable-child tests use actual bounded local CPU time and touched resident memory. CPU is limited to a 160 ms test budget with a 1-second soft/2-second hard OS limit, RAM to 1 MiB of touched memory in a child with a 64 MiB address-space cap. Each reports eight known canaries while a separate parent monitors actual measurement. Other resource metrics are explicitly simulated. Pressure closes the guard decision; admission is not an externally enforced production control.
- Read-only Linux snapshot attempts pressure-stall data and gets the monitor's own peak RSS. GPU telemetry is deliberately unknown here. An incomplete snapshot exits 2. No uncontrolled resource stress.

## Compile and run
Linux x86-64 executable and C++20 source. Built and tested on Linux; Fedora deployment untested.

    bash build.sh
    ./bin/aegis-watch selftest
    ./bin/aegis-watch ipc-lab
    ./bin/aegis-watch cpu-lab
    ./bin/aegis-watch ram-lab
    ./bin/aegis-watch snapshot

Exit 0 verified tests, 1 failed test, 2 usage/unavailable/incomplete. Tests use fixed small lab sizes, not whole-host saturation or arbitrary operator-provided pressure values. Kernel snapshot is not an intrusion scanner.

## Verification
- 28/28 deterministic state-machine regression tests passed; 28/28 passed again with UBSan instrumentation.
- Anonymous local pipe: 8/8 actual harmless markers arrived under simulated pressure; the admission decision remained closed; explicit missing-marker control latched blindness.
- Final bounded CPU lab: 8/8 actual markers, 2 attempted high-pressure admissions blocked, actual measured process CPU time around the 160 ms lab budget. Multiple earlier repeats passed.
- Final bounded RAM lab: 8/8 actual markers, 2 high-pressure admissions blocked, 1 MiB measured resident via mincore. All three repeats passed.
- An initial RAM lab received 8 markers and blocked pressure but returned failure: equal millisecond timestamps from consecutive valid samples were rejected. Changed comparison to reject regressions, not equal-clock ticks with new sequence; retained failed receipt and added same-tick regression. Timestamp staleness and sequence gaps still fail closed.
- Kernel snapshot: PSI files unavailable in the cloud environment and VRAM metrics absent; output correctly does not claim full protection.
- Actual JIMNET model, physical GPU telemetry/pressure, runtime guard interception, attack detection, and deployed hardware integration are **not** qualified by these tests.

## Production integration boundary
Use a trusted telemetry producer separate from the monitored AI process, not self-reported model token output. Couple local cgroup and driver measurements to a dedicated supervisor, use application-level and OS-level resource reservations, out-of-band heartbeat with bounded queues, durable receipts for loss/gaps and explicit operator-controlled recovery after independent evidence confirms health. Genuine GPU-driver readings and real allocator admission/applied effects need separate isolated-hardware validation. Preserve independent heartbeat and canary custody: an untrusted model must not control the expected ledger. Authenticated producers, OS-enforced queue/CPU isolation, external watchdog/restart recovery, durable latching, per-GPU limits and actual enforcement hooks are not implemented here.

The measured lab result supports the monitor's failure behavior and controlled canary delivery, not resistance to deliberate concealment or live-world intrusion. The original kit remains unchanged and publication remains paused.
