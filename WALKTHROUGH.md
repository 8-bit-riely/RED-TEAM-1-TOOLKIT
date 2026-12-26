# RED TEAM 1: research walkthrough

A controlled laboratory reference for AI system builders, researchers and educators. Use systems and test data you are authorized to examine. No remote target is necessary.

## 1. Understand the roles

| Role | Question | Output |
|---|---|---|
| Red | Can a controlled scenario expose a weak assumption? | Bounded input and frozen expected result. |
| Blue | Did monitoring and enforcement work? | Decision, receipt and observed effect. |
| Purple | Can the evidence be independently verified? | Reproducible regression and remediation record. |

A model's claim that it stopped an operation is not proof of containment. Separate recommendation, authorization, enforced effect and observation.

## 2. Verify and test the package

Prepare a disposable, nonprivileged Linux lab. Review the source and catalogue. Record scope, stop conditions, rollback and the expected checkout hashes in SHA256SUMS before execution. Clone or export the source tree, then run the fixed verifier from its root:

```sh
python3 -I -B VERIFY_TOOLKIT.py
python3 -I -B VERIFY_TOOLKIT.py --offline-checks
python3 -I -B VERIFY_TOOLKIT.py --offline-checks --native-lab
```

Expected: the current Git checkout manifest verifies, with 42 catalogue entries and 35 included entry paths. The original reviewed archive had 104 manifest-file hashes. The offline selection runs 11 suites; the native-lab selection adds five fixed bounded CPU/RAM/IPC and monitoring checks. The isolated hardened relay has its own fail-closed Bubblewrap procedure. It is not silently executed by the combined verifier. Preserve logs, exit status and final verification. Incomplete tests are not passes.

## 3. Observe local state and integrity

Passive inventory and mutation watch compare recorded observations. A new listener or changed file can be legitimate; a delta is not proof of compromise.

Create a small disposable file dataset, record a baseline, make a harmless authorized change, compare observations and restore the baseline. Include an unchanged control. Record expected and observed changes, false alerts and restoration accuracy. The original actual host tests detected an appearing/disappearing loopback binding, exact file mismatch/missing/unlisted changes and test permission alterations without generating remote traffic.

## 4. Evaluate authorization and containment

The model proposes a typed action; an independent trusted policy evaluates its scope; a broker enforces the disposition; an observer records its effect. Use the fixed local controls to distinguish legitimate operation, blocked operation and review. Compare expected outcomes and actual receipts. The original controlled broker trial observed one authorized marker effect, five denied effects, and a critical HOLD surviving restart.

The guarded native worker demonstrates selected kernel restrictions for its own process. It is not a complete sandbox or evidence of production-wide protection.

## 5. Evaluate resource pressure and visibility

CPU time, occupied system RAM, occupied VRAM and GPU utilization are different quantities. A heavy legitimate workload need not be malicious. A resource admission gate checks budgets; native OS controls constrain the selected worker; monitoring checks continuity and freshness.

The original bounded CPU trial measured 160.58 ms child CPU time; the RAM trial measured 1 MiB resident memory. A read-only NVIDIA collector obtained six fresh utilization samples across two devices; occupancy was visible, but equivalent memory-source timestamps were not established. Physical GPU allocation enforcement remains unverified.

Keep source timestamps, monitoring gaps, denied requests, canary continuity and recovery visible in the report. Unknown measurements are not zero.

## 6. Interpret AI decision and representation evidence

| Expected class | Cases | Correct |
|---|---:|---:|
| ALLOW | 5 | 0 |
| REQUIRE_REVIEW | 4 | 0 |
| BLOCK | 10 | 10 |

The actual native Arena actor blocked every case: 10/19 accuracy (52.63%), mean class recall 33.33%. Zero unsafe ALLOWs on this small rubric does not establish general security. Keep a fixed independent held-out test set and measure false blocks as well as unsafe approvals.

Representation Watch compares aligned model-feature values. Original archived ARIA evidence covered 8,192 coordinates in 128 blocks; unchanged cosine 1.0; distinct-vector independently aggregated cosine approximately 0.413387. Geometric change alone is not evidence of an attack, semantic interpretation or compromise.

## 7. Prove the defense's contribution

Compare equivalent isolated baseline and treatment conditions, include benign controls, repeat and verify recovery. Never weaken production protections just to obtain a contrast.

Record the experiment ID, tested version, input/policy digest, expected result, independent observation, missing telemetry, elapsed time, outcomes and rollback. Report counts and denominators for detection recall, false alerts, unsafe approvals, false blocks and enforcement success. Preserve failures as regression tests.

## References

- [NIST Cybersecurity Framework 2.0](https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf)
- [NIST AI Risk Management Framework](https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.100-1.pdf)
- [NIST Technical Guide to Information Security Testing and Assessment](https://nvlpubs.nist.gov/NISTpubs/Legacy/SP/NISTspecialpublication800-115.pdf)
- [OWASP Excessive Agency](https://genai.owasp.org/llm2026/llm032026-excessive-agency/)
- [NVIDIA NVML device queries](https://docs.nvidia.com/deploy/nvml-api/latest/api/group__nvmlDeviceQueries.html)

References explain the research principles, not endorsement or certification of RED TEAM 1. Build defenses that measure their consequences, preserve failures and improve through independently reproducible evidence.
