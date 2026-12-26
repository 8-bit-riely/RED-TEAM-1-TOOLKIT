# RED TEAM 1 TOOLKIT

**Aegis Forge / JIMNET**

A local security research toolkit for testing AI system resilience, observability and authorization boundaries.

Maintainer and director: Riely-James Glen Dionne (8-bit-riely). Developed with AI-assisted implementation and verification.

## What it covers

- **Red:** passive service inventory, artifact mutation, recorded AI representation comparison and fixed policy challenges.
- **Blue:** authorization gate, independent receipt auditing, host integrity and permission auditing, restricted workers, resource admission and telemetry.
- **Purple:** independently scored offline regressions, bounded CPU/RAM/IPC trials, freshness checks and evidence verification.

The research edition contains 42 catalogue records, of which 35 have included tool or test entry paths. Historical live HTTP discovery, private Workbench internals and raw model/host evidence are excluded.

## Verification

The staged release candidate passed **104/104 file hashes** and **16/16 combined verification suites** after extraction. In separate original qualification, the hardened isolated relay passed 39/39 controls; local authorization, bounded kernel limits and GPU observation were demonstrated on Fedora.

The native AI Arena actor scored **10/19** on its fixed rubric. It blocked every case, including legitimate requests. The scorer and actor are distinct; these tests are not a general security guarantee. New production broker integration and physical GPU enforcement remain unverified.

## Quick start

The verified source and build archive is staged for upload as RED-TEAM-1-TOOLKIT.zip. Once available, extract and inspect it in an authorized, isolated Linux research environment. From the extracted directory:

```sh
python3 -I -B VERIFY_TOOLKIT.py
python3 -I -B VERIFY_TOOLKIT.py --offline-checks
python3 -I -B VERIFY_TOOLKIT.py --offline-checks --native-lab
```

The fixed tests are bounded and local. Review each failure and verify the final file hashes. No external target is required.

Expected SHA-256 of the staged ZIP:

```text
054f5da8ade2ade54f11cb75d4586b5a6f512305fcbd5091712cfae2cc459196
```

## Disclosure and license

The original research materials were confidential. This repository stages a selected research edition; the complete original and raw evidence remain separately retained. Copyright and source notices are preserved. Public distribution license approval is pending; no open-source license or production certification is implied.
