# RED TEAM 1 TOOLKIT

**Aegis Forge / JIMNET**  
Local AI and system security research: passive observation, bounded defensive testing and reproducible validation.

Maintainer and director: Riely-James Glen Dionne (8-bit-riely). AI-assisted implementation and verification.

## Start here

- [Research walkthrough](WALKTHROUGH.md): setup, controlled experiments, evidence and interpretation.
- [Capability catalogue](CATALOGUE.md): all 42 records, 35 included entry paths and seven historical/evidence-only records.
- [Qualification](QUALIFICATION.md): original controlled results, limitations and remaining work.
- [Components](components/): actual C++/Python sources, fixed fixtures, build scripts and qualified Linux x86-64 binaries.

## What is included

- **Red:** passive inventory, mutation, numerical representation comparison and fixed policy challenges.
- **Blue:** deterministic authorization decisions, receipt auditing, integrity/exposure checks, restricted workers, resource admission and telemetry.
- **Purple:** independent offline regression suites, bounded native CPU/RAM/IPC controls and freshness verification.

The historical live HTTP discovery programs, private Workbench internals, original archives and raw machine/model records are not distributed.

## Quick start

Review the source and the catalogue in an authorized isolated Linux research environment. Clone the repository or download the source tree. From its root:

~~~
python3 -I -B VERIFY_TOOLKIT.py
python3 -I -B VERIFY_TOOLKIT.py --offline-checks
python3 -I -B VERIFY_TOOLKIT.py --offline-checks --native-lab
~~~

The fixed suites are bounded and local. The hardened relay has a separate fail-closed Bubblewrap procedure. No external targets or production credentials are required.

## Evidence

The reviewed source archive passed 104/104 file hashes and 16/16 combined fixed suites after extraction. A fresh checkout of source commit bad0cf7f8efa15704167f18974f9c24387aef7be independently passed 106/106 file hashes, 16/16 combined fixed Linux suites and 49/49 Sentinel checks. This disclosure revision changes documentation and manifest only; current hashes are listed in SHA256SUMS. CANDIDATE-VERIFICATION.json and SOURCE-PROVENANCE.json describe the earlier reviewed archive. The original qualification separately established 39/39 hardened isolated relay controls, local broker effects, bounded native limits and GPU telemetry on Fedora.

The native Arena actor scored 10/19, blocking every case including legitimate and review-required work. This is a decision-quality failure, not a security victory. The scorer and fixtures are distinct. Full live broker integration and physical GPU enforcement remain unverified.

## Disclosure and license

These materials originated in confidential research. The owner has authorized this selected edition for public inspection while retaining all rights. No open-source license is granted. GitHub viewing and forking rights remain subject to GitHub's Terms of Service and applicable law. The complete original archive remains private. See [release status](RELEASE-STATUS.md) and the original Forge copyright notice. No production certification is implied.
