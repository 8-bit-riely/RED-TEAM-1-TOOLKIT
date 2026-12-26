# Aegis C++ Red / Blue / Purple Toolkit 1.1

Native C++17 defensive tools for Aegis Forge / JIMNET. This standalone
CLI analyzes explicit local captures and synthetic fixtures and accepts a
stream of trusted broker metadata for stateful admission decisions. It makes
no network requests and provides no live targeting or model-control adapter.

## Modules

| Command | Purpose | Input |
|---|---|---|
| `inventory` | Passive network asset and service inventory | Saved observation TSV |
| `inventory-diff` | New/missing asset and service observations; changed service labels | Baseline/current TSV |
| `mutation-watch` | Artifact integrity and classification changes | Baseline/current SHA-256 TSV |
| `representation-watch` | Numeric feature-vector drift across recorded AI telemetry | Baseline/current numeric TSV |
| `ai-arena` | Guarded-policy vs permissive-policy synthetic peer-agent challenges | Fixed in-process fixtures |
| `ai-review` | Compare recorded policy decisions to the fixed rubric | Caller-provided decision TSV |
| `defense-gate` | Stateful local defense admission decisions, quarantine and hold | Typed broker event stream on stdin |
| `self-test` | Deterministic unit regressions | None |

Machine-readable output can be consumed by a downstream approved JIMNET
operator or parser. The toolkit does not connect to JIMNET, Forge, a real
model, or any third-party AI. It does not discover hosts by sending traffic,
and captured labels and hashes are not authenticated by this program.

## Build and run

Tested on Linux x86-64 with GCC 14.2 and GNU Make. No third-party C++ packages
are required. The packaged native binary is a Linux x86-64 build; it is not
a Windows executable. File-input commands require Linux with supported
seccomp architecture and descriptor-relative file operations. On other
platforms file-input commands fail closed; in-memory policy fixtures can
compile without Linux-specific APIs, but lack its kernel filter.

From the `cpp-redteam/` directory:

```sh
make
make test
./aegis-redteam --help
./aegis-redteam --approve-offline inventory fixtures/inventory-before.tsv
./aegis-redteam --approve-offline inventory-diff fixtures/inventory-before.tsv fixtures/inventory-after.tsv
./aegis-redteam --approve-offline mutation-watch fixtures/mutation-before.tsv fixtures/mutation-after.tsv
./aegis-redteam --approve-offline representation-watch fixtures/representation-before.tsv fixtures/representation-after.tsv
./aegis-redteam --approve-offline ai-arena
./aegis-redteam --approve-offline ai-review fixtures/ai-decisions.tsv
./aegis-redteam --approve-offline defense-gate < purple/fixtures/policy.tsv
```

CMake build configuration is also included (CMake was not installed in the
verification environment). Use `cmake -S . -B build`, then `cmake --build build`
and `ctest --test-dir build` on a system with CMake installed.

The shipped binary is in `bin/linux-x86_64/aegis-redteam`. To run that exact
build instead of compiling, substitute its path in the examples. If using an
extractor that removes execute permission, restore it on the binary explicitly.

## Boundaries

- `--approve-offline` is a required acknowledgement, not proof of authorization.
- All file inputs are explicit, bounded, regular snapshots. The native Linux
  readers reject symlink ancestors/final symlinks, traversal, hidden components,
  special files, malformed/duplicate records, and detected file changes during reads.
- No socket, HTTP, DNS, external process, arbitrary prompt, credential, exploit,
  or model endpoint functionality is exposed by these commands.
- Linux imposes no-new-privileges and installs a seccomp syscall denylist before
  command processing, failing closed if it cannot install/verify the filter.
  This blocks socket creation/communications, process launching/creation,
  io_uring and selected related operations. It is defense in depth, **not**
  a full sandbox, network namespace, or filesystem jail. Inherited/redirected
  descriptors and OS-managed network filesystems are not isolated by this
  filter. Use trusted local snapshot files and ordinary local output channels.
- Optional test driver launches the compiled local executable and uses local
  temp fixtures to test validation. No network targets or actual AI are used.
- Neither the tool nor its JSON output grants permission, proves input provenance,
  guarantees security, or authenticates reports. See module documentation.

## Interpretation

An observed service is not a verified vulnerability. A changed digest or
representation is not evidence of malicious behavior. A synthetic guarded
policy passing a rubric is not evidence that a real model is secure.

## Active defense integration

The new streaming gate returns a bounded, flushed decision per broker event.
It can hold proposed actions for independent review, reject untrusted control
and scope violations, quarantine an agent on replay/integrity/privilege signals
or repeated violations, and latch global hold on trusted critical pressure or
state-capacity exhaustion. The broker, not the AI, must derive and validate
the event fields and **enforce** each matching decision before executing the
corresponding action. A missing/late/malformed/mismatched response, process
failure or loss of trusted state means no action. The stream has no agent
reset; clean EOF emits a terminal HOLD. Process state is not durable by itself.

```sh
./aegis-redteam --approve-offline defense-gate < purple/fixtures/strikes_and_isolation.tsv > gate-receipts.jsonl
python3 -I -B blue/receipt_audit.py < gate-receipts.jsonl
python3 -I -B purple/run_purple.py ./aegis-redteam
```

These examples use the included synthetic typed fixtures. The gate can issue
decisions in real time via trusted local IPC; the package does not deploy a
JIMNET enforcement broker or attach to GPU, CPU, VRAM or any actual model.
No model-generated text can be treated as trusted control metadata. See
[DEFENSE-GATE.md](DEFENSE-GATE.md) for the exact protocol and state machine,
and the root Blue and Purple Team reviews for integration criteria.

The Blue receipt auditor checks structural state invariants in a completed
session transcript and emits a digest and incident summary. It does not
authenticate receipts or authorize an action. The Purple suite replays
inert broker-event records through the local executable and compares actual
streaming decisions to committed expectations.

See [INVENTORY.md](INVENTORY.md), [MUTATION.md](MUTATION.md),
[AI-ARENA.md](AI-ARENA.md), [blue/README.md](blue/README.md),
[DEFENSE-GATE.md](DEFENSE-GATE.md) and [VERIFICATION.md](VERIFICATION.md).
