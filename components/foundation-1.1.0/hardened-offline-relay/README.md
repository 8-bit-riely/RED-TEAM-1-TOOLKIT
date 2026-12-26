# Hardened Aegis offline relay derivative — review candidate

This new standalone fixture is derived conceptually from the historical Forge offline relay and its fixed GET/POST controls. It does **not** modify the original archive, historical pins, proprietary notice, native Workbench integration, existing receipts, or production implementation. It supplies no external targets, network client, HTTP listener, interactive request mechanism, or general-purpose offensive tooling. The only destination is an in-memory function used by the fixed tests. It is not production code and not evidence of resistance in a live network.

## Changes

- Protocol v2 explicitly binds the approved tenant, method, path, nonce, timestamp, and full body digest. This is intentionally wire-incompatible with the historical fixture; no legacy or production key is used.
- Missing, duplicated and malformed authentication fields, stale timestamps, unapproved tenants and changed request bodies are rejected. Each tenant in the fixed fixture gets a fresh process-local random key.
- Authentication precedes rate accounting. Nonces are reserved atomically, scoped to authenticated tenant, retained for the maximum timestamp window and bounded. Capacity exhaustion fails closed; expired entries are reclaimed. Each valid signature is consumed even on rate-limit rejection.
- Body lengths are strict, single-valued and bounded to 64 KiB, with no body reads for missing signature, oversized/malformed length or unsupported framing. POST reads exactly the declared bytes before full body-MAC verification, because it must authenticate the body itself. Short reads fail closed. The in-memory method cannot block on external reads.
- Only selected ordinary content headers survive request/response allowlists. Dynamic Connection tokens remove even otherwise allowed request headers. Internal authentication and hop-by-hop fields are never forwarded.
- 39 fixed controls cover positive GET/POST, negative GET/POST, replay, malformed/truncated/oversized bodies, header stripping, tenant binding, authenticated rate limits, nonce cache limits and exact body boundaries. The launcher checks expected results independent of the worker; successful rows cannot be substituted with only status strings. Both namespace and audit hook are required.
- Conventional Linux runtime discovery supports standard Fedora/Debian filesystem layouts without bind-mounting user data. A missing dependency, unsupported layout, failed namespace setup, hash mismatch, timeout or receipt mismatch stops the run. No fallback executes the worker without isolation.

## Run

On an authorized Linux workstation with Bubblewrap and working unprivileged network namespaces, invoke `python3 -B run_hardened_checks.py --approve`. The approval is for one fixed offline run. No administrator access, credentials or external networking are requested. A failure to start the sandbox is not an executed regression result.

## Evidence and limitations

The historical source hash remains the original relay selection `5aa607ffc87da9fcc9127e3420db503dcf7e1f4c3d41edd29dff695569501756`. Its harness selection hash is `b9c7dc5477c492f384e1fbd6cfefcdce04ae21f34533cd3463854433fb9988c1`. The original ZIP SHA-256 is `8ccb8d8dec6159f0ff301e106c9fc5a4d070b9bbf9fcf73a66d7dca62e827897`. These identify provenance, not identity or license grants. The historical source/receipts were not rewritten. This new derivative has its own pin and test inventory; its test results must remain separate from the original receipts.

No live network, key management, production authorization, deployment hardening, upstream timeouts, process restart/replay persistence, or multi-instance concurrency claims are made. The test clock is controlled; replay window assumptions require stable clock behavior in any real implementation. The offline fixture is deliberately not a deployable service. The test guard uses in-memory replay/rate state only. Do not infer live protections from this isolated model.

Publication and license/signing changes are pending the Director's explicit decision. This is a release review candidate.


**Subsequent qualification:** 39/39 fixed isolated controls passed on the owner’s Fedora lab. The raw host receipts are retained privately. See root QUALIFICATION.md.
