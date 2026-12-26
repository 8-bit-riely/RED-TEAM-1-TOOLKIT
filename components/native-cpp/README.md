# Aegis Forge / JIMNET native C++ research add-on

Maintainer: Riely-James Glen Dionne, Aegis Forge / JIMNET.
Implementation: AI-assisted, independently verified with local controls.
Research release candidate. This add-on does not change the original Forge or its licensing/disclosure status. No publication or signature has occurred. The original Foundation archive is retained separately.

Two practical read-only red-team/defensive checks are built into one C++20 Linux CLI:

- **Integrity audit:** verifies a complete relative-path SHA256SUMS inventory against real bytes inside an explicitly selected local directory. Reports changed, missing, unlisted and duplicate entries, unsafe paths, links, special files and incomplete checks.
- **Filesystem exposure audit:** inventories group/world-writable paths, privileged mode bits, symlinks, hardlinks and special files inside that directory; does not read file contents. Mode findings are review indicators, not proof of an exploitable vulnerability.

Both emit an ordinary JSON receipt with a stable schema and nonzero status on findings or incomplete inspection. No socket/client, subprocess launching, exploit payload, attack target discovery, credential collection or remote operations. Use only on directories you own or are authorized to inspect. These are independent native tools, not integrated live JIMNET decision-core capabilities or tests of the production relay.

## Build and run
Linux x86-64 executable included, dynamically linked against OpenSSL 3 and standard C++ libraries, built/tested on Linux with GCC 14.2 and OpenSSL 3.5.10. Fedora/other distributions may need a local source build (see root qualification for subsequent Fedora runtime tests) with C++20 compiler and OpenSSL development headers. Windows native build is not supported by this revision.

    bash build.sh
    python3 -I -B tests/run_regression.py
    ./bin/aegis-audit integrity /path/to/owned/unpacked-kit
    ./bin/aegis-audit exposure /path/to/owned/unpacked-kit

Exit: 0 no findings; 1 findings; 2 incomplete verification/usage error. Treat every nonzero exit as a failed qualification gate. The directory must be stable during inspection. The SHA manifest uses strict lowercase 64-character digests, two spaces (or space and *) followed by a relative filename, and no self-entry. It is a consistency check, not publisher authentication; a separately verified trusted signature or digest is necessary to establish authenticity.

Bounds: 10,000 entries, 32 directory levels, 2 MiB manifest, 64 MiB per regular file, 512 MiB total hashed bytes. Explicit child directory handles and no-follow opens for leaf files and child directories; special files not read, hardlinks rejected for hashing, different device IDs skipped with incomplete results. This is not a mandatory OS sandbox; bind mounts on the same device, concurrently changing trees, ACLs, platform-specific permissions and filesystem-level attacks are outside the assurance claim. Path output represents non-ASCII bytes as JSON escapes; use this receipt as evidence, not a path-normalization mechanism.

## Evidence

27/27 deterministic test cases passed with the actual compiled CLI; the same 27/27 passed under an independent UBSan-instrumented build. These cover clean, modified, missing, unlisted, duplicate, unsafe path, malformed, symlink, hardlink, FIFO, size-limit and permission scenarios. The test harness creates isolated temporary fixtures for each control and independently asserts process exit, issue kinds and matched count.

Actual check of the supplied `Aegis-Foundation-With-Discovery-20261226.zip` (SHA-256 `0281495031e5c37a42da6e22926a62d3787ea50554e7e97d49d64a00089ad8a4`): 15/16 manifest entries matched; README mismatch plus three unlisted discovery files. The check did not execute the discovery modules. Exposure audit of the cloud-extracted working copy returned no findings; this does not attest original installed permissions or network safety. Original archive remains unmodified. No live production red-team capability or relay behavioral validation is claimed.

The add-on can be placed alongside the existing toolkit. The root candidate SHA256SUMS covers this component; the historical component manifest is retained separately. Refer to the root RELEASE-STATUS.md for license and disclosure status.
