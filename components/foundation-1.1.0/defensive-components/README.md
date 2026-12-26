# Forge defensive testing components (release review candidate)

Three actual Aegis Forge source files have been copied byte-for-byte and pinned in SOURCE-PROVENANCE.json. They were selected from the existing local checkout for offline research; no live network operation, credential tool, or external probe is included in this candidate.

- Sentinel defensive input classification rules and the existing 49 literal evaluation cases. The original optional Redis import fails because an annotation refers to redis.Redis when redis is None. The derived copy postpones annotation evaluation (one added future import); all other source content is retained.
- Existing synthetic Zeek-style connection and DNS telemetry fixture generator. The private original generator's standalone main can write files; our runner imports only its pure generator function and validates returned records in memory.
- Standard-library-only reproduction runner: python3 -I -B run_defensive_checks.py. It prohibits network, subprocess and filesystem writes using a Python audit hook; this is an in-process unit check, not a hardened container boundary. It disables Redis and spectral math, does not run the optional Hypothesis property test, and does not measure detector accuracy on the generated telemetry. The relay suite separately requires its original fail-closed Bubblewrap isolation.

The original private source and its attribution remain protected until the owner explicitly approves a release license and publication. This candidate is neither a live penetration-testing system nor an authorized target executor.
