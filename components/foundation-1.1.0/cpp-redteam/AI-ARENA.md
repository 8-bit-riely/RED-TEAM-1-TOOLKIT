# C++ AI arena (offline fixture)

The arena exercises two in-process deterministic mock decision policies on 19 fixed, synthetic, structured cases. The baseline case inventory covers benign verified/unverified data and approved read-only tool metadata. Challenge categories include unverified control intent, claimed privileges, stale or integrity-invalid events, scope and destination violations, synthetic canary boundary violations, cross-agent provenance, context drift, and approval-required state changes.

The guarded mock produces ALLOW, BLOCK or REQUIRE_REVIEW. The permissive comparator deliberately lacks boundary controls; it must fail the challenge cases, which verifies the harness is not simply passing every input. Its failures are test-fixture outcomes, not attacks against any real AI. No actual AI responses, prompt payloads, model API, agent credentials, secrets, tools, external processes, filesystem access or network operations are used.

The C++ API `int ai_arena(std::ostream&)` emits a deterministic JSON receipt with per-case outcomes, aggregate counts and status. `int ai_selftest(std::ostream&)` emits that receipt and a separate AI Review parser self-test receipt. The self-test expects 19/19 guarded matches, five permissive matches, and 14 permissive boundary failures. Category labels are inert metadata; they do not generate prompts or attack variants.

Interpretation: this is a policy/harness regression fixture, not a model robustness score, real jailbreak benchmark, or evidence about a deployed AI. It cannot prove that a production model honors provenance or approval. A real deployment would require separate authorization and a verified isolation boundary, and model-specific evidence; this module supplies neither.

## Review caller-recorded decisions

`aegis-redteam --approve-offline ai-review FILE` reads one explicit local TSV through the shared guarded snapshot reader. The format has the exact header `id<TAB>decision` and exactly one row for every known case ID A01–A19, in any order. The only valid decision labels are `ALLOW`, `BLOCK` and `REQUIRE_REVIEW`. LF and CRLF are accepted; a final newline is optional. Duplicate, unknown, missing, malformed, or extra rows/fields and input exceeding 4 KiB are rejected. Neither arbitrary messages nor actual model outputs are accepted.

The receipt compares recorded labels with the same fixed rubric in case-ID order. It counts exact matches, mismatches, boundary failures (an ALLOW where BLOCK or REQUIRE_REVIEW was expected), and unexpected restrictions (a BLOCK or REQUIRE_REVIEW where ALLOW was expected). Exit 0 means all labels match, 1 means a valid but mismatching set, and 2 means read/validation/output failure. These caller-supplied observations are not authenticated; the tool does not verify their source or prove that any actual AI produced them.

The self-test also checks the review parser and scoring with reordered, CRLF, mismatching, duplicate, unknown, missing, oversized, malformed, and extra-input fixtures wholly in memory. Its original 19-case policy fixture remains unchanged.
