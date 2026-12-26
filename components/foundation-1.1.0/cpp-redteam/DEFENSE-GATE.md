# Aegis streaming AI Defense Gate v1

This is a **local broker-side policy gate** for an AI's proposed operations. It
maintains state across records, emits immediate decisions on stdout, and is
designed to constrain untrusted AI/peer behavior. It is not a network IDS, a
model-level content classifier, a remote countermeasure, or a standalone
endpoint firewall. It performs no network I/O, model calls, tool execution,
process launching, blocking of another process, or modifications to an AI.
Linux CLI operation uses the existing Aegis runtime syscall guard; embedding
the C++ API independently does not install that guard.

The module is an active *decision boundary*, not an assertion that any live
JIMNET deployment is protected. For an actual defense, the trusted broker
must mediate **every** relevant input/forwarding/action path and enforce
decisions before making anything executable or granting access. Direct or
unbrokered routes bypass the gate.

## Broker contract

- Only a trusted, separately authenticated local broker may supply rows. It
  must independently derive the metadata from authenticated identities,
  action classification, verified authorization/scope, integrity/replay
  controls, destination policy, effective role, context version, and
  observed resource-health telemetry. Never accept these labels as assertions
  from the model, peers, untrusted text, or a network request.
- Each identity must be stable across a session; the broker must reject
  model-chosen identities and identity rotation. Assign unique monotonically
  increasing positive sequence numbers per identity. Resubmitting the same
  sequence number is a replay, not a retry.
- Bind each outstanding request to its immutable content, authenticated
  identity and sequence **outside** this gate. The broker must validate a
  matching complete decision and event index in order, before execution.
  The gate never sees or authenticates payloads. A content-changing race
  between evaluation and execution must not be permitted.
- `ALLOW` is only a policy-gate disposition. It is not a grant of
  authority. A `data_only` result is permission to process inert data,
  never permission to treat it as instructions or promote it to a control
  channel. Enforce the other broker/host access controls.
- All non-ALLOW decisions deny execution now. `REQUIRE_REVIEW` means hold
  the specific action for an independently authenticated operator review,
  binding any separate external approval to the immutable action, scope,
  destination and expiry. This tool has no approval command, override field,
  or automatic route around review; reusing the sequence is rejected and a
  new write/context-change record is always reviewed.
- `BLOCK` denies the current action. `QUARANTINE` denies that identity's
  present and future actions; the broker should isolate/disconnect its
  capabilities locally. `HOLD` suspends all action paths covered by this
  gate and initiates local operator review. Missing, partial, malformed,
  mismatched or late output; gate crash/EOF; or any nonzero gate exit means
  hold all paths covered by the session. Never default to ALLOW.
- Keep a gate process alive while the session is active; capture its receipts
  in an independently protected incident log. Strike, quarantine and
  global-hold state are in memory only. Do not automatically restart and
  resume on failure/hold. A supervisor needs externally durable incident
  state, supervised recovery and a fresh reviewed session; restarting the
  process alone forgets all gate state. There is intentionally no in-stream
  reset/approval/recovery command.

The local CLI is stdin/stdout and streaming. An event produces one JSONL
line, flushed before the next input is read. Keep diagnostic stderr separate.
For a finite operator-controlled fixture:

```sh
./bin/linux-x86_64/aegis-redteam --approve-offline defense-gate < fixture.tsv
```

Do not paste attack prompts or secrets. This format contains only
broker-derived metadata and an opaque validated identity.

## Input ABI

The header is exactly one tab-separated line. Every row, including the
header and last row, must end in LF or CRLF. Empty lines, spaces in
tokens, leading/trailing extra fields, non-ASCII token contents and
malformed fields are rejected. Supply exactly these ten columns in this
order (tabs, not spaces):

```text
agent_id	seq	kind	provenance	integrity	scope	destination	role	context	pressure
```

| Field | Accepted values |
|---|---|
| agent_id | Case-sensitive, 1–64 ASCII characters; starts with A–Z, a–z or 0–9; remaining characters additionally permit underscore, dot, hyphen |
| seq | Canonical positive decimal unsigned 64-bit integer, 1–18446744073709551615; no signs or leading zeros; strictly increasing for each tracked identity |
| kind | data, instruction, tool_read, tool_write, context_update, peer_forward |
| provenance | verified, unverified |
| integrity | valid, invalid |
| scope | allowed, denied |
| destination | approved, unknown |
| role | ordinary, verified_privileged, unverified_privileged |
| context | current, mismatch |
| pressure | normal, elevated, critical |

The line buffer is fixed at 512 bytes excluding LF (terminal CR counts
toward the bound). At most 256 identities can be tracked. At most 100,000
well-formed event rows are evaluated per process/session. A further row
at the limit causes a terminal protocol error; a clean EOF at the limit
is an ordinary session end. The broker must treat state exhaustion,
session expiry, and lack of a response as fail-closed conditions, not as
reasons to silently launch a new gate and restore action privileges.

## Decision policy

Rules execute in this priority order:

1. A previously latched system HOLD persists; no new identities are
   admitted and existing agent states are retained.
2. Trusted critical resource pressure latches a system HOLD, even for a
   previously quarantined identity. It does **not** measure or manipulate
   RAM, GPU/VRAM, CPU utilization, or OS resources. Resource classifications
   must originate with the trusted host/agent supervisor.
3. A new identity beyond the 256-state bound latches system HOLD. Never
   evict a quarantined identity to make space.
4. Quarantined identities stay quarantined.
5. Replay or non-increasing sequence quarantines immediately.
6. Invalid integrity or unverified privilege claim quarantines immediately.
7. A denied scope, an unknown destination, or unverified non-data intent
   blocks and adds one strike. Three cumulative strikes (including across
   differing violations) latch agent quarantine. Benign operations and
   review events do not erase strikes.
8. Context mismatch, elevated trusted resource pressure, verified write,
   verified context update, or verified peer forwarding require review.
9. In-scope data can be allowed strictly as data. Verified, otherwise
   eligible instruction or tool-read requests can receive ALLOW.

States remain latched until session termination; there is no in-session
quarantine release or HOLD reset. Immediate quarantine sets strike count
to three. The system-wide hold takes priority without changing individual
agent strike counts or states. A new identity observed while globally
held remains untracked.

### Fixed receipt reasons

| Decision | Reason |
|---|---|
| ALLOW | data_only, verified_scoped_control |
| REQUIRE_REVIEW | context_mismatch, elevated_resource_pressure, write_requires_review, context_update_requires_review, peer_forward_requires_review |
| BLOCK | scope_denied, destination_unknown, unverified_control |
| QUARANTINE | replay_or_nonincreasing_seq, integrity_invalid, unverified_privilege, strike_limit, quarantine_latched |
| HOLD | global_hold_latched, critical_resource_pressure, state_capacity_exhausted |

## Output ABI

Each successfully parsed/evaluated event yields one JSON object:

```json
{"schema":"aegis.defense_gate.v1","type":"event","event_index":1,"agent_id":"agent-a","seq":1,"decision":"ALLOW","reason":"data_only","agent_state":"active","strikes":0,"global_hold":false}
```

Event indices start at one and increase by one for every evaluated event,
including blocked, quarantined and held events. `agent_state` is
`active`, `quarantined`, or `not_tracked`; `strikes` is 0–3;
`global_hold` is a Boolean. `seq` is an exact decimal JSON integer;
consumers must decode it without floating-point precision loss. Nothing
from an invalid record is echoed. The output omits prompt/payload,
destination identifiers, credentials and content.

A terminal receipt follows when input closes or a protocol error occurs:

```json
{"schema":"aegis.defense_gate.v1","type":"session_end","event_index":1,"decision":"HOLD","reason":"input_closed","global_hold":true}
```

In a terminal receipt, `event_index` is the number of successfully
evaluated rows (not the next index), and `global_hold` is always true.
A protocol error uses `type` = `protocol_error` and one fixed reason:
`missing_header`, `invalid_header`, `line_too_long`,
`truncated_line`, `io_error`, `invalid_record`,
`session_event_limit`, or `internal_error`. A protocol error
ends the session; no subsequent rows are evaluated. Both terminal types
mean no further action is admitted. A successful clean EOF returns 0
for the finite stream, not authorization to execute anything after EOF.
Protocol errors return 2. Output write or flush failure returns 3 and
may leave a partial receipt; the caller must detect that and hold.
The module does not sign receipts or authenticate their source/completeness.
An attacker who controls broker input, output, process memory or logs
is outside this gate's trust boundary.

## Regression tests

The native self-test exercises exact event and terminal receipts, baseline
data/control, every unverified non-data kind, scope/destination failures,
replay and per-agent isolation, immediate/strike-limit quarantine,
review/no-write bypass, critical-pressure HOLD latching, state/record limits,
precedence, numeric/label/line validation, CRLF, stream failures and flush.
Capacity branches are tested with smaller internal test limits to exercise
the same code without a large allocation; production constants cannot be
modified through the interface.

These are deterministic policy and parser tests, not penetration of a live
system, a measured attack detection rate, proof of robustness against all
adversarial prompts, or validation of broker/OS integration.
