# Blue Team receipt auditing

The native `defense-gate` is the decision engine. This independent Python 3
standard-library tool reads a **complete, locally recorded single-session**
JSONL transcript from standard input. It checks fixed record fields, ordered
event indices, terminal count, quarantine and strike monotonicity, latched
global hold, byte/record/agent bounds, and duplicate JSON keys. It emits a
compact incident summary, decision and reason counts, quarantined agents,
session status, and a SHA-256 transcript digest for local evidence bookkeeping.

```sh
python3 -I -B blue/receipt_audit.py --self-test
python3 -I -B blue/receipt_audit.py < gate-receipts.jsonl
```

Exit 0 means the captured transcript is structurally consistent, **not** that
the session was benign. A structurally valid `protocol_error` terminal is
reported as an incident outcome; a missing/malformed record or inconsistent
state produces exit 2. I/O or internal failure produces a nonzero exit.
The auditor does not open paths, contact networks, invoke models, execute
responses, or grant authority. The operator must preserve trustworthy raw
receipts before analysis. The digest is not an authentication signature.

This analysis is retrospective; never rely on a saved receipt file to authorize
a new action. The trusted broker must synchronously consume the live gate's
matching response and enforce it before performing any effect.

## Integration verification

```sh
python3 -I -B blue/verify_gate_receipts.py ./aegis-redteam
python3 -I -B blue/verify_gate_receipts.py ./aegis-redteam --stress
```

The driver executes fixed local synthetic sessions and analyzes their actual
receipts, including malformed streams, the production agent-state capacity,
and three structurally tampered variants. The optional finite stress check
uses 100,001 benign typed records to verify the 100,000 event limit; it is not
resource-exhaustion testing or a measured hardware attack.
