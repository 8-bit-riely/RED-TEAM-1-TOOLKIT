#!/usr/bin/env python3
"""End-to-end audit of fixed local native defense-gate transcripts."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
FIXTURES = HERE.parent / "purple" / "fixtures"
HEADER = b"agent_id\tseq\tkind\tprovenance\tintegrity\tscope\tdestination\trole\tcontext\tpressure\n"
AUDITOR = [sys.executable, "-I", "-B", str(HERE / "receipt_audit.py")]

def row(agent, seq):
    return f"{agent}\t{seq}\tdata\tverified\tvalid\tallowed\tapproved\tordinary\tcurrent\tnormal\n".encode("ascii")

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--stress", action="store_true", help="also test the 100,000-event production cap with finite synthetic records")
    args = parser.parse_args()
    binary = args.binary.resolve()
    command = [str(binary), "--approve-offline", "defense-gate"]
    spec = json.loads((FIXTURES / "expected.json").read_text(encoding="utf-8"))
    checks = []

    def expect(cond, detail):
        if not cond:
            raise AssertionError(detail)

    def gate(data, code):
        r = subprocess.run(command, input=data, capture_output=True, timeout=20)
        expect(r.returncode == code, "gate exit mismatch")
        return r.stdout

    def audit(raw, code=0):
        r = subprocess.run(AUDITOR, input=raw, capture_output=True, timeout=20)
        expect(r.returncode == code, "auditor exit mismatch")
        return json.loads(r.stdout)

    def check(name, body):
        try:
            detail = body()
            checks.append({"name": name, "passed": True, **detail})
        except (AssertionError, ValueError, OSError, subprocess.TimeoutExpired) as exc:
            checks.append({"name": name, "passed": False, "error":str(exc)})

    def valid_fixture(f):
        raw = gate((FIXTURES/f["fixture"]).read_bytes(), 0)
        result = audit(raw)
        expect(result["events"] == len(f["expected"]) and result["terminal"]["type"] == "session_end", "wrong session")
        return {"events":result["events"], "receipt_sha256":result["receipt_sha256"]}

    def malformed_fixture(f):
        raw = gate((FIXTURES/f["fixture"]).read_bytes(), 2)
        result = audit(raw)
        expect(result["events"] == f["valid_prefix"] and result["terminal"]["type"] == "protocol_error", "wrong rejection")
        return {"events":result["events"], "terminal":result["terminal"], "receipt_sha256":result["receipt_sha256"]}

    for name, f in spec["sessions"].items():
        check("audit:"+name, lambda f=f: valid_fixture(f))
    for name, f in spec["malformed"].items():
        check("audit:"+name, lambda f=f: malformed_fixture(f))

    def capacity():
        raw = gate(HEADER+b"".join(row(f"blue-cap-{i:03d}",1) for i in range(257))+row("blue-cap-000",2),0)
        result = audit(raw)
        expect(result["events"]==258 and result["tracked_agents"]==256 and
               result["decision_counts"]["HOLD"]==2 and result["global_hold_during_session"], "capacity mismatch")
        return {"events":result["events"], "receipt_sha256":result["receipt_sha256"]}
    check("audit:production-agent-cap", capacity)

    def tamper():
        raw = gate(HEADER+row("blue-tamper",1),0)
        parts = raw.splitlines(keepends=True)
        expect(audit(parts[0],2)["status"]=="rejected","missing terminal accepted")
        expect(audit(raw+parts[0],2)["status"]=="rejected","trailing record accepted")
        broken = json.loads(parts[0])
        broken["event_index"] = 2
        wrong = (json.dumps(broken)+"\n").encode("ascii")+parts[1]
        expect(audit(wrong,2)["status"]=="rejected","event gap accepted")
        return {"negative_variants":3}
    check("audit:transcript-tampering",tamper)

    if args.stress:
        def production_cap():
            # Finite, benign synthetic records; use temporary files instead of buffering raw output in RAM.
            with tempfile.TemporaryFile() as source, tempfile.TemporaryFile() as receipt:
                source.write(HEADER)
                for n in range(1,100_002):
                    source.write(row("blue-cap-single", n))
                source.seek(0)
                result = subprocess.run(command, stdin=source, stdout=receipt, stderr=subprocess.PIPE, timeout=60)
                expect(result.returncode==2,"production cap exit")
                receipt.seek(0)
                result = subprocess.run(AUDITOR, stdin=receipt, capture_output=True, timeout=60)
                expect(result.returncode==0,"production cap receipt audit failure")
                verified = json.loads(result.stdout)
                expect(verified["events"]==100_000 and verified["decision_counts"]["ALLOW"]==100_000 and
                       verified["terminal"]=={"type":"protocol_error","reason":"session_event_limit"}, "production cap mismatch")
                return {"events":verified["events"], "bytes":verified["bytes"], "terminal":verified["terminal"],
                        "receipt_sha256":verified["receipt_sha256"]}
        check("audit:production-event-cap", production_cap)

    passed = sum(c["passed"] for c in checks)
    print(json.dumps({"schema":"jim.aegis.blue.integration/1","passed":passed,"failed":len(checks)-passed,
                      "checks":checks,"scope":"synthetic local gate receipts; no broker deployment"},sort_keys=True))
    return 0 if passed==len(checks) else 1

if __name__ == "__main__":
    raise SystemExit(main())
