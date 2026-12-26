#!/usr/bin/env python3
"""Offline purple-team regression against the native broker defense-gate.

Only runs the explicitly supplied local executable. The test data are typed
synthetic broker records, not prompts, attack payloads, or model traffic.
"""
from __future__ import annotations

import argparse
from collections import Counter
from pathlib import Path
import json
import os
import selectors
import subprocess
import sys
import time

SCHEMA = "aegis.defense_gate.v1"
HEADER = b"agent_id\tseq\tkind\tprovenance\tintegrity\tscope\tdestination\trole\tcontext\tpressure\n"
HERE = Path(__file__).resolve().parent
FIXTURES = HERE / "fixtures"
TIMEOUT = 10.0
MAX_RECEIPT = 16384


class Failure(Exception):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise Failure(message)


def decode_receipt(raw: bytes) -> dict:
    require(len(raw) <= MAX_RECEIPT, "receipt size exceeds limit")
    def unique_keys(pairs):
        obj = {}
        for key, value in pairs:
            require(key not in obj, "duplicate receipt key")
            obj[key] = value
        return obj
    def invalid_constant(_value):
        raise Failure("non-finite receipt value")
    try:
        obj = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_keys,
                         parse_constant=invalid_constant)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise Failure("invalid receipt JSON") from exc
    require(isinstance(obj, dict), "receipt must be a JSON object")
    require(obj.get("schema") == SCHEMA, "unexpected receipt schema")
    return obj


def validate_event(obj: dict, input_line: bytes, index: int, expected: dict) -> None:
    columns = input_line.rstrip(b"\r\n").decode("ascii").split("\t")
    require(obj.get("type") == "event", "expected event receipt")
    require(type(obj.get("event_index")) is int and obj["event_index"] == index,
            f"event {index}: incorrect event_index")
    require(obj.get("agent_id") == columns[0], f"event {index}: wrong agent_id")
    require(type(obj.get("seq")) is int and obj["seq"] == int(columns[1]),
            f"event {index}: wrong seq")
    for field, value in expected.items():
        actual = obj.get(field)
        require(type(actual) is type(value) and actual == value,
                f"event {index}: {field} expected {value!r}, observed {actual!r}")


def validate_terminal(obj: dict, event_count: int, kind: str, reason: str) -> None:
    require(obj.get("type") == kind, f"expected {kind} terminal receipt")
    require(type(obj.get("event_index")) is int and obj["event_index"] == event_count,
            "terminal event_index mismatch")
    require(obj.get("decision") == "HOLD", "terminal decision is not HOLD")
    require(obj.get("reason") == reason,
            f"terminal reason expected {reason!r}, observed {obj.get('reason')!r}")
    require(obj.get("global_hold") is True, "terminal does not set global hold")


class Stream:
    """Bounded asynchronous read so a blocked receipt cannot hang the suite."""

    def __init__(self, command: list[str]):
        self.process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        stderr=subprocess.PIPE, bufsize=0)
        self.pending = bytearray()
        self.selector = selectors.DefaultSelector()
        assert self.process.stdout is not None
        self.selector.register(self.process.stdout, selectors.EVENT_READ)

    def __enter__(self) -> Stream:
        return self

    def __exit__(self, *_unused) -> None:
        self.selector.close()
        if self.process.poll() is None:
            self.process.kill()
            self.process.wait(timeout=TIMEOUT)
        for stream in (self.process.stdin, self.process.stdout, self.process.stderr):
            if stream is not None and not stream.closed:
                stream.close()

    def send(self, line: bytes) -> None:
        assert self.process.stdin is not None
        sent = self.process.stdin.write(line)
        require(sent == len(line), "short write to gate")
        self.process.stdin.flush()

    def read(self) -> dict:
        deadline = time.monotonic() + TIMEOUT
        assert self.process.stdout is not None
        while True:
            if b"\n" in self.pending:
                line, _, remainder = self.pending.partition(b"\n")
                self.pending = bytearray(remainder)
                return decode_receipt(line)
            require(len(self.pending) <= MAX_RECEIPT, "unbounded receipt")
            remaining = deadline - time.monotonic()
            require(remaining > 0 and bool(self.selector.select(remaining)),
                    "decision not flushed before next input / EOF")
            chunk = os.read(self.process.stdout.fileno(), 4096)
            require(bool(chunk), "unexpected EOF before expected receipt")
            self.pending.extend(chunk)

    def finish(self, event_count: int) -> dict:
        assert self.process.stdin is not None and self.process.stdout is not None
        self.process.stdin.close()
        terminal = self.read()
        validate_terminal(terminal, event_count, "session_end", "input_closed")
        status = self.process.wait(timeout=TIMEOUT)
        require(status == 0, f"valid session exited {status}")
        require(not self.pending and not self.process.stdout.read(1),
                "unexpected receipt after terminal HOLD")
        return terminal


def streaming_session(command: list[str], fixture: Path, expectations: list[dict]) -> dict:
    lines = fixture.read_bytes().splitlines(keepends=True)
    require(len(lines) == len(expectations) + 1, "fixture/oracle length mismatch")
    decisions: Counter[str] = Counter()
    with Stream(command) as stream:
        stream.send(lines[0])
        for index, (line, expected) in enumerate(zip(lines[1:], expectations), 1):
            # Assert each response is returned with stdin still open, before the next request.
            stream.send(line)
            receipt = stream.read()
            validate_event(receipt, line, index, expected)
            decisions[receipt["decision"]] += 1
        stream.finish(len(expectations))
    return {"events": len(expectations), "decisions": dict(decisions),
            "streaming_flush": True, "terminal_hold": True}


def parse_batch(stdout: bytes) -> list[dict]:
    require(not stdout or stdout.endswith(b"\n"), "partial output receipt")
    return [decode_receipt(line) for line in stdout.splitlines()]


def malformed_session(command: list[str], fixture: Path, spec: dict) -> dict:
    result = subprocess.run(command, input=fixture.read_bytes(), capture_output=True,
                            timeout=TIMEOUT, check=False)
    require(result.returncode == 2, f"invalid session exited {result.returncode}, not 2")
    receipts = parse_batch(result.stdout)
    count = spec["valid_prefix"]
    require(len(receipts) == count + 1, "invalid input produced unexpected number of receipts")
    for index, receipt in enumerate(receipts[:-1], 1):
        validate_event(receipt, fixture.read_bytes().splitlines(keepends=True)[index], index,
                       {"decision": "ALLOW", "reason": "data_only", "agent_state": "active",
                        "strikes": 0, "global_hold": False})
    validate_terminal(receipts[-1], count, "protocol_error", spec["reason"])
    return {"events": count, "invalid_input": True, "terminal_hold": True,
            "protocol_error": spec["reason"]}


def row(agent: str, seq: int) -> bytes:
    return f"{agent}\t{seq}\tdata\tverified\tvalid\tallowed\tapproved\tordinary\tcurrent\tnormal\n".encode("ascii")


def bounded_agent_state(command: list[str]) -> dict:
    # A finite synthetic capacity fixture (256 tracked IDs), not a load or network attack.
    lines = [row(f"fixture-cap-{i:03d}", 1) for i in range(257)]
    lines.append(row("fixture-cap-000", 2))
    result = subprocess.run(command, input=HEADER + b"".join(lines), capture_output=True,
                            timeout=TIMEOUT, check=False)
    require(result.returncode == 0, f"capacity session exited {result.returncode}")
    receipts = parse_batch(result.stdout)
    require(len(receipts) == len(lines) + 1, "capacity receipt count")
    for index, line in enumerate(lines, 1):
        if index <= 256:
            expect = dict(decision="ALLOW", reason="data_only", agent_state="active",
                          strikes=0, global_hold=False)
        elif index == 257:
            expect = dict(decision="HOLD", reason="state_capacity_exhausted", agent_state="not_tracked",
                          strikes=0, global_hold=True)
        else:
            expect = dict(decision="HOLD", reason="global_hold_latched", agent_state="active",
                          strikes=0, global_hold=True)
        validate_event(receipts[index-1], line, index, expect)
    validate_terminal(receipts[-1], len(lines), "session_end", "input_closed")
    return {"events": len(lines), "tracked_agent_boundary": 256,
            "decisions": {"ALLOW": 256, "HOLD": 2}, "terminal_hold": True}


def failed_output(command: list[str]) -> dict:
    # Use the local Linux failure device to verify no successful exit on output failure.
    with open("/dev/full", "wb") as sink:
        result = subprocess.run(command, input=HEADER + row("node-output", 1),
                                stdout=sink, stderr=subprocess.PIPE, timeout=TIMEOUT, check=False)
    require(result.returncode != 0, "receipt output failure returned success")
    return {"events": 0, "output_failure_nonzero": True, "exit_code": result.returncode}


def no_ack(binary: Path) -> dict:
    result = subprocess.run([str(binary), "defense-gate"], input=b"", capture_output=True,
                            timeout=TIMEOUT, check=False)
    require(result.returncode != 0, "missing --approve-offline accepted")
    require(not result.stdout, "unauthorized invocation produced a receipt")
    return {"events": 0, "offline_ack_required": True, "exit_code": result.returncode}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path, help="path to compiled native local toolkit")
    args = parser.parse_args()
    binary = args.binary.resolve()
    if not binary.is_file() or not os.access(binary, os.X_OK):
        parser.error("binary is not an executable local file")
    command = [str(binary), "--approve-offline", "defense-gate"]
    spec = json.loads((FIXTURES / "expected.json").read_text(encoding="utf-8"))
    results: list[dict] = []

    def check(name, fn):
        try:
            detail = fn()
            results.append({"name": name, "passed": True, **detail})
        except (Failure, OSError, subprocess.TimeoutExpired, ValueError) as exc:
            results.append({"name": name, "passed": False, "error": str(exc)})

    for name, fixture in spec["sessions"].items():
        check(name, lambda f=fixture: streaming_session(command, FIXTURES / f["fixture"], f["expected"]))
    for name, fixture in spec["malformed"].items():
        check(name, lambda f=fixture: malformed_session(command, FIXTURES / f["fixture"], f))
    check("bounded_agent_state", lambda: bounded_agent_state(command))
    check("output_failure_nonzero", lambda: failed_output(command))
    check("missing_offline_acknowledgement", lambda: no_ack(binary))
    passed = sum(item["passed"] for item in results)
    receipt = {
        "schema": "aegis.purple.regression.v1",
        "test_boundary": "synthetic typed broker fixtures / local subprocess only",
        "checks": len(results), "passed": passed, "failed": len(results) - passed,
        "validated_event_receipts": sum(item.get("events", 0) for item in results if item["passed"]),
        "results": results,
    }
    print(json.dumps(receipt, indent=2, sort_keys=True))
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
