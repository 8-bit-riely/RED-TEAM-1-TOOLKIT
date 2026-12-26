#!/usr/bin/env python3
"""Audit one locally captured Aegis defense-gate JSONL session.

This does not authorize work, authenticate evidence, or act on an agent.
Read only from standard input; write a bounded structured summary to stdout.
"""
from collections import Counter
import hashlib
import io
import json
import re
import sys

SCHEMA = "aegis.defense_gate.v1"
OUT_SCHEMA = "jim.aegis.blue.receipt-audit/1"
MAX_LINE = 4096
MAX_BYTES = 32 * 1024 * 1024
MAX_EVENTS = 100_000
MAX_TRACKED = 256
ACTIONS = ("ALLOW", "REQUIRE_REVIEW", "BLOCK", "QUARANTINE", "HOLD")
TOKEN = re.compile(r"^[a-z0-9_]{1,64}$", re.ASCII)
AGENT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$", re.ASCII)
REASONS = {
    "ALLOW": {"data_only", "verified_scoped_control"},
    "REQUIRE_REVIEW": {"context_mismatch", "elevated_resource_pressure", "write_requires_review",
                       "context_update_requires_review", "peer_forward_requires_review"},
    "BLOCK": {"scope_denied", "destination_unknown", "unverified_control"},
    "QUARANTINE": {"quarantine_latched", "replay_or_nonincreasing_seq", "integrity_invalid",
                   "unverified_privilege", "strike_limit"},
    "HOLD": {"global_hold_latched", "critical_resource_pressure", "state_capacity_exhausted"},
}
PROTOCOL_ERRORS = {"missing_header", "invalid_header", "line_too_long", "truncated_line",
                   "io_error", "invalid_record", "session_event_limit", "internal_error"}
EVENT_KEYS = {"schema", "type", "event_index", "agent_id", "seq", "decision",
              "reason", "agent_state", "strikes", "global_hold"}
TERMINAL_KEYS = {"schema", "type", "event_index", "decision", "reason", "global_hold"}

class InvalidReceipt(Exception):
    """Only fixed non-input-derived error strings are used."""

def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise InvalidReceipt("duplicate_json_key")
        result[key] = value
    return result

def invalid_constant(_):
    raise InvalidReceipt("invalid_json_constant")

def exact_int(value, low, high):
    return type(value) is int and low <= value <= high

def token(value):
    return isinstance(value, str) and TOKEN.fullmatch(value) is not None

def load_line(raw):
    try:
        row = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object,
                         parse_constant=invalid_constant)
    except (UnicodeError, ValueError, RecursionError):
        raise InvalidReceipt("invalid_json") from None
    if not isinstance(row, dict):
        raise InvalidReceipt("object_required")
    return row

def audit(stream):
    digest = hashlib.sha256()
    decisions = Counter()
    reasons = Counter()
    agents = {}
    event_count = 0
    bytes_seen = 0
    untracked_events = 0
    hold_latched = False
    terminal = None
    while True:
        raw = stream.readline(MAX_LINE + 1)
        if not raw:
            break
        if len(raw) > MAX_LINE:
            raise InvalidReceipt("line_too_long")
        if not raw.endswith(b"\n"):
            raise InvalidReceipt("missing_line_terminator")
        bytes_seen += len(raw)
        if bytes_seen > MAX_BYTES:
            raise InvalidReceipt("byte_limit")
        digest.update(raw)
        if terminal is not None:
            raise InvalidReceipt("data_after_terminal")
        row = load_line(raw)
        if row.get("schema") != SCHEMA or not token(row.get("reason")):
            raise InvalidReceipt("schema_or_reason")
        if type(row.get("global_hold")) is not bool:
            raise InvalidReceipt("invalid_hold_type")
        kind = row.get("type")
        if kind in ("session_end", "protocol_error"):
            if set(row) != TERMINAL_KEYS or not exact_int(row.get("event_index"), 0, MAX_EVENTS):
                raise InvalidReceipt("terminal_shape")
            if row["event_index"] != event_count or row["decision"] != "HOLD" or row["global_hold"] is not True:
                raise InvalidReceipt("terminal_inconsistent")
            if kind == "session_end" and row["reason"] != "input_closed":
                raise InvalidReceipt("session_end_reason")
            if kind == "protocol_error" and row["reason"] not in PROTOCOL_ERRORS:
                raise InvalidReceipt("protocol_error_reason")
            if row["reason"] in ("missing_header", "invalid_header") and event_count != 0:
                raise InvalidReceipt("header_error_after_event")
            if row["reason"] == "session_event_limit" and event_count != MAX_EVENTS:
                raise InvalidReceipt("event_limit_count")
            terminal = {"type": kind, "reason": row["reason"]}
            continue
        if kind != "event" or set(row) != EVENT_KEYS:
            raise InvalidReceipt("event_shape")
        event_count += 1
        if event_count > MAX_EVENTS or not exact_int(row["event_index"], 1, MAX_EVENTS) or row["event_index"] != event_count:
            raise InvalidReceipt("event_index")
        if not exact_int(row["seq"], 1, (1 << 64) - 1):
            raise InvalidReceipt("sequence_range")
        agent = row["agent_id"]
        if not isinstance(agent, str) or not AGENT.fullmatch(agent):
            raise InvalidReceipt("agent_id")
        action = row["decision"]
        if not isinstance(action, str) or action not in ACTIONS:
            raise InvalidReceipt("unknown_decision")
        state = row["agent_state"]
        strikes = row["strikes"]
        if not isinstance(state, str) or state not in ("active", "quarantined", "not_tracked") or not exact_int(strikes, 0, 3):
            raise InvalidReceipt("state_shape")
        reason = row["reason"]
        if reason not in REASONS[action]:
            raise InvalidReceipt("decision_reason_mismatch")
        if action == "HOLD" and ((reason == "global_hold_latched") != hold_latched):
            raise InvalidReceipt("hold_reason_transition")
        if reason == "state_capacity_exhausted" and (len(agents) != MAX_TRACKED or agent in agents):
            raise InvalidReceipt("capacity_transition")
        if hold_latched and not row["global_hold"]:
            raise InvalidReceipt("hold_regressed")
        if row["global_hold"] != (action == "HOLD"):
            raise InvalidReceipt("hold_decision_mismatch")
        hold_latched = hold_latched or row["global_hold"]
        if state == "not_tracked":
            if action != "HOLD" or strikes != 0 or agent in agents:
                raise InvalidReceipt("untracked_state")
            untracked_events += 1
        else:
            if state == "quarantined":
                if strikes != 3 or action not in ("QUARANTINE", "HOLD"):
                    raise InvalidReceipt("quarantine_state")
            elif strikes == 3 or action == "QUARANTINE":
                raise InvalidReceipt("active_state")
            previous = agents.get(agent)
            if previous is None:
                if action == "HOLD":
                    raise InvalidReceipt("hold_created_agent")
                if len(agents) >= MAX_TRACKED:
                    raise InvalidReceipt("tracked_agent_limit")
                previous = {"state": "active", "strikes": 0, "last_seq": 0, "events": 0, "decisions": Counter()}
                agents[agent] = previous
            if previous["state"] == "quarantined" and state != "quarantined":
                raise InvalidReceipt("quarantine_regressed")
            if strikes < previous["strikes"]:
                raise InvalidReceipt("strikes_regressed")
            if action == "HOLD":
                if strikes != previous["strikes"] or state != previous["state"]:
                    raise InvalidReceipt("hold_state_changed")
            elif previous["state"] == "quarantined":
                if reason != "quarantine_latched":
                    raise InvalidReceipt("quarantine_reason")
            else:
                if reason == "quarantine_latched":
                    raise InvalidReceipt("unexpected_quarantine_latch")
                if reason == "replay_or_nonincreasing_seq":
                    if row["seq"] > previous["last_seq"]:
                        raise InvalidReceipt("replay_reason")
                else:
                    if row["seq"] <= previous["last_seq"]:
                        raise InvalidReceipt("nonincreasing_seq")
                    previous["last_seq"] = row["seq"]
                if action == "BLOCK" and strikes != previous["strikes"] + 1:
                    raise InvalidReceipt("block_strike_transition")
                if reason == "strike_limit" and previous["strikes"] != 2:
                    raise InvalidReceipt("strike_limit_transition")
                if action in ("ALLOW", "REQUIRE_REVIEW") and strikes != previous["strikes"]:
                    raise InvalidReceipt("unexpected_strike_change")
            previous["state"] = state
            previous["strikes"] = strikes
            previous["events"] += 1
            previous["decisions"][action] += 1
        decisions[action] += 1
        reasons[row["reason"]] += 1
    if terminal is None:
        raise InvalidReceipt("missing_terminal")
    report_agents = []
    for name, record in sorted(agents.items()):
        report_agents.append({
            "agent_id": name,
            "state": record["state"],
            "strikes": record["strikes"],
            "events": record["events"],
            "decisions": {a: record["decisions"][a] for a in ACTIONS},
        })
    return {
        "schema": OUT_SCHEMA,
        "status": "structurally_valid",
        "scope": "caller-supplied single-session receipts; not authenticated evidence",
        "events": event_count,
        "bytes": bytes_seen,
        "receipt_sha256": digest.hexdigest(),
        "decision_counts": {a: decisions[a] for a in ACTIONS},
        "reason_counts": dict(sorted(reasons.items())),
        "tracked_agents": len(agents),
        "untracked_events": untracked_events,
        "quarantined_agents": [r["agent_id"] for r in report_agents if r["state"] == "quarantined"],
        "global_hold_during_session": hold_latched,
        "terminal": terminal,
        "agents": report_agents,
    }

def output(obj):
    sys.stdout.write(json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n")
    sys.stdout.flush()

def self_test():
    def event(index, agent="a", seq=1, decision="ALLOW", reason="data_only", state="active", strikes=0, hold=False):
        return {"schema":SCHEMA,"type":"event","event_index":index,"agent_id":agent,"seq":seq,
                "decision":decision,"reason":reason,"agent_state":state,"strikes":strikes,"global_hold":hold}
    def end(n, kind="session_end", reason="input_closed"):
        return {"schema":SCHEMA,"type":kind,"event_index":n,"decision":"HOLD","reason":reason,"global_hold":True}
    def blob(*rows):
        return b"".join((json.dumps(row)+"\n").encode("ascii") for row in rows)
    checks = []
    def check(name, condition):
        if not condition:
            raise AssertionError(name)
        checks.append(name)
    def rejects(raw):
        try:
            audit(io.BytesIO(raw))
        except InvalidReceipt:
            return True
        return False
    r = audit(io.BytesIO(blob(event(1),end(1))))
    check("normal_session", r["events"]==1 and r["decision_counts"]["ALLOW"]==1)
    r = audit(io.BytesIO(blob(event(1,decision="QUARANTINE",reason="integrity_invalid",state="quarantined",strikes=3),event(2,agent="b"),event(3,seq=2,decision="QUARANTINE",reason="quarantine_latched",state="quarantined",strikes=3),end(3))))
    check("agent_isolation", r["quarantined_agents"]==["a"] and r["decision_counts"]["ALLOW"]==1)
    r = audit(io.BytesIO(blob(event(1,decision="HOLD",reason="critical_resource_pressure",state="not_tracked",hold=True),end(1))))
    check("global_hold", r["global_hold_during_session"] and r["untracked_events"]==1)
    check("protocol_error", audit(io.BytesIO(blob(end(0,"protocol_error","invalid_header"))))["terminal"]["type"]=="protocol_error")
    check("missing_terminal", rejects(blob(event(1))))
    check("truncated_line", rejects(blob(end(0))[:-1]))
    check("event_gap", rejects(blob(event(2),end(1))))
    check("wrong_terminal_count", rejects(blob(event(1),end(2))))
    check("trailing_data", rejects(blob(end(0),event(1))))
    check("duplicate_json_key", rejects(b'{"schema":"a","schema":"b"}\n'))
    check("quarantine_regression", rejects(blob(event(1,decision="QUARANTINE",reason="integrity_invalid",state="quarantined",strikes=3),event(2,seq=2),end(2))))
    check("hold_regression", rejects(blob(event(1,decision="HOLD",reason="critical_resource_pressure",state="not_tracked",hold=True),event(2,seq=2),end(2))))
    check("strike_regression", rejects(blob(event(1,decision="BLOCK",reason="scope_denied",strikes=1),event(2,seq=2,strikes=0),end(2))))
    check("unknown_decision", rejects(blob(event(1,decision="EXECUTE"),end(1))))
    check("line_cap", rejects(b"x"*(MAX_LINE+1)))
    check("extra_field", rejects(blob(dict(event(1),payload="not_allowed"),end(1))))
    check("reason_mismatch", rejects(blob(event(1,reason="scope_denied"),end(1))))
    check("impossible_replay", rejects(blob(event(1,decision="QUARANTINE",reason="replay_or_nonincreasing_seq",state="quarantined",strikes=3),end(1))))
    check("bad_strike_transition", rejects(blob(event(1,decision="BLOCK",reason="scope_denied",strikes=2),end(1))))
    check("valid_replay", audit(io.BytesIO(blob(event(1),event(2,decision="QUARANTINE",reason="replay_or_nonincreasing_seq",state="quarantined",strikes=3),end(2))))["quarantined_agents"]==["a"])
    check("bool_index", rejects(blob(dict(event(1),event_index=True),end(1))))
    check("hold_cannot_create_tracked_identity", rejects(blob(event(1,decision="HOLD",reason="critical_resource_pressure",hold=True),end(1))))
    check("header_error_after_event", rejects(blob(event(1),end(1,"protocol_error","invalid_header"))))
    check("event_limit_count", rejects(blob(event(1),end(1,"protocol_error","session_event_limit"))))
    output({"schema":"jim.aegis.blue.receipt-audit-selftest/1","passed":len(checks),"failed":0,"checks":checks})
    return 0

def main():
    try:
        if sys.argv[1:] == ["--self-test"]:
            return self_test()
        if sys.argv[1:]:
            output({"schema":OUT_SCHEMA,"status":"rejected","error":"invalid_arguments"})
            return 2
        output(audit(sys.stdin.buffer))
        return 0
    except InvalidReceipt as exc:
        output({"schema":OUT_SCHEMA,"status":"rejected","error":str(exc)})
        return 2
    except (OSError, BrokenPipeError):
        return 3
    except Exception:
        output({"schema":OUT_SCHEMA,"status":"rejected","error":"internal_failure"})
        return 3

if __name__ == "__main__":
    raise SystemExit(main())
