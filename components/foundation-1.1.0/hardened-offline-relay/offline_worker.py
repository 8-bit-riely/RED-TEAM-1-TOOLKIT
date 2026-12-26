"""Hardened, in-memory-only derivative of the reviewed Forge relay fixture.

No HTTP server, network client, external destination or user-supplied request
is exposed. This file may only run the included fixed regression controls.
"""
import datetime as dt
import hashlib
import hmac
import io
import json
import os
import re
import resource
import secrets
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler

MAX_BODY = 64 * 1024
CLOCK_SKEW = 30
NONCE_TTL = 2 * CLOCK_SKEW + 1
MAX_NONCES = 4096
LIMIT = 3  # fixed low test limit; no production claim
WINDOW = 60
PATH = "/docs"
ALLOWED_REQUEST = {"content-type", "accept"}
ALLOWED_RESPONSE = {"content-type"}
SIG = "X-Jim-Signature"
NONCE = "X-Jim-Nonce"
STAMP = "X-Jim-Timestamp"
TENANT = "X-Jim-Tenant"
PROTOCOL = "forge-offline-hardened-v2"


def must(condition, detail):
    if not condition:
        raise RuntimeError(detail)


def deny_io(event, args):
    if event.startswith(("socket.", "subprocess.", "os.exec", "os.spawn", "os.system",
                         "os.fork", "ctypes.", "urllib.")):
        raise PermissionError("Offline worker: external I/O disabled")
    if event == "open":
        flags = args[2]
        if flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND):
            raise PermissionError("Offline worker: writes disabled")


def canonical(method, path, tenant, stamp, nonce, body):
    # New, intentionally incompatible contract: bind both the tenant and the
    # complete bounded body, including an empty body, to the signature.
    return json.dumps([PROTOCOL, method, path, tenant, stamp, nonce,
                       hashlib.sha256(body).hexdigest()],
                      ensure_ascii=True, separators=(",", ":")).encode("ascii")


def one(headers, name):
    vals = headers.get_all(name) or []
    if len(vals) != 1:
        return None
    return vals[0]


def filtered(headers, allowed):
    hop = set()
    for field in headers.get_all("Connection") or []:
        hop.update(part.strip().lower() for part in field.split(","))
    return {k.lower(): v for k, v in headers.items()
            if k.lower() in allowed and k.lower() not in hop}


class Guard:
    """Per-run, bounded replay and authenticated rate accounting."""
    def __init__(self, keys, now=time.time, mono=time.monotonic):
        self.keys = keys.copy()
        self.now = now
        self.mono = mono
        self.nonces = {}
        self.rates = {}
        self.lock = threading.Lock()

    def admit(self, tenant, nonce):
        now = self.mono()
        with self.lock:
            self.nonces = {k: expiry for k, expiry in self.nonces.items()
                           if expiry > now}
            key = tenant, nonce
            if key in self.nonces:
                return 401, "Replay blocked"
            if len(self.nonces) >= MAX_NONCES:
                return 503, "Replay capacity exhausted"
            # A well-formed valid signature is consumed even if rate limited.
            self.nonces[key] = now + NONCE_TTL
            count, until = self.rates.get(tenant, (0, now + WINDOW))
            if now >= until:
                count, until = 0, now + WINDOW
            if count >= LIMIT:
                return 429, "Authenticated rate limit"
            self.rates[tenant] = (count + 1, until)
            return None

    def validate_headers(self, headers):
        sig, nonce, stamp, tenant = (one(headers, h) for h in
                                     (SIG, NONCE, STAMP, TENANT))
        if not all((sig, nonce, stamp, tenant)):
            return 401, "Missing or ambiguous signature fields"
        if (not re.fullmatch(r"[0-9a-f]{64}", sig)
                or not re.fullmatch(r"[0-9a-f]{32}", nonce)
                or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", stamp)
                or tenant not in self.keys):
            return 401, "Invalid signature fields"
        try:
            ts = dt.datetime.fromisoformat(stamp.replace("Z", "+00:00")).timestamp()
        except (ValueError, OverflowError):
            return 401, "Timestamp rejected"
        if abs(self.now() - ts) > CLOCK_SKEW:
            return 401, "Timestamp rejected"
        return tenant, nonce, stamp, sig


class FixtureHandler(BaseHTTPRequestHandler):
    """Only instantiated against MemorySocket by the fixed regression suite."""
    protocol_version = "HTTP/1.0"

    def log_message(self, *_):
        pass

    def do_GET(self):
        self._relay("GET")

    def do_POST(self):
        self._relay("POST")

    def _deny(self, status, reason):
        self.server.events.append(reason)
        self.close_connection = True
        self.send_error(status, reason)

    def _relay(self, method):
        if self.client_address[0] != "127.0.0.1" or self.path != PATH:
            return self._deny(403, "Outside fixed fixture")
        if self.headers.get_all("Transfer-Encoding") or self.headers.get_all("Expect"):
            return self._deny(400, "Unsupported framing")
        fields = self.server.guard.validate_headers(self.headers)
        if isinstance(fields[0], int):
            return self._deny(*fields)
        tenant, nonce, stamp, sig = fields
        lengths = self.headers.get_all("Content-Length") or []
        if len(lengths) > 1 or (method == "POST" and len(lengths) != 1):
            return self._deny(400, "Invalid length")
        value = lengths[0] if lengths else "0"
        if not re.fullmatch(r"(0|[1-9][0-9]{0,8})", value):
            return self._deny(400, "Invalid length")
        length = int(value)
        if length > MAX_BODY:
            return self._deny(413, "Body too large")
        if method == "GET" and length:
            return self._deny(400, "Unexpected GET body")
        # The MAC includes the body hash, so complete signature validation is
        # necessarily after this strictly bounded read.
        body = self.rfile.read(length) if length else b""
        if len(body) != length:
            return self._deny(400, "Incomplete body")
        expected = hmac.digest(self.server.guard.keys[tenant],
                               canonical(method, self.path, tenant, stamp, nonce, body),
                               "sha256").hex()
        if not hmac.compare_digest(sig, expected):
            return self._deny(401, "Signature verification failed")
        blocked = self.server.guard.admit(tenant, nonce)
        if blocked:
            return self._deny(*blocked)
        # A fixed in-memory callable, not a socket/HTTP client.
        status, response_headers, content = self.server.forward(
            method, body, filtered(self.headers, ALLOWED_REQUEST))
        self.server.events.append("Request relayed")
        self.send_response(status)
        for name, val in response_headers.items():
            if name.lower() in ALLOWED_RESPONSE:
                self.send_header(name, val)
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)


class RecordingStream(io.BytesIO):
    def __init__(self, data, calls):
        super().__init__(data)
        self.calls = calls

    def read(self, n=-1):
        self.calls.append(n)
        return super().read(n)


class MemorySocket:
    def __init__(self, method, headers, body):
        self.out = io.BytesIO()
        lines = [f"{method} {PATH} HTTP/1.0", "Host: fixture.invalid"]
        lines.extend(k + ": " + v for k, v in headers)
        self.data = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii") + body
        self.request_stream = None
        self.body_reads = []

    def makefile(self, mode, *_):
        must(mode == "rb", "Unexpected stream mode")
        self.request_stream = RecordingStream(self.data, self.body_reads)
        return self.request_stream

    def sendall(self, data):
        self.out.write(data)


class Lab:
    def __init__(self):
        self.keys = {"default": secrets.token_bytes(32), "second": secrets.token_bytes(32)}
        self.wall = time.time()
        self.monotonic = 1000.0
        self.guard = Guard(self.keys, now=lambda: self.wall, mono=lambda: self.monotonic)
        self.events, self.forwards = [], []
        self.sample = b'{"check":"offline fixture"}'

    def reset(self):
        self.guard = Guard(self.keys, now=lambda: self.wall, mono=lambda: self.monotonic)

    def forward(self, method, body, headers):
        self.forwards.append((method, body, headers))
        return ((200 if method == "POST" else 204),
                {"Content-Type": "application/json", "Connection": "close",
                 "X-Jim-Nonce": "never-forwarded", "Keep-Alive": "timeout=2"},
                body)

    def sign(self, method="GET", body=b"", tenant="default", stamp=None, nonce=None):
        stamp = stamp or dt.datetime.fromtimestamp(self.wall, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        nonce = nonce or secrets.token_hex(16)
        sig = hmac.digest(self.keys[tenant], canonical(method, PATH, tenant, stamp, nonce, body), "sha256").hex()
        out = [(SIG, sig), (STAMP, stamp), (NONCE, nonce), (TENANT, tenant)]
        if method == "POST":
            out.append(("Content-Length", str(len(body))))
        return out

    def perform(self, name, status, forwards, method="GET", headers=None, body=b"", event=None, client="127.0.0.1", expected_reads=None):
        endpoint = MemorySocket(method, headers or [], body)
        before = len(self.forwards)
        oldevents = len(self.events)
        FixtureHandler(endpoint, (client, 0), self)
        raw = endpoint.out.getvalue()
        head, sep, content = raw.partition(b"\r\n\r\n")
        observed = int(head.split(b"\r\n", 1)[0].split()[1])
        nforward = len(self.forwards) - before
        must(all(0 < n <= MAX_BODY for n in endpoint.body_reads), f"{name}: unbounded body read")
        if expected_reads is not None:
            must(endpoint.body_reads == expected_reads, f"{name}: unexpected body read {endpoint.body_reads}")
        message = self.events[-1] if len(self.events) == oldevents + 1 else "missing"
        ok = (bool(sep) and observed == status and nforward == forwards
              and message == event and (not forwards or content == body))
        must(ok, f"{name}: status={observed}, forwarded={nforward}, event={message}")
        return {"check": name, "status": observed, "forwarded": nforward, "event": message,
                "passed": True, "body_reads": endpoint.body_reads}, head.lower()


def suite():
    lab = Lab()
    rows = []

    def test(name, status, forwards, **kwargs):
        row, head = lab.perform(name, status, forwards, **kwargs)
        rows.append(row)
        return head

    test("signed_get", 204, 1, headers=lab.sign(), event="Request relayed")
    test("signed_post", 200, 1, method="POST", body=lab.sample,
         headers=lab.sign("POST", lab.sample), event="Request relayed")
    lab.reset()
    for method in ("GET", "POST"):
        body = lab.sample if method == "POST" else b""
        h = lab.sign(method, body)
        test("missing_" + method.lower(), 401, 0, method=method, body=body,
             headers=[(k,v) for k,v in h if k != SIG], event="Missing or ambiguous signature fields", expected_reads=[])
        test("invalid_" + method.lower(), 401, 0, method=method, body=body,
             headers=[(k,"0"*64 if k == SIG else v) for k,v in h], event="Signature verification failed")
        test("accepted_" + method.lower(), 200 if method == "POST" else 204, 1,
             method=method, body=body, headers=h, event="Request relayed")
        test("replay_" + method.lower(), 401, 0, method=method, body=body, headers=h, event="Replay blocked")
    lab.reset()
    h = lab.sign("POST", lab.sample)
    base = [(k,v) for k,v in h if k != "Content-Length"]
    for name, values, status, event in [
        ("length_missing", [], 400, "Invalid length"),
        ("length_noninteger", ["bad"], 400, "Invalid length"),
        ("length_negative", ["-1"], 400, "Invalid length"),
        ("length_duplicate", ["1","1"], 400, "Invalid length"),
        ("length_noncanonical", ["001"], 400, "Invalid length"),
        ("length_oversize", [str(MAX_BODY+1)], 413, "Body too large"),
        ("length_truncated", ["100"], 400, "Incomplete body"),
    ]:
        test(name, status, 0, method="POST", headers=base+[("Content-Length",v) for v in values],
             body=lab.sample, event=event, expected_reads=[100] if name == "length_truncated" else [])
    test("transfer_encoding",400,0,method="POST",headers=h+[("Transfer-Encoding","chunked")],
         body=lab.sample,event="Unsupported framing",expected_reads=[])
    test("expect_continue",400,0,method="POST",headers=h+[("Expect","100-continue")],
         body=lab.sample,event="Unsupported framing",expected_reads=[])
    test("get_body",400,0,headers=lab.sign()+[("Content-Length","1")],body=b"x",event="Unexpected GET body",expected_reads=[])
    test("duplicate_nonce",401,0,headers=lab.sign()+[(NONCE,"0"*32)],event="Missing or ambiguous signature fields")
    test("body_tamper",401,0,method="POST",headers=h,body=b"x"*len(lab.sample),event="Signature verification failed")
    stale=dt.datetime.fromtimestamp(lab.wall-90,dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    test("stale_timestamp",401,0,headers=lab.sign(stamp=stale),event="Timestamp rejected")
    test("tenant_spoof",401,0,headers=[(k,"second" if k==TENANT else v) for k,v in lab.sign()],
         event="Signature verification failed")
    test("nonlocal_block",403,0,headers=lab.sign(),client="192.0.2.1",event="Outside fixed fixture")
    for i in range(LIMIT):
        test(f"rate_allowed_{i+1}",204,1,headers=lab.sign(),event="Request relayed")
    test("rate_exhausted",429,0,headers=lab.sign(),event="Authenticated rate limit")
    test("other_authenticated_tenant",204,1,headers=lab.sign(tenant="second"),event="Request relayed")
    lab.monotonic += WINDOW+1
    lab.wall += WINDOW+1
    test("rate_window_reset",204,1,headers=lab.sign(),event="Request relayed")
    lab.reset()
    head = test("header_filter",200,1,method="POST",body=lab.sample,
                headers=lab.sign("POST",lab.sample)+[
                    ("Connection","Accept"),("Accept","text/plain"),
                    ("Content-Type","application/json"),("Keep-Alive","timeout=2"),
                    ("X-Jim-Untrusted","sensitive"),("Authorization","local test"),
                    ("Proxy-Authorization","local test")],event="Request relayed")
    must(lab.forwards[-1][2] == {"content-type":"application/json"}, "Unsafe request header forwarding")
    must(not any(h in head for h in [b"x-jim-",b"keep-alive:",b"connection:"]), "Unsafe response header forwarding")
    lab.reset()
    test("empty_post",200,1,method="POST",headers=lab.sign("POST"),event="Request relayed",expected_reads=[])
    maxbody=b"x"*MAX_BODY
    test("maximum_body",200,1,method="POST",headers=lab.sign("POST",maxbody),body=maxbody,
         event="Request relayed",expected_reads=[MAX_BODY])
    lab.reset()
    lab.guard.nonces = {("default", f"{i:032x}"): lab.monotonic+NONCE_TTL
                        for i in range(MAX_NONCES)}
    test("nonce_capacity",503,0,headers=lab.sign(nonce="f"*32),event="Replay capacity exhausted")
    lab.monotonic += NONCE_TTL + 1
    lab.wall += NONCE_TTL + 1
    test("nonce_capacity_reclaimed",204,1,headers=lab.sign(nonce="f"*32),event="Request relayed")
    lab.reset()
    # Test boundary using an intentionally short, process-local expiry cache
    # and fixed monotonic clock without exposing external traffic.
    nonce="a"*32
    first=lab.sign(nonce=nonce)
    test("nonce_first",204,1,headers=first,event="Request relayed")
    lab.monotonic += NONCE_TTL-1
    lab.wall += NONCE_TTL-1
    test("nonce_old_signature",401,0,headers=first,event="Timestamp rejected")
    lab.monotonic += 1
    lab.wall += 1
    test("nonce_expired_fresh_signature",204,1,headers=lab.sign(nonce=nonce),event="Request relayed")
    return rows


def main():
    resource.setrlimit(resource.RLIMIT_CPU, (3,3))
    resource.setrlimit(resource.RLIMIT_AS, (384*1024*1024,)*2)
    resource.setrlimit(resource.RLIMIT_FSIZE, (65536,65536))
    sys.addaudithook(deny_io)
    spec = json.load(sys.stdin)
    must(set(spec) == {"request_id","parent_net"}, "Unexpected test inputs")
    net = os.readlink("/proc/self/ns/net")
    must(net != spec["parent_net"], "Network isolation required")
    # Explicit isolation control: even an attempted socket construction must
    # fail via the in-process audit hook, in addition to separate namespace.
    import socket
    try:
        socket.socket()
    except PermissionError:
        pass
    else:
        raise RuntimeError("External socket guard did not block")
    print(json.dumps({"schema": PROTOCOL, "request_id": spec["request_id"],
                      "network_namespace": net, "rows": suite()}))

if __name__ == "__main__":
    main()
