"""Run fixed hardened offline controls only; fail closed if isolation unavailable."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import stat
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
PIN = "17a028715ff6791925bbe5160efe59c90833a41723d1a74470f4fa665a9a2fd3"
SCHEMA = "forge-offline-hardened-v2"
EXPECTED = [
    ("signed_get",204,1,"Request relayed"), ("signed_post",200,1,"Request relayed"),
    ("missing_get",401,0,"Missing or ambiguous signature fields"),
    ("invalid_get",401,0,"Signature verification failed"),
    ("accepted_get",204,1,"Request relayed"), ("replay_get",401,0,"Replay blocked"),
    ("missing_post",401,0,"Missing or ambiguous signature fields"),
    ("invalid_post",401,0,"Signature verification failed"),
    ("accepted_post",200,1,"Request relayed"), ("replay_post",401,0,"Replay blocked"),
    ("length_missing",400,0,"Invalid length"), ("length_noninteger",400,0,"Invalid length"),
    ("length_negative",400,0,"Invalid length"), ("length_duplicate",400,0,"Invalid length"),
    ("length_noncanonical",400,0,"Invalid length"), ("length_oversize",413,0,"Body too large"),
    ("length_truncated",400,0,"Incomplete body"), ("transfer_encoding",400,0,"Unsupported framing"),
    ("expect_continue",400,0,"Unsupported framing"), ("get_body",400,0,"Unexpected GET body"),
    ("duplicate_nonce",401,0,"Missing or ambiguous signature fields"),
    ("body_tamper",401,0,"Signature verification failed"), ("stale_timestamp",401,0,"Timestamp rejected"),
    ("tenant_spoof",401,0,"Signature verification failed"), ("nonlocal_block",403,0,"Outside fixed fixture"),
    ("rate_allowed_1",204,1,"Request relayed"), ("rate_allowed_2",204,1,"Request relayed"),
    ("rate_allowed_3",204,1,"Request relayed"), ("rate_exhausted",429,0,"Authenticated rate limit"),
    ("other_authenticated_tenant",204,1,"Request relayed"), ("rate_window_reset",204,1,"Request relayed"),
    ("header_filter",200,1,"Request relayed"), ("empty_post",200,1,"Request relayed"),
    ("maximum_body",200,1,"Request relayed"), ("nonce_capacity",503,0,"Replay capacity exhausted"),
    ("nonce_capacity_reclaimed",204,1,"Request relayed"), ("nonce_first",204,1,"Request relayed"),
    ("nonce_old_signature",401,0,"Timestamp rejected"), ("nonce_expired_fresh_signature",204,1,"Request relayed"),
]


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def unique_pairs(pairs):
    out = {}
    for k,v in pairs:
        require(k not in out,"Duplicate result key")
        out[k]=v
    return out


def verified_worker():
    p=ROOT/"offline_worker.py"
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        info=os.fstat(f.fileno())
        require(stat.S_ISREG(info.st_mode) and 0<info.st_size<=65536,"Worker not a bounded regular file")
        data=f.read(65537)
        require(len(data)==info.st_size and hashlib.sha256(data).hexdigest()==PIN,"Worker pin mismatch")
    return data


def runtime_args():
    # Compatible conventional Fedora/Debian layouts; every runtime mount is
    # read-only, and no home, workspace, network or credential stores are mounted.
    python=Path("/usr/bin/python3").resolve(strict=True)
    require(python.parent==Path("/usr/bin") and python.is_file(),"Unsupported Python runtime")
    args=["/usr/bin/bwrap","--unshare-all","--unshare-user","--disable-userns","--unshare-net",
          "--die-with-parent","--new-session","--clearenv","--cap-drop","ALL",
          "--ro-bind",str(python),"/usr/bin/python3"]
    for location in ("/usr/lib","/usr/lib64"):
        if Path(location).is_dir():
            args += ["--ro-bind",location,location]
    for location in ("/lib","/lib64"):
        target=Path(location)
        if target.is_symlink():
            link=os.readlink(target)
            require(str(target.resolve()).startswith("/usr/lib"),"Unexpected runtime library link")
            args += ["--symlink",link,location]
        elif target.is_dir():
            args += ["--ro-bind",location,location]
    return args+["--dev","/dev","--proc","/proc","--tmpfs","/tmp","--chdir","/tmp"]


def validate(data, nonce, parent_net):
    require(type(data) is dict and set(data)=={"schema","request_id","network_namespace","rows"},"Invalid result envelope")
    require(data["schema"]==SCHEMA and data["request_id"]==nonce,"Invalid request binding")
    require(type(data["network_namespace"]) is str and data["network_namespace"] and
            data["network_namespace"]!=parent_net,"Network namespace did not change")
    rows=data["rows"]
    require(type(rows) is list and len(rows)==len(EXPECTED),"Incomplete control results")
    no_read={"missing_get","missing_post","length_missing","length_noninteger","length_negative",
             "length_duplicate","length_noncanonical","length_oversize","transfer_encoding",
             "expect_continue","get_body","empty_post"}
    for row,(name,status,forwards,event) in zip(rows,EXPECTED):
        require(type(row) is dict and set(row)=={"check","status","forwarded","event","passed","body_reads"},
                "Invalid control record")
        require(row["check"]==name and type(row["status"]) is int and row["status"]==status
                and type(row["forwarded"]) is int and row["forwarded"]==forwards
                and row["event"]==event and row["passed"] is True,f"Control mismatch: {name}")
        reads=row["body_reads"]
        require(type(reads) is list and all(type(n) is int and 0<n<=65536 for n in reads),"Unbounded body read")
        if name in no_read:
            require(reads==[],f"Unexpected body read: {name}")
        if name=="length_truncated":
            require(reads==[100],"Truncation control did not read declared length")
        if name=="maximum_body":
            require(reads==[65536],"Boundary control did not read exact cap")
    return rows


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--approve",action="store_true",help="Approve only this fixed local run")
    args=parser.parse_args()
    if not args.approve:
        parser.error("One-run approval required. No checks executed.")
    fd=None
    try:
        worker=verified_worker()
        parent_net=os.readlink("/proc/self/ns/net")
        nonce=secrets.token_hex(16)
        fd=os.memfd_create("aegis-offline-hardened")
        require(os.write(fd,worker)==len(worker),"Incomplete worker fixture")
        os.lseek(fd,0,0)
        cmd=runtime_args()+["--ro-bind-data",str(fd),"/worker.py","--remount-ro","/","--",
                            "/usr/bin/python3","-I","-S","-B","/worker.py"]
        result=subprocess.run(cmd,input=json.dumps({"request_id":nonce,"parent_net":parent_net}).encode(),
                              capture_output=True,env={},pass_fds=(fd,),timeout=12,check=False)
        require(result.returncode==0,"Isolated worker stopped: "+result.stderr.decode(errors="replace")[-300:])
        require(len(result.stdout)<=65536,"Result exceeds bound")
        data=json.loads(result.stdout,object_pairs_hook=unique_pairs)
        rows=validate(data,nonce,parent_net)
        print(json.dumps({"passed":True,"count":len(rows),"rows":rows},indent=2))
        return 0
    except (OSError,ValueError,TypeError,KeyError,subprocess.SubprocessError) as exc:
        print("STOP · Hardened offline controls unavailable. "+str(exc),file=sys.stderr)
        return 2
    finally:
        if fd is not None:
            os.close(fd)


if __name__=="__main__":
    raise SystemExit(main())
