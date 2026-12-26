#!/usr/bin/env python3
"""Verify this public review candidate and optionally run fixed local offline regressions."""
from pathlib import Path, PurePosixPath
import argparse, hashlib, json, os, subprocess, sys
ROOT = Path(__file__).resolve().parent
def digest(path):
    h=hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda:f.read(65536),b""):h.update(chunk)
    return h.hexdigest()
def checked_path(text):
    p=PurePosixPath(text)
    if not text or p.is_absolute() or '..' in p.parts or str(p)!=text or '\\' in text:
        raise ValueError("invalid manifest path")
    target=ROOT
    for part in p.parts:
        target=target/part
        if target.is_symlink():raise ValueError("unexpected symlink")
    if not target.is_file():raise ValueError("file missing or not regular")
    return target
def verify():
    manifest=ROOT/"SHA256SUMS"
    entries={}
    for line in manifest.read_text("ascii").splitlines():
        h,name=line.split("  ",1)
        if name in entries or name=="SHA256SUMS" or len(h)!=64 or any(c not in "0123456789abcdef" for c in h):raise ValueError("manifest shape")
        entries[name]=h
    inventory=set()
    git_metadata = ROOT / ".git"
    if git_metadata.exists() and (git_metadata.is_symlink() or not git_metadata.is_dir()):
        raise ValueError("invalid Git metadata directory")
    for path in ROOT.rglob("*"):
        if path.relative_to(ROOT).parts[0] == ".git": continue
        if path.is_symlink(): raise ValueError("unexpected link")
        if path.is_file():inventory.add(path.relative_to(ROOT).as_posix())
    if inventory!=set(entries)|{"SHA256SUMS"}:raise ValueError("file inventory differs")
    for n,h in entries.items():
        if digest(checked_path(n))!=h:raise ValueError("digest mismatch: "+n)
    catalogue=json.loads((ROOT/"CATALOGUE.json").read_text())
    entries_catalogue=catalogue["entries"]
    if len(entries_catalogue)!=42 or len({v["id"] for v in entries_catalogue})!=42:
        raise ValueError("catalogue scope")
    included=[entry for entry in entries_catalogue if entry["entrypoint"] is not None]
    if len(included)!=35:
        raise ValueError("included catalogue scope")
    for entry in included: checked_path(entry["entrypoint"])
    return {"manifest_files":len(entries),"catalogue_entries":len(entries_catalogue),"included_entry_paths":len(included),"summary_only_entries":len(entries_catalogue)-len(included)}

def run_checks(native_lab):
    f="components/foundation-1.1.0/cpp-redteam/"
    n="components/native-cpp/"
    l="components/linux-native/"
    p="components/resource-pressure/"
    w="components/saturation-watch/"
    a="components/telemetry-freshness/"
    binary=str(checked_path(f+"bin/linux-x86_64/aegis-redteam"))
    py=[sys.executable,"-I","-B"]
    commands=[
      ("foundation-native",[binary,"--approve-offline","self-test"]),
      ("blue-receipts",py+[str(checked_path(f+"blue/receipt_audit.py")),"--self-test"]),
      ("purple-stream",py+[str(checked_path(f+"purple/run_purple.py")),binary]),
      ("native-integrity",py+[str(checked_path(n+"tests/run_regression.py"))]),
      ("linux-fixtures",[str(checked_path(l+"bin/aegis-linux")),"selftest"]),
      ("resource-admission",[str(checked_path(l+"bin/aegis-resource")),"selftest"]),
      ("pressure-lab-admission",[str(checked_path(p+"bin/aegis-pressure-lab")),"admission"]),
      ("saturation-monitor",[str(checked_path(w+"bin/aegis-watch")),"selftest"]),
      ("telemetry-freshness",[str(checked_path(a+"bin/freshness-test"))]),
      ("guarded-worker",[str(checked_path("components/worker-gpu-fix/bin/aegis-guarded-worker")),"--verify"]),
      ("gpu-freshness-fixtures",[str(checked_path("components/worker-gpu-fix/bin/aegis-gpu-telemetry")),"selftest"]),
    ]
    if native_lab:
      commands += [
        ("local-ipc",[str(checked_path(l+"bin/aegis-linux")),"ipc-selftest"]),
        ("bounded-native-cpu-ram",[str(checked_path(l+"bin/aegis-resource")),"kernel-selftest"]),
        ("local-saturation-pipe",[str(checked_path(w+"bin/aegis-watch")),"ipc-lab"]),
        ("bounded-saturation-cpu",[str(checked_path(w+"bin/aegis-watch")),"cpu-lab"]),
        ("bounded-saturation-ram",[str(checked_path(w+"bin/aegis-watch")),"ram-lab"]),
      ]
    checks=[]
    for name,cmd in commands:
      try:
        r=subprocess.run(cmd,cwd=ROOT,capture_output=True,timeout=60,check=False,
                         env={**os.environ,"PYTHONDONTWRITEBYTECODE":"1"})
        checks.append({"name":name,"exit":r.returncode,"pass":r.returncode==0,"stdout_tail":r.stdout.decode(errors="replace")[-600:],"stderr_tail":r.stderr.decode(errors="replace")[-300:]})
      except (OSError, subprocess.TimeoutExpired) as e:
        checks.append({"name":name,"pass":False,"error":type(e).__name__})
    return checks
def main():
    p=argparse.ArgumentParser()
    p.add_argument("--offline-checks",action="store_true",help="Run fixed benign local regression suites after integrity validation")
    p.add_argument("--native-lab",action="store_true",help="Also run short isolated native CPU/RAM/IPC checks; requires --offline-checks")
    args=p.parse_args()
    if args.native_lab and not args.offline_checks:p.error("--native-lab requires --offline-checks")
    try:
      summary=verify();out={"integrity":"pass",**summary}
      if args.offline_checks:
        out["checks"]=run_checks(args.native_lab)
        out["post_verification"]=verify()
      print(json.dumps(out,indent=2))
      return 0 if all(z["pass"] for z in out.get("checks",[])) else 1
    except (OSError,ValueError,KeyError) as e:
      print(json.dumps({"integrity":"failure","reason":str(e)}));return 2
if __name__=="__main__":raise SystemExit(main())
