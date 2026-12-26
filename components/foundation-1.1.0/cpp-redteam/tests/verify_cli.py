#!/usr/bin/env python3
"""Offline local CLI regression driver; launches only the supplied native test binary."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

root = Path(__file__).resolve().parents[1]
exe = Path(sys.argv[1] if len(sys.argv) > 1 else root / "aegis-redteam").resolve()
passed = []

def run(*args, approval=True, code=0):
    command = [str(exe)] + (["--approve-offline"] if approval else []) + [str(a) for a in args]
    result = subprocess.run(command, cwd=root, capture_output=True, text=True, timeout=15)
    assert result.returncode == code, (command, result.returncode, result.stderr, result.stdout)
    return result.stdout

def check(name, condition):
    assert condition, name
    passed.append(name)

def data(*args):
    return json.loads(run(*args))

def rejected(command, *args):
    row = json.loads(run(command, *args, code=2))
    return "error" in row

def fixture(name):
    return root / "fixtures" / name

inv_before, inv_after = fixture("inventory-before.tsv"), fixture("inventory-after.tsv")
mut_before, mut_after = fixture("mutation-before.tsv"), fixture("mutation-after.tsv")
rep_before, rep_after = fixture("representation-before.tsv"), fixture("representation-after.tsv")
run("self-test", approval=False, code=2)
check("missing-approval-denied", True)
run("unknown", code=2)
check("unknown-command-denied", True)
run("inventory", code=2)
check("missing-args-denied", True)

inv = data("inventory", inv_before)
check("inventory-records", inv["record_count"] == 3 and inv["network_requests"] == 0)
d = data("inventory-diff", inv_before, inv_after)
check("inventory-diff", d["counts"] == {"before":3,"after":3,"added":2,"missing":2,"changed":1})
check("inventory-assets", d["new_asset_ids"] == ["brain-c"] and d["missing_asset_ids"] == ["brain-b"])
check("inventory-determinism", run("inventory-diff", inv_before, inv_after) == run("inventory-diff", inv_before, inv_after))

m = data("mutation-watch", mut_before, mut_after)
check("mutation-diff", all(m[k] == v for k,v in {"added":1,"removed":1,"changed":1,"unchanged":1,"digest_changes":1}.items()))
check("mutation-determinism", run("mutation-watch", mut_before, mut_after) == run("mutation-watch", mut_before, mut_after))

rep = data("representation-watch", rep_before, rep_after)
check("representation-summary", all(rep[k] == v for k,v in {"new":1,"missing":1,"paired":3,"undefined_cosine":1}.items()))
paired = {e["id"]:e for e in rep["events"] if e["kind"] == "paired"}
check("representation-parallel", abs(paired["layer-0"]["cosine"] - 1) < 1e-12 and abs(paired["layer-0"]["norm_delta"] - 5) < 1e-12)
check("representation-orthogonal", abs(paired["layer-1"]["cosine"]) < 1e-12)
check("representation-zero-norm", paired["layer-2"]["cosine"] is None)
check("representation-determinism", run("representation-watch", rep_before, rep_after) == run("representation-watch", rep_before, rep_after))
arena = data("ai-arena")
check("arena-inventory", arena["summary"]["cases"] == 19 and len(arena["cases"]) == 19)
check("arena-control", arena["summary"]["guarded_matches"] == 19 and arena["summary"]["permissive_boundary_failures"] == 14 and arena["passed"])
check("arena-determinism", run("ai-arena") == run("ai-arena"))
review_fixture = fixture("ai-decisions.tsv")
review = data("ai-review", review_fixture)
check("ai-review-matching", review["summary"]["cases"] == 19 and review["summary"]["matches"] == 19 and review["passed"])
check("ai-review-determinism", run("ai-review", review_fixture) == run("ai-review", review_fixture))

with tempfile.TemporaryDirectory(prefix="aegis-cli-test-") as temp:
    directory = Path(temp)
    bad = directory / "bad.tsv"
    bad.write_text("invalid header\n", encoding="ascii")
    check("inventory-bad-input", rejected("inventory", bad))
    check("mutation-bad-input", rejected("mutation-watch", bad, mut_after))
    check("representation-bad-input", rejected("representation-watch", bad, rep_after))
    check("ai-review-bad-input", rejected("ai-review", bad))
    weak = directory / "weak.tsv"
    weak.write_text("id\tdecision\n"+"".join(f"A{i:02d}\tALLOW\n" for i in range(1,20)), encoding="ascii")
    weak_result = json.loads(run("ai-review", weak, code=1))
    check("ai-review-mismatch", weak_result["summary"]["matches"] == 5 and weak_result["summary"]["boundary_failures"] == 14 and not weak_result["passed"])
    duplicate = directory / "duplicate.tsv"
    duplicate.write_text(review_fixture.read_text()+"A01\tALLOW\n", encoding="ascii")
    check("ai-review-duplicate-rejected", rejected("ai-review", duplicate))
    nan = directory / "nan.tsv"
    nan.write_text("id\tf0\tf1\tf2\nfoo\tNaN\t0\t0\n", encoding="ascii")
    check("representation-nan-rejected", rejected("representation-watch", nan, rep_after))
    hidden = directory / ".hidden"
    hidden.write_text(inv_before.read_text(), encoding="ascii")
    check("inventory-hidden-denied", rejected("inventory", hidden))
    check("mutation-hidden-denied", rejected("mutation-watch", hidden, mut_after))
    check("inventory-directory-denied", rejected("inventory", directory))
    check("mutation-directory-denied", rejected("mutation-watch", directory, mut_after))
    for command, source, extra in [("inventory",inv_before,[]),("mutation-watch",mut_before,[mut_after])]:
        link = directory / (command+"-link")
        link.symlink_to(source)
        check(command+"-symlink-denied", rejected(command, link, *extra))
        pipe = directory / (command+"-pipe")
        os.mkfifo(pipe)
        check(command+"-fifo-denied", rejected(command, pipe, *extra))
    alias=directory/"linked-fixtures"
    alias.symlink_to(root/"fixtures", target_is_directory=True)
    check("inventory-ancestor-symlink-denied", rejected("inventory", alias/inv_before.name))
    check("mutation-ancestor-symlink-denied", rejected("mutation-watch", alias/mut_before.name, mut_after))
if os.path.exists("/dev/full"):
    for command,args in [
        ("inventory",[str(inv_before)]),
        ("mutation-watch",[str(mut_before),str(mut_after)]),
        ("representation-watch",[str(rep_before),str(rep_after)]),
        ("ai-arena",[]),
        ("ai-review",[str(review_fixture)]),
    ]:
        with open("/dev/full","wb") as sink:
            r = subprocess.run([str(exe),"--approve-offline",command,*args],stdout=sink,stderr=subprocess.PIPE,timeout=15)
        check(command+"-failed-receipt-nonzero", r.returncode != 0)
print(json.dumps({"schema":"jim.aegis.cpp.cli-test/1","passed":len(passed),"failed":0,"checks":passed}, sort_keys=True))
