"""Private deterministic local negative tests. No network, no external targets."""
import hashlib
import json
import os
import pathlib
import subprocess
import tempfile
from collections import Counter

BASE=pathlib.Path(__file__).resolve().parents[1]
BIN=BASE/"bin"/"aegis-audit"
results=[]

def sha(data): return hashlib.sha256(data).hexdigest()
def entry(path,data): return f"{sha(data)}  {path}\n"
def write(root,name,data):
    path=root/name
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_bytes(data)
def manifest(root,text): write(root,"SHA256SUMS",text.encode())
def invoke(root,mode="integrity"):
    r=subprocess.run([str(BIN),mode,str(root)],capture_output=True,timeout=10,check=False)
    return r.returncode,json.loads(r.stdout)
def case(name,setup,mode,code,kinds,matched=None):
    with tempfile.TemporaryDirectory(prefix="aegis-control-") as temp:
        parent=pathlib.Path(temp); root=parent/"scope"; root.mkdir(mode=0o755)
        setup(root,parent)
        actual,doc=invoke(root,mode)
        observed=Counter(i["kind"] for i in doc["issues"])
        success=actual==code and observed==Counter(kinds) and (matched is None or matched==doc["matched"])
        results.append({"name":name,"pass":success,"exit":actual,"kinds":dict(observed),"matched":doc["matched"],"expected_exit":code,"expected_kinds":dict(Counter(kinds))})
        if not success: raise AssertionError((name,doc))

def good(r,p):
    write(r,"a.txt",b"verified"); write(r,"sub/b.bin",b"\x00\x01")
    manifest(r,entry("a.txt",b"verified")+entry("sub/b.bin",b"\x00\x01"))
def after(fn):
    def s(r,p):
        good(r,p);fn(r,p)
    return s

case("clean_manifest",good,"integrity",0,[],2)
case("modified_bytes",after(lambda r,p:write(r,"a.txt",b"changed")),"integrity",1,["digest_mismatch"],1)
case("unlisted_file",after(lambda r,p:write(r,"extra",b"x")),"integrity",1,["unlisted_file"],2)
case("missing_file",after(lambda r,p:(r/"a.txt").unlink()),"integrity",1,["manifest_file_missing"],1)
case("duplicate_entry",after(lambda r,p:manifest(r,(r/"SHA256SUMS").read_text()+entry("a.txt",b"verified"))),"integrity",1,["duplicate_manifest_entry"],2)
case("relative_escape",after(lambda r,p:manifest(r,(r/"SHA256SUMS").read_text()+entry("../outside",b"hidden"))),"integrity",1,["unsafe_manifest_path"],2)
case("absolute_escape",after(lambda r,p:manifest(r,(r/"SHA256SUMS").read_text()+entry("/outside",b"hidden"))),"integrity",1,["unsafe_manifest_path"],2)
case("ambiguous_path",after(lambda r,p:manifest(r,(r/"SHA256SUMS").read_text()+entry("sub//b.bin",b"x"))),"integrity",1,["unsafe_manifest_path"],2)
case("backslash_path",after(lambda r,p:manifest(r,(r/"SHA256SUMS").read_text()+entry("sub\\b.bin",b"x"))),"integrity",1,["unsafe_manifest_path"],2)
case("malformed_hash",after(lambda r,p:manifest(r,(r/"SHA256SUMS").read_text()+"garbage\n")),"integrity",1,["malformed_manifest"],2)
case("self_reference",after(lambda r,p:manifest(r,(r/"SHA256SUMS").read_text()+entry("SHA256SUMS",b"x"))),"integrity",1,["manifest_self_reference"],2)
case("missing_manifest",lambda r,p:write(r,"a",b"x"),"integrity",1,["manifest_missing"],0)
case("empty_manifest",lambda r,p:manifest(r,""),"integrity",1,["empty_manifest"],0)
def symlink(r,p):
    write(p,"outside",b"secret"); (r/"escape").symlink_to(p/"outside")
    manifest(r,entry("escape",b"secret"))
case("symlink_rejected",symlink,"integrity",1,["symlink","manifest_file_missing"],0)
def dirlink(r,p):
    write(p,"outside/secret",b"secret"); (r/"alias").symlink_to(p/"outside",target_is_directory=True)
    manifest(r,entry("alias/secret",b"secret"))
case("directory_link_rejected",dirlink,"integrity",1,["symlink","manifest_file_missing"],0)
def hardlink(r,p):
    write(p,"outside",b"secret"); os.link(p/"outside",r/"alias")
    manifest(r,entry("alias",b"secret"))
case("hardlink_rejected",hardlink,"integrity",2,["hardlink","file_unverifiable"],0)
def fifo(r,p):
    os.mkfifo(r/"pipe"); manifest(r,entry("pipe",b""))
case("fifo_rejected_without_read",fifo,"integrity",1,["special_file","manifest_file_missing"],0)
def large(r,p):
    with (r/"big").open("wb") as f:f.truncate(64*1024*1024+1)
    manifest(r,entry("big",b""))
case("file_size_limit",large,"integrity",2,["file_unverifiable"],0)
case("manifest_size_limit",lambda r,p:manifest(r,"x"*(2*1024*1024+1)),"integrity",2,["manifest_unverifiable"],0)
case("clean_permissions",good,"exposure",0,[])
case("world_writable",after(lambda r,p:(r/"a.txt").chmod(0o606)),"exposure",1,["world_writable"])
case("group_writable",after(lambda r,p:(r/"a.txt").chmod(0o660)),"exposure",1,["group_writable"])
case("privileged_mode",after(lambda r,p:(r/"a.txt").chmod(0o4755)),"exposure",1,["privileged_mode"])
case("root_world_writable",after(lambda r,p:r.chmod(0o777)),"exposure",1,["world_writable","group_writable"])
case("symlink_inventory",symlink,"exposure",1,["symlink"])
case("hardlink_inventory",hardlink,"exposure",1,["hardlink"])
case("special_file_inventory",fifo,"exposure",1,["special_file"])
print(json.dumps({"total":len(results),"passed":sum(i["pass"] for i in results),"cases":results},indent=2))
