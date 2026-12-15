"""Verify the signed guest package on the pinned SPHERE pair without starting units."""
import datetime
from hashlib import sha256
import json
import os
import shlex
import subprocess
import sys

import build_sphere16k_exchange as pkg
import launch_sphere16k_75 as launch
import sphere16k_delta as delta
import sphere16k_transport as transport
from sphere16k_session import AdministrativeKey, DEPLOY_DOMAIN

GUEST=r"""
import hashlib,json,os,socket,sys,tempfile,zipfile,subprocess
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
def required(ok):
    if not ok:
        raise ValueError("unconfirmed deployment")
def canonical(obj):
    return json.dumps(obj,sort_keys=True,separators=(",",":"),allow_nan=False).encode("ascii")
s=json.loads(sys.argv[1])
required(socket.gethostname()==s["host"] and Path("/proc/sys/kernel/random/boot_id").read_text().strip()==s["boot"])
required(os.getuid()==os.getgid()==60002)
required(all(not os.path.lexists(s[n]) for n in ("authority","control")))
line=sys.stdin.buffer.readline(4097)
required(len(line)<=4096 and line.endswith(b"\n"))
env=json.loads(line)
required(canonical(env)+b"\n"==line and set(env)=={"statement","signature"})
row=env["statement"]
raw=canonical(row)
Ed25519PublicKey.from_public_bytes(bytes.fromhex(s["public"])).verify(
    bytes.fromhex(env["signature"]),bytes.fromhex(s["domain"])+raw)
required(hashlib.sha256(raw).hexdigest()==s["statement"] and row["purpose"]=="VERIFY_DEPLOYMENT_ONLY"
         and row["native_admission"] is False and row["run"]==s["run"])
blob=sys.stdin.buffer.read(262145)
required(len(blob)<=262144 and hashlib.sha256(blob).hexdigest()==row["archive"]==s["digest"])
with tempfile.TemporaryFile(mode="w+b",dir="/tmp") as f:
    required(f.write(blob)==len(blob))
    f.flush()
    required(os.fstat(f.fileno()).st_nlink==0)
    with zipfile.ZipFile(f) as z:
        required(len(z.namelist())==41)
        for role,digest in row["roles"].items():
            required(hashlib.sha256(z.read(role+".json")).hexdigest()==digest)
        role=s["role"]
        spec=json.loads(z.read(role+".json"))
        required(all(spec[n]==s[n] for n in ("host","boot","control","authority","role","run")))
        idx=json.loads(z.read("package-index.json"))
        required(idx["administrative_parent"]==row["admin"] and idx["service_parent"]==row["service"])
        required(json.loads(z.read("admin-index.json"))["clock_policy"]==row["clock_policy"])
    fd=f.fileno()
    job=subprocess.run([sys.executable,"-I","-B","/proc/self/fd/"+str(fd),"--check",role],
                       stdin=subprocess.DEVNULL,capture_output=True,pass_fds=(fd,),timeout=5)
    required(job.returncode in (0,2) and not job.stderr and 0<len(job.stdout)<=1024)
    check=json.loads(job.stdout)
    required(check["run"]==row["run"] and check["role"]==role and check["inventory_verified"] is True
             and check["traffic_started"] is False and (job.returncode==2)==bool(check["blockers"]))
required(f.closed)
print(json.dumps(dict(check=check,statement=s["statement"],public_sha256=hashlib.sha256(
    bytes.fromhex(s["public"])).hexdigest(),temporary_file_closed=True)))
"""


def probe(role,spec,public,envelope,blob):
    host,boot=launch.TARGETS[role]
    if (spec["host"],spec["boot"],spec["role"],spec["run"])!=(host,boot,role,launch.RUN):
        raise ValueError("wrong guest")
    scope={k:spec[k] for k in ("host","boot","role","run","control","authority")}
    scope.update(public=public,statement=launch.pin(envelope["statement"]),
                 domain=DEPLOY_DOMAIN.hex(),digest=pkg.ARCHIVE_SHA)
    python=spec["actions"]["start_endpoint"]["program"][0]
    args=transport.route(role)+[shlex.join(["/usr/bin/timeout","--kill-after=1s","12s",
                              python,"-I","-B","-c",GUEST,launch.encode(scope).decode()])]
    if sum(len(x.encode())+1 for x in args)>8192 or sha256(blob).hexdigest()!=pkg.ARCHIVE_SHA:
        raise ValueError("command or archive bound")
    proc=subprocess.run(args,input=launch.encode(envelope)+b"\n"+blob,capture_output=True,timeout=25)
    if proc.returncode or proc.stderr or not 0<len(proc.stdout)<=2048:
        return dict(error="unconfirmed signed deployment",exit=proc.returncode,
                    stderr_bytes=len(proc.stderr))
    report=json.loads(proc.stdout)
    if (report["public_sha256"]!=sha256(bytes.fromhex(public)).hexdigest()
            or report["statement"]!=scope["statement"] or report["temporary_file_closed"] is not True
            or report["check"]["role"]!=role or report["check"]["run"]!=launch.RUN
            or report["check"]["traffic_started"] is not False):
        raise ValueError("different deployment response")
    return report


def verify_pair(authority):
    raw=pkg.check()
    stamp=datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    path=launch.ROOT/f"signed-deployment-{launch.RUN}-{stamp}.json"
    result=dict(run=launch.RUN,utc=stamp,traffic_started=False,validated=False)
    with path.open("xb") as f:
        try:
            envelope=authority.deployment(pkg.ARCHIVE_SHA)
            _,_,_,roles=launch._administrative_inputs(experimental=True)
            result.update(public=authority.public,envelope=envelope)
            rows=delta.paired(lambda r:probe(r,roles[r],authority.public,envelope,raw))
            result["guests"]=rows
            result["validated"]=all(r.get("temporary_file_closed") is True for r in rows.values())
            result["ready"]=authority.confirm(rows)
        finally:
            f.write(launch.encode(result))
            f.flush()
            os.fsync(f.fileno())
    print(path.name,rows)
    return result["ready"]


if __name__=="__main__":
    if sys.argv[1:]!=["--verify-pair"]:
        raise SystemExit("expected --verify-pair")
    with AdministrativeKey() as authority:
        raise SystemExit(0 if verify_pair(authority) else 2)
