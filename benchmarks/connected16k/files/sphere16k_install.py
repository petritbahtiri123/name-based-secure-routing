"""Install the sealed service archive as inert data and verify guest imports separately."""
from hashlib import sha256
import os
from io import BytesIO
import json
from pathlib import PurePosixPath
import shlex
import subprocess
import sys
from zipfile import ZipFile

import sphere16k_delta as delta
from sphere16k_delta import launch, transport

EVIDENCE = launch.ROOT/f"service-install-{launch.RUN}-{launch.SERVICE_SHA[:12]}.json"

IMPORTS = r"""
import json,os,sys,stat,socket,hashlib,zipfile
from pathlib import Path
s=json.loads(sys.stdin.buffer.read(4097))
def require(value):
    if not value:
        raise ValueError('invalid service installation')
require(socket.gethostname()==s['host'] and Path('/proc/sys/kernel/random/boot_id').read_text().strip()==s['boot'])
require(os.getuid()==os.getgid()==60002)
p=Path(s['archive'])
require(p.resolve(strict=True)==p)
with p.open('rb') as f:
    st=os.fstat(f.fileno())
    require(stat.S_ISREG(st.st_mode) and (st.st_uid,st.st_gid,st.st_nlink,stat.S_IMODE(st.st_mode),st.st_dev,st.st_ino)==(60002,60002,1,0o400,s['device'],s['inode']))
    require(hashlib.sha256(f.read(262145)).hexdigest()==s['sha'])
    sys.path.insert(0,'/proc/self/fd/'+str(f.fileno()))
    import finite16k_service as service,finite16k_selection,finite16k_stop75,finite16k_runtime75,benchmark_contract,throttle_intervals,fresh_output
    require(service.RUN==s['run'] and service.observed_policy()==s['policy'])
    with zipfile.ZipFile(f) as z:
        cfg=service.inputs(z.read(service.PACKAGE))
        role=cfg[s['role']]
        require(role['native_admission'] is False and role['argv_sha256']==s['argv_sha256'])
        program=Path(cfg['config'][s['role']]['binaries'])/role['binary']['name']
        require(program.resolve(strict=True)==program and program.stat().st_uid==60002 and stat.S_IMODE(program.stat().st_mode)==0o500)
        require(service.verify_program(program,cfg['release-build-manifest'],s['role'])==role['binary'])
print(json.dumps(dict(role=s['role'],sha=s['sha'],imports=True,native_admission=False)))
"""


def probe(role,spec,receipt):
    host,boot=launch.TARGETS[role]
    if ((spec["host"],spec["boot"],spec["role"],spec["run"])!=(host,boot,role,launch.RUN)
            or (receipt["role"],receipt["digest"],receipt["count"])!=(role,launch.SERVICE_SHA,34)):
        raise ValueError("service probe role")
    parent=PurePosixPath(spec["control"]).parent
    archive=parent/f"service-selected75-{launch.RUN}.zip"
    body=launch.encode(dict(role=role,host=host,boot=boot,archive=str(archive),run=launch.RUN,
                  sha=launch.SERVICE_SHA,device=receipt["device"],inode=receipt["inode"],
                  policy=launch.observed_policy(),argv_sha256=spec["argv_sha256"]))
    python=spec["actions"]["start_endpoint"]["program"][0]
    args=transport.route(role)+[shlex.join(["/usr/bin/timeout","--kill-after=1s","9s",python,"-I","-B","-c",IMPORTS])]
    if len(body)>4096 or sum(len(v.encode())+1 for v in args)>8192:
        raise ValueError("probe bounds")
    proc=subprocess.run(args,input=body,capture_output=True,timeout=24)
    if proc.returncode or proc.stderr or not 0<len(proc.stdout)<=512:
        reasons=("ModuleNotFoundError","ImportError","SyntaxError","ValueError","PermissionError")
        return dict(error=next((k for k in reasons if k.encode() in proc.stderr),"unconfirmed import"))
    row=json.loads(proc.stdout)
    if row!=dict(role=role,sha=launch.SERVICE_SHA,imports=True,native_admission=False):
        raise ValueError("guest service receipt")
    return row


def main():
    _,data,_,roles=launch._administrative_inputs()
    raw,_,_=launch._service()
    with ZipFile(BytesIO(raw)) as z:
        members={n:sha256(z.read(n)).hexdigest() for n in z.namelist()}
    expected,_,_=delta.delta()
    result=dict(run=launch.RUN,service_sha256=launch.SERVICE_SHA,admin_sha256=launch.ADMIN_SHA,
                profile=launch.EXPERIMENTAL,traffic_started=False,service_started=False,verified=False)
    with EVIDENCE.open("xb") as f:
        try:
            result["initial"]=delta.paired(lambda r:transport.check(r,data,roles[r]))
            if any(row!=expected for row in result["initial"].values()):
                raise ValueError("guest baseline changed")
            for phase in ("written","readback"):
                result[phase]=delta.paired(lambda r:delta.transfer(r,roles[r],raw,members,phase=="written",service=True))
            if result["written"]!=result["readback"] or any("error" in v for v in result["readback"].values()):
                raise ValueError("unconfirmed install")
            result["imports"]=delta.paired(lambda r:probe(r,roles[r],result["readback"][r]))
            result["verified"]=all(row.get("imports") is True for row in result["imports"].values())
        finally:
            f.write(launch.encode(result))
            f.flush()
            os.fsync(f.fileno())
    print(EVIDENCE.name,result["imports"])
    return 0 if result["verified"] else 2


if __name__=="__main__":
    if sys.argv[1:]==["--verify-installed"]:
        _,_,_,roles=launch._administrative_inputs()
        receipts=launch._installed_services()
        rows=delta.paired(lambda r:probe(r,roles[r],receipts[r]))
        print(json.dumps(rows))
        raise SystemExit(0 if all(row.get("imports") is True for row in rows.values()) else 2)
    if sys.argv[1:]!=["--install-once"]:
        raise SystemExit("expected --install-once")
    raise SystemExit(main())
