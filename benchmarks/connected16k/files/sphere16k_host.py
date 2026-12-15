"""Non-activating host checks for the two fixed guest roles."""
import json
import os
from pathlib import Path
import shutil
import socket
import stat
import subprocess
import sys

ROOT=Path("/nonexistent/benchmark/guest")
RUN="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"


def inspect(s):
    r=s["role"]
    if (r not in ("source","destination") or os.getuid()!=60002 or os.getgid()!=60002
            or socket.gethostname()!=s["host"] or Path("/proc/sys/kernel/random/boot_id").read_text().strip()!=s["boot"]):
        raise ValueError("guest scope")
    base="nbsr-load-"+RUN+"-"+r
    units=(base+".service",base+"-tls-expiry.service")
    absent={}
    for unit in units:
        result=subprocess.run(["/usr/bin/systemctl","--system","show","--property=LoadState,ActiveState,Job,MainPID,ControlPID",unit],
                              capture_output=True,timeout=2)
        row=dict(v.split("=",1) for v in result.stdout.decode("ascii").splitlines())
        absent[unit]=(not result.stderr and row==dict(LoadState="not-found",ActiveState="inactive",Job="",MainPID="0",ControlPID="0")
                      and not os.path.lexists("/sys/fs/cgroup/system.slice/"+unit))
    mem,=[int(line.split()[1])*1024 for line in Path("/proc/meminfo").read_text().splitlines() if line.startswith("MemAvailable:")]
    mounts=Path("/proc/self/mountinfo").read_text().splitlines()
    ip={"source":"192.0.2.2","destination":"192.0.2.1"}
    other="source" if r=="destination" else "destination"
    route,=json.loads(subprocess.check_output(["/usr/sbin/ip","-j","route","get",ip[other]],timeout=2))
    evidence=ROOT/"evidence"
    checks=dict(units=all(absent.values()),memory=mem>=2*1024**3,
        disk=shutil.disk_usage(ROOT).free>=2*1024**3,
        cpu=r!="source" or os.sched_getaffinity(0)=={0,1},
        route=route.get("dev")=="eth1" and route.get("prefsrc")==ip[r],
        private=ROOT.resolve(strict=True)==ROOT and ROOT.stat().st_uid==60002 and not ROOT.stat().st_mode&0o022,
        evidence=evidence.resolve(strict=True)==evidence and evidence.stat().st_uid==60002 and os.access(evidence,os.W_OK),
        fresh=not any(os.path.lexists(p) for p in (ROOT/("controlload-"+RUN),
            evidence/("runload-"+RUN),evidence/("systemload-"+RUN),Path("/run")/(base+"-tls"))))
    return dict(role=r,checks=checks,absent=absent,cpus=sorted(os.sched_getaffinity(0)),memory=mem,
                disk=shutil.disk_usage(ROOT).free,mounts=sorted(line.split()[4] for line in mounts
                   if line.split()[4] in ("/input","/vectors",str(ROOT/"repo"))))


if __name__=="__main__":
    print(json.dumps(inspect(json.loads(sys.argv[1]))))
