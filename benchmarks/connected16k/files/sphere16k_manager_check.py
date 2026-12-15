"""Fresh system-manager and reserve observations. Never grants service authority."""
import datetime
import json
import re
import subprocess
import sys
from sphere16k_install import launch, transport, delta, probe

HEADER = """
import json,os,pathlib,time,socket,stat
s=json.loads(SCOPE)
P=pathlib.Path
boot=P('/proc/sys/kernel/random/boot_id').read_text().strip()
if (socket.gethostname(),boot,os.getuid(),os.getgid())!=(s['host'],s['boot'],60002,60002):
    raise ValueError('guest identity')
"""
GUEST = """
names=[s['unit'],s['tls_unit']]
paths=capture(['/usr/bin/systemctl','--system','show','--property=UnitPath','--value'],8192,2).decode().split()
if not 0<len(paths)<=32 or any(not p.startswith('/') or len(p)>255 for p in paths):
    raise ValueError('systemd path list')
items=set(names)|{'service.d'}
for name in names:
    items.add(name+'.d')
    for i,c in enumerate(name[:-8]):
        if c=='-':
            items.add(name[:i+1]+'.service.d')
def absent(p):
    try:
        os.lstat(p)
    except FileNotFoundError:
        return True
    return False
empty=all(absent(P(path)/item) for path in paths for item in items)
units=[]
for name in names:
    props=['Id','LoadState','ActiveState','MainPID','ControlPID','ControlGroup','Job']
    q=subprocess.run(['/usr/bin/systemctl','--system','show',name,'--property='+','.join(props)],
                     stdin=subprocess.DEVNULL,capture_output=True,timeout=2)
    if q.returncode not in (0,4) or q.stderr or not 0<len(q.stdout)<=4096:
        raise ValueError('unit query')
    m=dict(row.split('=',1) for row in q.stdout.decode().splitlines())
    units.append(set(m)==set(props) and m['Id']==name and m['LoadState']=='not-found'
                 and m['ActiveState']=='inactive' and m['MainPID']==m['ControlPID']=='0'
                 and m['ControlGroup']=='' and m['Job'] in ('','0')
                 and absent(P('/sys/fs/cgroup/system.slice')/name))
def reserve(path,minimum):
    fs=os.statvfs(path)
    return fs.f_bavail*fs.f_frsize>=minimum and fs.f_favail>=1024
available,=[int(row.split()[1])*1024 for row in P('/proc/meminfo').read_text().splitlines()
            if row.startswith('MemAvailable:')]
version=capture(['/usr/bin/systemctl','--version'],2048,2).splitlines()[0]
facts=dict(idle=result['foreign_processes_absent'] and not result['active_benchmark_units'],
           manager=b'255.4-1ubuntu8.18' in version,dropins_absent=empty,endpoint_absent=units[0],
           holder_absent=units[1],tls_absent=absent(s['authority']),stage_absent=absent(s['control']),
           outputs_absent=all(absent(p) for p in s['outputs']),memory=available>=2*1024**3,
           disk=reserve(s['evidence'],2*1024**3),runtime=reserve('/run',64*1024**2))
print(json.dumps(dict(role=s['role'],observed_unix=time.time(),checks=facts)))
"""


def inspect(role, spec, receipt):
    if probe(role,spec,receipt).get("imports") is not True:
        raise ValueError("guest service unavailable")
    idle=launch._verified(launch.ROOT.parent/"connected16k-armed-idle01-5c2b9f02/idle.py",
                          "61dad7d571677093518515de7b35abbf8fd35f2a84c4c057b33d96826bea66bf",8192)
    s={k:spec[k] for k in ("host","boot","role","unit","tls_unit","control","authority")}
    base=spec["control"].rsplit("/",1)[0]+"/evidence"
    s.update(evidence=base,outputs=[base+"/"+n+launch.RUN for n in ("runload-","systemload-")])
    script=HEADER.replace("SCOPE",repr(launch.encode(s))).encode()+idle+b"\n"+GUEST.encode()
    if len(script)>16384:
        raise ValueError("manager script size")
    command=transport.route(role)+["/usr/bin/timeout --kill-after=1s 12s /usr/bin/python3 -I -B -"]
    proc=subprocess.run(command,input=script,capture_output=True,timeout=25)
    if proc.returncode or proc.stderr or not 0<len(proc.stdout)<=2048:
        reasons=("other owner active","active benchmark units","unit query","guest identity","FileNotFoundError")
        lines=re.findall(rb'File "<stdin>", line ([0-9]+)',proc.stderr)
        kinds=re.findall(rb'(?m)^([a-zA-Z]+Error):',proc.stderr)
        return dict(error=next((r for r in reasons if r.encode() in proc.stderr),"unconfirmed manager state"),
                    exit=proc.returncode,kind=kinds[-1].decode() if kinds else None,
                    line=int(lines[-1]) if lines else None,stderr_bytes=len(proc.stderr))
    report=json.loads(proc.stdout)
    required={"idle","manager","dropins_absent","endpoint_absent","holder_absent","tls_absent",
              "stage_absent","outputs_absent","memory","disk","runtime"}
    if (report["role"]!=role or set(report["checks"])!=required
            or any(type(v) is not bool for v in report["checks"].values())):
        raise ValueError("manager report")
    return report


if __name__=="__main__":
    if sys.argv[1:]!=["--inspect"]:
        raise SystemExit("expected --inspect")
    _,_,_,roles=launch._administrative_inputs()
    receipts=launch._installed_services()
    stamp=datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    path=launch.ROOT/f"manager-{launch.RUN}-{stamp}.json"
    with path.open("xb") as stream:
        results=delta.paired(lambda role:inspect(role,roles[role],receipts[role]))
        stream.write(launch.encode(dict(run=launch.RUN,roles=results,traffic_started=False,
                                      native_admission=False,service_sha256=launch.SERVICE_SHA)))
    print(path.name,results)
    raise SystemExit(0 if all("checks" in v and all(v["checks"].values()) for v in results.values()) else 2)
