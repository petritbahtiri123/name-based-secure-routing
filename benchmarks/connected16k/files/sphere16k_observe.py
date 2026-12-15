"""Independent guest evidence observer. No systemd operations beyond show."""
from zipfile import ZipFile
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import tarfile
import time

RUN="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
ROOT=Path("/nonexistent/benchmark/guest")
CONTROL=ROOT/("controlload-"+RUN)
CAP=2097152


def check(ok):
    if not ok:
        raise ValueError("unconfirmed independent evidence")


def folder(path,expected):
    s=path.lstat()
    check(path.resolve(strict=True)==path and stat.S_ISDIR(s.st_mode)
          and [s.st_dev,s.st_ino]==expected and s.st_uid==s.st_gid==60002
          and stat.S_IMODE(s.st_mode)==0o700)


def read(path,cap):
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as f:
        st=os.fstat(f.fileno())
        check(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_uid==60002 and st.st_size<=cap)
        data=f.read(cap+1)
        check(len(data)==st.st_size and os.fstat(f.fileno()).st_mtime_ns==st.st_mtime_ns)
        return data


def snapshot(unit):
    fields="Id,LoadState,ActiveState,SubState,Job,InvocationID,MainPID,ControlPID"
    p=subprocess.run(["/usr/bin/systemctl","--system","show","--property="+fields,unit],
                     capture_output=True,timeout=2)
    values=dict(v.split("=",1) for v in p.stdout.decode("ascii").splitlines())
    check(not p.stderr and values["Id"]==unit and set(values)==set(fields.split(",")))
    return values


def observe(s):
    r=s["role"]
    base="nbsr-load-"+RUN+"-"+r
    units=(base+".service",base+"-tls-expiry.service")
    rows=[snapshot(u) for u in units]
    groups=[Path("/sys/fs/cgroup/system.slice")/u for u in units]
    mounts=sorted(line.split()[4] for line in Path("/proc/self/mountinfo").read_text().splitlines()
                  if line.split()[4] in ("/input","/vectors",str(ROOT/"repo")))
    jobs=[row["Job"] for row in rows if row["Job"] not in ("","0")]
    pids=[]
    for group,row in zip(groups,rows):
        members={int(row[k]) for k in ("MainPID","ControlPID")} - {0}
        if os.path.lexists(group):
            members.update(map(int,(group/"cgroup.procs").read_text().split()))
        pids.append(sorted(members))
    absent=all(x["LoadState"]=="not-found" and x["ActiveState"]=="inactive" for x in rows)
    result=dict(units=rows,cgroup_absent=not any(os.path.lexists(g) for g in groups),
                tls_runtime_absent=not os.path.lexists("/run/"+base+"-tls"),pending_jobs=jobs,
                endpoint_pids=pids[0],tls_pids=pids[1],mounts_restored=mounts==s["mounts"],
                units_absent=absent)
    if s.get("expected"):
        e=s["expected"]
        check(e["run"]==RUN and e["boot"]==s["boot"] and (e["unit"],e["tls_unit"])==units
              and e["cgroup"]=="/system.slice/"+units[0])
        pid=Path("/proc")/str(e["pid"])
        result.update(e,original_pid_absent=not os.path.lexists(pid),
                      lifecycle_deadline_ns=s["deadline"])
        if os.path.lexists(pid):
            result["observed_start_ticks"]=int((pid/"stat").read_bytes().rpartition(b") ")[2].split()[19])
    if s.get("stage"):
        folder(CONTROL,s["stage"]["directory"])
        check(sha256(read(CONTROL/"control.zip",CAP)).hexdigest()==s["stage"]["archive"])
        state=CONTROL/"entry-state"
        check(state.resolve(strict=True)==state and state.stat().st_uid==60002)
        result["receipts"]={n:json.loads(read(state/n,1024)) for n in
            ("load-entry.claim","traffic-release.claim","readback.claim","owner-final.json","owner-error.json","stop.claim",
             "unit-"+r+".json") if os.path.lexists(state/n)}
    result["observed_monotonic_ns"]=time.monotonic_ns()
    return result


def archive(s):
    r=s["role"]
    path=ROOT/"evidence"/("runload-"+RUN)
    folder(path,s["stage"]["owned"]["runload-"])
    root=path/r
    check(root.resolve(strict=True)==root and root.is_dir() and set(os.listdir(path))=={r})
    out=io.BytesIO()
    with tarfile.open(mode="w",fileobj=out,format=tarfile.USTAR_FORMAT) as z:
        for i,p in enumerate(root.rglob("*")):
            st=p.lstat()
            check(i<1000 and st.st_uid==60002 and p.resolve(strict=True)==p)
            check(stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode))
            if stat.S_ISDIR(st.st_mode):
                continue
            name=p.relative_to(root).as_posix()
            check(not name.endswith((".der",".key",".pem",".csr")) and st.st_size<=CAP)
            data=read(p,CAP)
            check(out.tell()+len(data)+512<=CAP)
            info=tarfile.TarInfo(name)
            info.size=len(data)
            info.mode=0o600
            z.addfile(info,io.BytesIO(data))
    check(0<out.tell()<=CAP)
    sys.stdout.buffer.write(out.getvalue())


def report_bytes(s):
    folder(CONTROL,s["stage"]["directory"])
    state=CONTROL/"entry-state"
    check(state.resolve(strict=True)==state and state.stat().st_uid==60002)
    data=read(state/"owner-report.json",CAP)
    check(sha256(data).hexdigest()==s["report_hash"])
    return data


def retire(s):
    row=observe(s)
    check(row["units_absent"] and row["cgroup_absent"] and row["tls_runtime_absent"]
          and row["mounts_restored"] and not row["pending_jobs"] and not row["endpoint_pids"]
          and not row["tls_pids"] and row.get("original_pid_absent",True))
    stage=s["stage"]
    folder(CONTROL,stage["directory"])
    raw=read(CONTROL/"control.zip",CAP)
    check(sha256(raw).hexdigest()==stage["archive"])
    with ZipFile(io.BytesIO(raw)) as z:
        names=set(z.namelist())
        check(set(os.listdir(CONTROL))==names|{"entry-state","authorization.json","control.zip"})
        for name in names:
            check(Path(name).name==name and read(CONTROL/name,CAP)==z.read(name))
    check(sha256(read(CONTROL/"authorization.json",16384)).hexdigest()==stage["authorization"])
    state=CONTROL/"entry-state"
    extra=set()
    if "owner-final.json" in row["receipts"]:
        check(row["receipts"]["owner-final.json"]["report_sha256"]==s["report_hash"])
        report_bytes(s)
        extra.add("owner-report.json")
    check(set(os.listdir(state))==set(row["receipts"])|extra)
    check(sha256(json.dumps(row["receipts"],sort_keys=True,separators=(",",":")).encode()).hexdigest()
          ==s["receipt_hash"])
    for name in set(row["receipts"])|extra:
        (state/name).unlink()
    state.rmdir()
    for name in names|{"authorization.json","control.zip"}:
        (CONTROL/name).unlink()
    CONTROL.rmdir()
    for prefix,identity in stage["owned"].items():
        check(prefix in ("runload-","systemload-"))
        path=ROOT/"evidence"/(prefix+RUN)
        folder(path,identity)
        if not os.listdir(path):
            path.rmdir()
    check(not os.path.lexists(CONTROL))
    return dict(role=s["role"],control_removed=True)


def main(s):
    check(s["role"] in ("source","destination") and socket.gethostname()==s["host"] and
          Path("/proc/sys/kernel/random/boot_id").read_text().strip()==s["boot"]
          and os.getuid()==os.getgid()==60002 and ROOT.resolve(strict=True)==ROOT)
    if s["op"]=="observe":
        print(json.dumps(observe(s)))
    elif s["op"]=="report":
        sys.stdout.buffer.write(report_bytes(s))
    elif s["op"]=="retire":
        print(json.dumps(retire(s)))
    elif s["op"]=="archive":
        archive(s)
    else:
        raise ValueError("unknown operation")


if __name__=="__main__":
    main(json.loads(sys.argv[1]))
