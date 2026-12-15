"""Read the exact no-load holder from the guest; no start, stop, or traffic."""
import json
import os
import re
import socket
import stat
import subprocess
import sys
import time
from pathlib import Path

ZONE = ".example.invalid"
HOSTS = {"source":"client"+ZONE, "destination":"server"+ZONE}
LIFETIME = 75_000_000_000
BOOT_ID = Path("/proc/sys/kernel/random/boot_id")
FIELDS = ("Id","LoadState","ActiveState","SubState","RuntimeDirectory","ControlGroup",
          "RuntimeMaxUSec","MainPID","ControlPID","Job","InvocationID",
          "ActiveEnterTimestampMonotonic")


def manager(unit):
    q = subprocess.run(("/usr/bin/systemctl","--system","show","--property="+",".join(FIELDS),unit),
                       stdin=subprocess.DEVNULL,capture_output=True,timeout=2,check=True)
    if q.stderr or not 0 < len(q.stdout) <= 4096:
        raise ValueError("incomplete manager read")
    rows = [line.split("=",1) for line in q.stdout.decode("ascii").splitlines()]
    record = dict(rows)
    if len(rows) != len(FIELDS) or set(record) != set(FIELDS):
        raise ValueError("manager fields")
    return record


def holder_scope(run, role, boot, invocation, scope):
    if (role not in HOSTS or scope != (HOSTS[role],60002,60002,boot)
            or not re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}",boot)
            or any(not re.fullmatch(r"[0-9a-f]{32}",v) or v=="0"*32 for v in (run,invocation))):
        raise ValueError("observer identity or scope")
    runtime = "nbsr-noload-"+run+"-"+role+"-tls"
    unit = runtime+"-expiry.service"
    return unit,Path("/run")/runtime


def collect(run, role, boot, invocation, *, scope, manager, directory, clock):
    unit,path = holder_scope(run,role,boot,invocation,scope)
    runtime=path.name
    first = manager(unit)
    required = dict(Id=unit,LoadState="loaded",ActiveState="active",SubState="running",
                    RuntimeDirectory=runtime,ControlGroup="/system.slice/"+unit,
                    RuntimeMaxUSec="1min 15s",ControlPID="0",InvocationID=invocation)
    if (any(first.get(k)!=v for k,v in required.items()) or first.get("Job") not in ("","0")
            or any(not re.fullmatch("[1-9][0-9]{0,19}",first.get(k,""))
                   for k in ("MainPID","ActiveEnterTimestampMonotonic"))):
        raise ValueError("holder manager state")

    def read_directory():
        d = directory(path)
        if not stat.S_ISDIR(d.st_mode) or (d.st_uid,d.st_gid,stat.S_IMODE(d.st_mode))!=(60002,60002,0o700):
            raise ValueError("holder directory owner/mode")
        return d.st_dev,d.st_ino

    identity = read_directory()
    if manager(unit) != first or read_directory() != identity:
        raise ValueError("holder changed during observation")
    origin = int(first["ActiveEnterTimestampMonotonic"])*1000
    seen = clock()
    if not origin <= seen < origin+LIFETIME:
        raise ValueError("holder lifetime")
    return dict(run=run,role=role,boot=boot,unit=unit,invocation=invocation,
                directory=identity,pid=int(first["MainPID"]),origin_ns=origin,runtime_ns=LIFETIME,observed_ns=seen)


def absent(run, role, boot, invocation, pid, *, scope, manager, directory, clock):
    unit,path = holder_scope(run,role,boot,invocation,scope)
    if not re.fullmatch(r"[1-9][0-9]{0,9}",pid):
        raise ValueError("missing original holder PID")
    expected={"Id":unit,"MainPID":"0","ControlPID":"0","ControlGroup":""}
    paths=(path,Path("/sys/fs/cgroup/system.slice")/unit,Path("/proc")/pid)
    for _ in range(2):
        row=manager(unit)
        if (any(row.get(k)!=v for k,v in expected.items()) or row.get("Job") not in ("","0")
                or row.get("ActiveState") not in ("inactive","failed")):
            raise ValueError("holder still managed")
        for candidate in paths:
            try:
                directory(candidate)
            except FileNotFoundError:
                continue
            raise ValueError("holder residue or reused PID")
    return dict(run=run,role=role,boot=boot,invocation=invocation,unit=unit,
                pid=int(pid),absent=True,observed_ns=clock())


if __name__ == "__main__":
    args=sys.argv[1:]
    action=absent if len(args)==5 else collect
    result=action(*args,
                  scope=(socket.gethostname(),os.getuid(),os.getgid(),BOOT_ID.read_text().strip()),
                  manager=manager,directory=Path.lstat,clock=time.monotonic_ns)
    print(json.dumps(result,separators=(",",":")))
