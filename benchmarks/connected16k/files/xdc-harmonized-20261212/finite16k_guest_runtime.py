"""Linux service context and durable one-shot claim; no execution entry point."""
import json
import os
from pathlib import Path, PurePosixPath
import re
import socket
import stat
import sys
import time

from finite16k_guest_gate import check_guest_entry


def read_cgroup(raw):
    if type(raw) is not bytes or not 0<len(raw)<=4096:
        raise ValueError("cgroup file extent")
    rows=raw.decode("ascii").splitlines()
    if len(rows)!=1 or not rows[0].startswith("0::/"):
        raise ValueError("expected unified cgroup")
    group=rows[0][3:]
    if ".." in PurePosixPath(group).parts or "//" in group:
        raise ValueError("invalid cgroup path")
    return group


def linux_facts():
    if sys.platform!="linux" or os.name!="posix":
        raise ValueError("Linux service required")
    with open("/proc/self/cgroup","rb") as f:
        group=read_cgroup(f.read(4097))
    with open("/proc/sys/kernel/random/boot_id","rb") as f:
        boot=f.read(38).decode("ascii").strip()
    if not re.fullmatch("[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}",boot):
        raise ValueError("invalid kernel boot")
    return dict(host=socket.gethostname(),boot=boot,uid=os.getuid(),gid=os.getgid(),
                cgroup=group,invocation=os.environ.get("INVOCATION_ID",""))


def _scope_dir(fd):
    d=os.fstat(fd)
    if not stat.S_ISDIR(d.st_mode) or (d.st_uid,d.st_gid,stat.S_IMODE(d.st_mode))!=(60002,60002,0o700):
        raise ValueError("original private entry directory required")


def claim_once(entry_fd,row,*,ready_ns,clock=time.monotonic_ns):
    _persist_once(entry_fd, "load-entry.claim", row, ready_ns, clock)


def consume_release(entry_fd, row, *, ready_ns, clock=time.monotonic_ns):
    """A second, independent burn before signing or consuming a traffic release."""
    _persist_once(entry_fd, "traffic-release.claim", row, ready_ns, clock)


def _persist_once(entry_fd, name, row, ready_ns, clock):
    _scope_dir(entry_fd)
    payload=json.dumps(row,sort_keys=True,separators=(",",":")).encode("ascii")
    if len(payload)>1024:
        raise ValueError("claim extent")
    if clock()>=ready_ns:
        raise TimeoutError("guest claim already late")
    fd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,
               0o600,dir_fd=entry_fd)
    with os.fdopen(fd,"wb") as f:
        if f.write(payload)!=len(payload):
            raise OSError("short durable claim")
        f.flush()
        os.fsync(f.fileno())
    os.fsync(entry_fd)
    # Preserve an existing claim after any uncertainty; never reopen launch.
    if clock()>=ready_ns:
        raise TimeoutError("guest claim persisted after cutoff")


def review_entry(entry_fd,expected_digest,argv):
    _scope_dir(entry_fd)
    with os.fdopen(os.open("entry-scope.json",os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,
                           dir_fd=entry_fd),"rb") as f:
        meta=os.fstat(f.fileno())
        if not stat.S_ISREG(meta.st_mode) or meta.st_uid!=60002 or meta.st_mode&0o022 or meta.st_nlink!=1:
            raise ValueError("pinned scope file metadata")
        raw=f.read(4097)
    facts=linux_facts()
    return check_guest_entry(raw,expected_digest,argv=argv,facts=facts,now_ns=time.monotonic_ns(),
        claim=lambda row:claim_once(entry_fd,row,ready_ns=row["readiness_ns"]))
