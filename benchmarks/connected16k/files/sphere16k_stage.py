"""Install a single signed control archive on its assigned unprivileged guest."""
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import re
import socket
import stat
import sys
from zipfile import ZipFile,ZIP_STORED

RUN="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
ROOT=Path("/nonexistent/benchmark/guest")
CONTROL="controlload-"+RUN


def check(ok):
    if not ok:
        raise ValueError("invalid guest installation scope")


def unpack(raw,auth,scope):
    check(0<len(raw)<=2097152 and sha256(raw).hexdigest()==scope["archive"])
    check(0<len(auth)<=16384 and sha256(auth).hexdigest()==scope["authorization"])
    role=scope["role"]
    check(role in ("source","destination"))
    with ZipFile(BytesIO(raw)) as z:
        names=z.namelist()
        check(1<=len(names)<=64 and len(set(names))==len(names))
        check(all(re.fullmatch("[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,126}",x.filename)
                  and x.compress_type==ZIP_STORED and x.external_attr>>16==0o100600
                  and 0<x.file_size<=2097152 for x in z.infolist()))
        data={n:z.read(n) for n in names}
    inventory=json.loads(data["runtime-files.json"])
    check(set(data)==set(inventory)|{"runtime-release.json","runtime-files.json","pair.json",
                                      "stage.json","collector.zip"})
    check(all(sha256(data[n]).hexdigest()==v for n,v in inventory.items()))
    signed=json.loads(auth)["statement"]
    pair=json.loads(data["pair.json"])
    stage=json.loads(data["stage.json"])
    check(signed["run"]==pair["run"]==stage["run"]==RUN and stage["role"]==role)
    check(signed["stages"][role]==scope["archive"] and
          signed["pair_sha256"]==stage["pair_sha256"]==sha256(data["pair.json"]).hexdigest())
    check(pair["roles"][role]["scope"]["boot"]==scope["boot"] and
          pair["roles"][role]["scope"]["host"]==scope["host"])
    check(sha256(data["collector.zip"]).hexdigest()==pair["collector_sha256"])
    check(not set(data)&{"control.zip","authorization.json","entry-state"})
    return dict(data,**{"control.zip":raw,"authorization.json":auth})


def write_stage(parent,files):
    os.mkdir(CONTROL,0o700,dir_fd=parent)
    os.fsync(parent)
    fd=os.open(CONTROL,os.O_DIRECTORY|os.O_NOFOLLOW|os.O_RDONLY,dir_fd=parent)
    try:
        s=os.fstat(fd)
        check((s.st_uid,s.st_gid,stat.S_IMODE(s.st_mode))==(60002,60002,0o700))
        for n,raw in files.items():
            check(Path(n).name==n and n not in (".",".."))
            flags=os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW|os.O_CLOEXEC
            with os.fdopen(os.open(n,flags,0o600,dir_fd=fd),"wb") as f:
                check(f.write(raw)==len(raw))
                f.flush()
                os.fsync(f.fileno())
        os.mkdir("entry-state",0o700,dir_fd=fd)
        os.fsync(fd)
        check(set(os.listdir(fd))==set(files)|{"entry-state"})
        for n,raw in files.items():
            with os.fdopen(os.open(n,os.O_NOFOLLOW|os.O_RDONLY|os.O_NONBLOCK,dir_fd=fd),"rb") as f:
                m=os.fstat(f.fileno())
                check(stat.S_ISREG(m.st_mode) and (m.st_uid,m.st_gid,m.st_nlink,
                      stat.S_IMODE(m.st_mode))==(60002,60002,1,0o600) and f.read(len(raw)+1)==raw)
        return [s.st_dev,s.st_ino]
    finally:
        os.close(fd)


def install(scope):
    check(os.getuid()==os.getgid()==os.geteuid()==os.getegid()==60002)
    check(socket.gethostname()==scope["host"] and
          Path("/proc/sys/kernel/random/boot_id").read_text().strip()==scope["boot"])
    check(ROOT.resolve(strict=True)==ROOT and 0<scope["size"]<=2097152)
    raw=sys.stdin.buffer.read(scope["size"])
    auth=sys.stdin.buffer.read(16385)
    files=unpack(raw,auth,scope)
    os.umask(0o077)
    parent=os.open(ROOT,os.O_DIRECTORY|os.O_RDONLY|os.O_NOFOLLOW)
    try:
        st=os.fstat(parent)
        check(st.st_uid==60002 and not st.st_mode&0o022)
        identity=write_stage(parent,files)
    finally:
        os.close(parent)
    sys.path.insert(0,str(ROOT/CONTROL))
    import finite16k_entry as entry
    check(Path(entry.__file__)==ROOT/CONTROL/"finite16k_entry.py")
    with entry.ExitStack() as stack:
        fd=entry._directory(stack,ROOT/CONTROL)
        release=entry._release(fd,bytes.fromhex(scope["site"]))
        pair=entry._json(fd,"pair.json")
        entry.validate_scope(pair,entry.pin(pair),release)
        envelope=entry._json(fd,"authorization.json")
        signed=envelope["statement"]
        entry.verify_actions(pair,release[3],signed["stages"],signed["site_authorized_action_hashes"],
                             bytes.fromhex(signed["xdc_public"]),release[2],envelope)
        entry.GuestDeadline(pair["roles"][scope["role"]]).check("readiness")
    evidence=ROOT/"evidence"
    check(evidence.resolve(strict=True)==evidence and evidence.stat().st_uid==60002)
    owned={}
    for prefix in ("runload-","systemload-"):
        path=evidence/(prefix+RUN)
        path.mkdir(mode=0o700)
        st=path.lstat()
        check(stat.S_ISDIR(st.st_mode) and st.st_uid==st.st_gid==60002 and stat.S_IMODE(st.st_mode)==0o700)
        owned[prefix]=[st.st_dev,st.st_ino]
    print(json.dumps(dict(scope,directory=identity,files=len(files),activated=False,owned=owned)))


if __name__=="__main__":
    install(json.loads(sys.argv[1]))
