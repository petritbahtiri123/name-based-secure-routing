"""Stage only the fixed 19-file delta as private data on the two assigned guests."""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from io import BytesIO
import json
import base64
import zlib
from pathlib import PurePosixPath
import subprocess
import sys
from zipfile import ZipFile

import launch_sphere16k_75 as launch
import sphere16k_transport as transport

BASE = launch.ROOT/f"sphere16k-route-{launch.RUN}-20261214T202836Z.json"
PIN = "6a216005d13216fa6b5e44346f9d48532ea40e1e22f96559a6cb440d17f860d0"
NAME = f"collector19-{launch.RUN}.zip"
EVIDENCE = launch.ROOT/f"transfer19-{launch.RUN}.json"


def delta():
    prior = json.loads(launch._verified(BASE,PIN,16384))
    roles = prior["roles"]
    names = roles["source"]["different_scripts"]
    if (prior["run"] != launch.RUN or prior["admin_sha256"] != "bebc43d920df620d642511560c82e8644354fb27dac650fa34557ab662b4c12d"
            or roles["source"] != roles["destination"] or len(names)!=19 or sorted(set(names))!=names):
        raise ValueError("original paired difference required")
    raw, inventory = launch._collector()
    out = BytesIO()
    with ZipFile(BytesIO(raw)) as original, ZipFile(out,"w") as target:
        for n in names:
            p = PurePosixPath(n)
            if p.parts[0]!="scripts" or ".." in p.parts or p.suffix!=".py" or str(p)!=n:
                raise ValueError("unexpected delta member")
            target.writestr(original.getinfo(n), original.read(n))
    if out.tell()>2097152:
        raise ValueError("stage extent")
    return roles["source"], out.getvalue(), {n:inventory[n] for n in names}


WRITE = r"""
import os,sys,json,hashlib,stat,socket,io,zipfile,pathlib
import base64,zlib
scope=json.loads(zlib.decompress(base64.b64decode(SCOPE)))
def require(value):
    if not value:
        raise ValueError('stage scope')
def verify(raw):
    require(hashlib.sha256(raw).hexdigest()==scope['digest'])
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        require(z.namelist()==sorted(scope['members']))
        for n in z.namelist():
            require(hashlib.sha256(z.read(n)).hexdigest()==scope['members'][n])
p=pathlib.Path(scope['parent'])
require(socket.gethostname()==scope['host'] and pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip()==scope['boot'])
require(os.getuid()==os.getgid()==60002 and p.resolve(strict=True)==p)
require(not os.path.lexists(scope['control']) and not os.path.lexists(scope['authority']))
fd=os.open(p,os.O_DIRECTORY|os.O_NOFOLLOW|os.O_RDONLY)
s=os.fstat(fd)
require(s.st_uid==60002 and not s.st_mode & 0o022)
name=scope['name']
require('/' not in name and name in ('collector19-'+scope['run']+'.zip','service-selected75-'+scope['run']+'.zip'))
if name.startswith('service-'):
    delta=p/('collector19-'+scope['run']+'.zip')
    r=scope['receipt']
    with os.fdopen(os.open(delta.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd),'rb') as prior:
        meta=os.fstat(prior.fileno())
        require(stat.S_ISREG(meta.st_mode) and (meta.st_dev,meta.st_ino,meta.st_uid,meta.st_gid,meta.st_nlink,stat.S_IMODE(meta.st_mode))==(r['device'],r['inode'],60002,60002,1,0o400))
        require(hashlib.sha256(prior.read(187849)).hexdigest()==r['digest'])
if scope['write']:
    raw=sys.stdin.buffer.read(scope['size']+1)
    require(len(raw)==scope['size'])
    verify(raw)
    v=os.fstatvfs(fd)
    require(v.f_bavail*v.f_frsize>=67108864+len(raw) and v.f_favail>=1025)
    with os.fdopen(os.open(name,os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_WRONLY,0o400,dir_fd=fd),'wb') as f:
        require(f.write(raw)==len(raw))
        f.flush()
        os.fsync(f.fileno())
    os.fsync(fd)
with os.fdopen(os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd),'rb') as f:
    st=os.fstat(f.fileno())
    require(stat.S_ISREG(st.st_mode) and (st.st_uid,st.st_gid,stat.S_IMODE(st.st_mode),st.st_nlink,st.st_size)==(60002,60002,0o400,1,scope['size']))
    verify(f.read(scope['size']+1))
os.close(fd)
print(json.dumps(dict(role=scope['role'],digest=scope['digest'],count=len(scope['members']),inode=st.st_ino,device=st.st_dev)))
"""


def transfer(role, spec, raw, members, write, *, service=False):
    import shlex
    host,boot = launch.TARGETS[role]
    if (spec["role"],spec["host"],spec["boot"],spec["run"])!=(role,host,boot,launch.RUN):
        raise ValueError("wrong transfer destination")
    parent = PurePosixPath(spec["control"]).parent
    if service:
        if sha256(raw).hexdigest()!=launch.SERVICE_SHA or len(members)!=34:
            raise ValueError("unverified service archive")
        name=f"service-selected75-{launch.RUN}.zip"
        receipt=launch._delta_receipts()[role]
    else:
        if len(members)!=19:
            raise ValueError("wrong delta inventory")
        name=NAME
        receipt=None
    scope = dict(host=host,boot=boot,parent=str(parent),role=role,name=name,write=write,
                 run=launch.RUN,receipt=receipt,
                 digest=sha256(raw).hexdigest(),members=members,size=len(raw),
                 control=spec["control"],authority=spec["authority"])
    script=WRITE.replace("SCOPE",repr(base64.b64encode(zlib.compress(launch.encode(scope)))))
    command=shlex.join(["/usr/bin/timeout","--kill-after=1s","10s","/usr/bin/python3","-I","-B","-c",script])
    argv=transport.route(role)+[command]
    if sum(len(s.encode())+1 for s in argv)>8192:
        raise ValueError("command extent")
    proc=subprocess.run(argv,input=raw if write else b"",capture_output=True,timeout=24)
    if proc.returncode or proc.stderr or not 0<len(proc.stdout)<=512:
        raise RuntimeError("unconfirmed transfer or readback")
    result=json.loads(proc.stdout)
    if (result["role"]!=role or result["digest"]!=scope["digest"] or result["count"]!=len(members)
            or any(type(result[k]) is not int or result[k]<=0 for k in ("inode","device"))):
        raise ValueError("receipt mismatch")
    return result


COMBINED = r"""
import sys,os,socket,json,pathlib,stat,hashlib,zipfile,io
P=pathlib.Path
s=json.loads(sys.stdin.buffer.read(16385))
def require(x):
    if not x:
        raise ValueError("combined source verification")
require(socket.gethostname()==s["host"] and P("/proc/sys/kernel/random/boot_id").read_text().strip()==s["boot"])
require(os.getuid()==os.getgid()==60002)
root=P(s["root"])
require(root.resolve(strict=True)==root and root.stat().st_uid==60002)
archive=root.parent/s["name"]
require(archive.resolve(strict=True)==archive)
with archive.open("rb") as stream:
    st=os.fstat(stream.fileno())
    require((st.st_dev,st.st_ino,st.st_uid,st.st_gid,stat.S_IMODE(st.st_mode),st.st_nlink)==(s["device"],s["inode"],60002,60002,0o400,1))
    raw=stream.read(2097153)
require(hashlib.sha256(raw).hexdigest()==s["digest"])
with zipfile.ZipFile(io.BytesIO(raw)) as z:
    names=z.namelist()
    require(len(names)==len(set(names))==19 and set(names)<=set(s["expected"]))
    anchor="scripts/performance/process_cancellation.py"
    require(anchor in s["expected"] and anchor not in names)
    for n,expected in s["expected"].items():
        if n in names:
            data=z.read(n)
        else:
            path=root/n
            require(path.resolve(strict=True)==path and path.is_file() and path.stat().st_size<=2097152)
            data=path.read_bytes()
        require(hashlib.sha256(data).hexdigest()==expected)
        compile(data,n,"exec",dont_inherit=True)
print(json.dumps({"role":s["role"],"count":len(s["expected"]),"delta":len(names),"sha256":s["digest"]}))
"""


def verify_combined(role,data,spec,record):
    if (record["verified"] is not True or record["run"]!=launch.RUN
            or record["written"]!=record["readback"]):
        raise ValueError("original transfer required")
    row=record["readback"][role]
    root=data["config"][role]["checkout"]
    _,expected=launch._collector()
    host,boot=launch.TARGETS[role]
    if (spec["host"],spec["boot"],spec["role"])!=(host,boot,role):
        raise ValueError("different guest")
    scope=launch.encode(dict(role=role,host=host,boot=boot,expected=expected,root=root,
                        name=NAME,device=row["device"],inode=row["inode"],digest=record["sha256"]))
    if len(scope)>16384:
        raise ValueError("inventory extent")
    import shlex
    argv=transport.route(role)+[shlex.join(["/usr/bin/timeout","--kill-after=1s","10s",
                                          "/usr/bin/python3","-I","-B","-c",COMBINED])]
    result=subprocess.run(argv,input=scope,capture_output=True,timeout=24)
    if result.returncode or result.stderr or len(result.stdout)>512:
        raise ValueError("unconfirmed combined inventory")
    receipt=json.loads(result.stdout)
    if receipt!=dict(role=role,count=123,delta=19,sha256=record["sha256"]):
        raise ValueError("combined receipt mismatch")
    return receipt


def paired(fn):
    with ThreadPoolExecutor(max_workers=2) as pool:
        jobs={r:pool.submit(fn,r) for r in launch.ROLES}
        out={}
        for r,job in jobs.items():
            try:
                out[r]=job.result()
            except Exception as exc:
                out[r]={"error":type(exc).__name__}
        return out


def main():
    expected,raw,members=delta()
    _,data,_,roles=launch._administrative_inputs()
    record=dict(run=launch.RUN,sha256=sha256(raw).hexdigest(),size=len(raw),name=NAME,
                traffic_started=False,native_admission=False,verified=False)
    with EVIDENCE.open("xb") as f:
        try:
            record["initial"]=paired(lambda r:transport.check(r,data,roles[r]))
            if any(row!=expected for row in record["initial"].values()):
                raise ValueError("changed original route or script inventory")
            for phase in ("written","readback"):
                record[phase]=paired(lambda r:transfer(r,roles[r],raw,members,phase=="written"))
            if (any("error" in row for row in record["written"].values())
                    or record["written"]!=record["readback"]):
                raise RuntimeError("pair not confirmed")
            record["verified"]=True
        finally:
            f.write(launch.encode(record))
    print(EVIDENCE.name,record["sha256"],record["verified"])


if __name__=="__main__":
    if sys.argv[1:]==["--verify-combined"]:
        record=json.loads(EVIDENCE.read_bytes())
        _,raw,_=delta()
        if record["sha256"]!=sha256(raw).hexdigest():
            raise ValueError("changed transfer pin")
        _,data,_,roles=launch._administrative_inputs()
        result=paired(lambda r:verify_combined(r,data,roles[r],record))
        print(json.dumps(result))
        raise SystemExit(2 if any("error" in v for v in result.values()) else 0)
    if sys.argv[1:]!=["--stage-once"]:
        raise SystemExit("expected --stage-once")
    main()
