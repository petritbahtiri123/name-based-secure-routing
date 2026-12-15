"""Preserve the second trial's exact public guest trees without occupying the live output paths."""
from sphere16k_once import ATTEMPT,route,ROLES,RUN,TARGETS,sha256,encode,json,subprocess
from sphere16k_attempt import second_path
from concurrent.futures import ThreadPoolExecutor
import tarfile,shlex

GUEST="""
import sys,ctypes,os,socket,json,stat
from pathlib import Path
from hashlib import sha256

def check(ok):
    if not ok:
        raise ValueError("guest archive ownership mismatch")

s=json.load(sys.stdin)
run,r=s["run"],s["role"]
check(run=="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" and r in ("source","destination"))
check(os.getuid()==os.getgid()==60002 and socket.gethostname()==s["host"]
      and Path("/proc/sys/kernel/random/boot_id").read_text().strip()==s["boot"])
base=Path("/nonexistent/benchmark/guest")
e=base/"evidence"
check(e.resolve(strict=True)==e and e.stat().st_uid==60002)
src=e/("runload-"+run)
dst=e/(src.name+"-attempt02")
check(not os.path.lexists(base/("controlload-"+run)) and not os.path.lexists(e/("systemload-"+run)))
check(not os.path.lexists("/run/nbsr-load-"+run+"-"+r+"-tls"))
def verify(path):
    d=path.lstat()
    check(path.resolve(strict=True)==path and stat.S_ISDIR(d.st_mode)
          and [d.st_dev,d.st_ino]==s["dir"] and d.st_uid==d.st_gid==60002)
    seen={}
    for p in path.rglob("*"):
        m=p.lstat()
        check(p.resolve(strict=True)==p and m.st_uid==60002)
        if stat.S_ISDIR(m.st_mode):
            check(p.relative_to(path).as_posix() in (r,r+"/peer"))
            continue
        name=p.relative_to(path/r).as_posix()
        check(stat.S_ISREG(m.st_mode) and m.st_nlink==1 and name in s["files"] and m.st_size<=2097152)
        seen[name]=sha256(p.read_bytes()).hexdigest()
    check(seen==s["files"])
verify(src)
check(not os.path.lexists(dst))
fd=os.open(e,os.O_DIRECTORY|os.O_RDONLY|os.O_NOFOLLOW)
try:
    rename=ctypes.CDLL(None,use_errno=True).renameat2
    check(rename(fd,os.fsencode(src.name),fd,os.fsencode(dst.name),1)==0)
    os.fsync(fd)
finally:
    os.close(fd)
verify(dst)
check(not os.path.lexists(src))
print(json.dumps(dict(role=r,files=len(s["files"]),retained=dst.name,fresh=True)))
"""


def direct(r,scope):
    from sphere16k_bundle import snapshot
    import base64,zlib
    setup=snapshot()["sphere16k_routes.py"].decode()
    request=base64.b64encode(zlib.compress(encode(scope))).decode()
    code=setup+"\nimport base64,zlib\nrole="+repr(r)+"\nhelper="+repr(GUEST)+"\nraw="+repr(request)+"""
with armed_binding.PublicPins() as pins:
    cmd=shlex.join(['/usr/bin/timeout','--kill-after=1s','10s','/usr/bin/python3','-IBc',helper])
    argv=xdc_direct_transport._frame(role,s,pins,'-T',cmd)
    p=subprocess.run(argv,input=zlib.decompress(base64.b64decode(raw)),capture_output=True,timeout=16)
    if p.returncode or p.stderr:
        raise ValueError((role,p.returncode,p.stderr[-210:]))
    sys.stdout.buffer.write(p.stdout)
"""
    return subprocess.run(route(r)[:-1]+["controller.example.invalid","/usr/bin/timeout --kill-after=1s 21s /usr/bin/python3 -IB -"],
                          input=code.encode(),capture_output=True,timeout=30)


def preserve(r):
    local=second_path(ATTEMPT)
    d=local/"xdc"
    stage=json.loads((d/"deployment.json").read_bytes())[r]
    obs=json.loads((d/"observation.json").read_bytes())[r]
    if not (obs["units_absent"] and obs["control_removed"] and obs["original_pid_absent"]):
        raise ValueError("incomplete settlement")
    with tarfile.open(d/(r+".tar")) as z:
        files={x.name:sha256(z.extractfile(x).read()).hexdigest() for x in z if x.isfile()}
    host,boot=TARGETS[r]
    scope=dict(role=r,run=RUN,host=host,boot=boot,dir=stage["owned"]["runload-"],files=files)
    p=direct(r,scope)
    if p.returncode or p.stderr:
        raise ValueError((r,p.returncode,p.stderr[-210:]))
    result=json.loads(p.stdout)
    if result!=dict(role=r,files=len(files),retained="runload-"+RUN+"-attempt02",fresh=True):
        raise ValueError("unconfirmed archive")
    with (local/(r+"-archive.json")).open("xb") as f:
        f.write(encode(result))
    return result


if __name__=="__main__":
    with ThreadPoolExecutor(2) as pool:
        print(list(pool.map(preserve,ROLES)))
