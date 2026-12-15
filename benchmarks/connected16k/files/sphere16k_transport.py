"""Read-only first phase of the fixed SPHERE transport. No service start or retries."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
import json
import zlib
import base64
from io import BytesIO
from zipfile import ZipFile
import subprocess
import sys

import launch_sphere16k_75 as launch

SSH = Path("C:/Windows/System32/OpenSSH/ssh.exe")
STAGE = launch.ROOT.parent/"connected16k-xdc-thin-offline-c71f4e90/stage/candidate"
HOSTS = launch.ROOT.parent/"connected16k-prestage01-92818d2c/stage/candidate/known_hosts"
ALIASES = {"source":"source.example.invalid","destination":"destination.example.invalid"}
GUEST = r"""
import hashlib,json,os,pathlib,socket,stat,subprocess
import zlib,base64
s=json.loads(zlib.decompress(base64.b64decode(SCOPE)))
P=pathlib.Path
identity=(socket.gethostname()==s['host'] and P('/proc/sys/kernel/random/boot_id').read_text().strip()==s['boot']
          and os.getuid()==os.getgid()==60002)
checks=dict(identity=identity)
if identity:
    b=P(s['binary'])
    checks['program_present']=b.is_file()
    checks['program_verified']=False
    if b.is_file() and b.resolve()==b:
        meta=b.stat()
        if (meta.st_uid,stat.S_IMODE(meta.st_mode),meta.st_size)==(60002,0o500,s['size']):
            checks['program_verified']=hashlib.sha256(b.read_bytes()).hexdigest()==s['sha']
    root=P(s['checkout'])
    checks['checkout_present']=root.is_dir()
    checks['checkout_commit']=False
    checks['checkout_clean']=False
    if root.is_dir() and root.resolve()==root and root.stat().st_uid==60002:
        def git(*args):
            return subprocess.run(['/usr/bin/git','--no-optional-locks','-c','core.fsmonitor=false',
                                   '-c','core.untrackedCache=false',*args],cwd=root,timeout=3,
                                   env=dict(PATH='/usr/bin:/bin',GIT_NO_LAZY_FETCH='1',GIT_ALLOW_PROTOCOL=''),
                                   stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
        head=git('rev-parse','--show-toplevel','HEAD')
        checks['checkout_commit']=head.returncode==0 and head.stdout.splitlines()==[bytes(root),s['commit'].encode()]
        if checks['checkout_commit']:
            status=git('status','--porcelain','--untracked-files=normal','--ignore-submodules=none')
            checks['checkout_clean']=status.returncode==0 and not status.stdout
    checks["scripts_verified"]=False
    checks["endpoint_verified"]=False
    checks["venv_present"]=os.access(s["python"],os.X_OK)
    checks["cgroup_v2"]=P("/sys/fs/cgroup/cgroup.controllers").is_file()
    checks["systemd_version"]=False
    version=subprocess.run(["/usr/bin/systemctl","--version"],stdout=subprocess.PIPE,
                           stdin=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=1)
    if version.returncode==0:
        checks["systemd_version"]=b"255.4-1ubuntu8.18" in version.stdout.splitlines()[0]
    if checks['checkout_clean']:
        missing=[]
        for i,(name,digest) in enumerate(sorted(s["scripts"].items())):
            path=root/name
            if (not path.is_file() or path.resolve()!=path or path.stat().st_size>2097152
                    or hashlib.sha256(path.read_bytes()).hexdigest()!=digest):
                missing.append(i)
            elif name=="scripts/performance/linux_native_finite_endpoint.py":
                checks["endpoint_verified"]=True
        checks["scripts_verified"]=not missing
        checks["mismatch_indices"]=missing
    checks['control_absent']=not os.path.lexists(s['control'])
    checks['tls_absent']=not os.path.lexists(s['authority'])
print(json.dumps(checks,sort_keys=True))
"""


def route(role):
    launch._verified(SSH,"66d3f42e4e82343157effb8c5116c1591f6fb3fa73aa3b2aa1090703fbb9e7b5",8388608)
    config = STAGE/"strict-config"
    launch._verified(config,"c911b690b61412513e12baa381b05ca8325084e0a711d13d7500d55bd0e0f4ee",16384)
    launch._verified(HOSTS,"00120effe96c60c8b4640819f151b8f269eb697124881c5db7429877597f5ae1",65536)
    return [str(SSH),"-F",str(config),"-T","-o","BatchMode=yes","-o","StrictHostKeyChecking=yes",
            "-o","UpdateHostKeys=no","-o","ForwardAgent=no","-o","ClearAllForwardings=yes",
            "-o","ConnectTimeout=5","-o","ConnectionAttempts=1",ALIASES[role]]


def check(role, data, spec):
    cfg = data["config"][role]
    if spec["alias"] != ALIASES[role] or (spec["host"],spec["boot"]) != launch.TARGETS[role]:
        raise ValueError("wrong SPHERE route")
    binary = spec["binary"]
    scope = dict(host=spec["host"],boot=spec["boot"],checkout=cfg["checkout"],
                 commit=data["config"]["source_sha"],control=spec["control"],authority=spec["authority"],
                 binary=cfg["binaries"]+"/"+binary["name"],size=binary["bytes"],sha=binary["sha256"])
    with ZipFile(BytesIO(launch._role_payload(role,spec,data["config"]))) as z:
        meta = json.loads(z.read("payload.json"))
    names = sorted(meta["reference_scripts"])
    scope.update(scripts=meta["reference_scripts"],python=spec["actions"]["start_endpoint"]["program"][0])
    script = GUEST.replace("SCOPE",repr(base64.b64encode(zlib.compress(launch.encode(scope))))).encode("ascii")
    if len(script)>16384:
        raise ValueError("inspection script exceeds bound")
    argv = route(role)+["/usr/bin/timeout --kill-after=1s 9s /usr/bin/python3 -I -B -"]
    try:
        proc = subprocess.run(argv,input=script,capture_output=True,timeout=24)
    except subprocess.TimeoutExpired:
        return dict(status="TIMEOUT")
    if proc.returncode or proc.stderr or not 0 < len(proc.stdout) <= 1024:
        reason = "SSH_OR_REMOTE_FAILURE"
        for marker in (b"Permission denied",b"Connection timed out",b"Host key verification failed",
                       b"Connection refused",b"Could not resolve hostname",b"Connection closed"):
            if marker in proc.stderr:
                reason = marker.decode()
                break
        return dict(status=reason,exit=proc.returncode)
    return validate_report(proc.stdout,names)


def validate_report(raw,names):
    def unique(pairs):
        if len(dict(pairs)) != len(pairs):
            raise ValueError("duplicate guest field")
        return dict(pairs)
    checks = json.loads(raw,object_pairs_hook=unique)
    if type(checks) is not dict:
        raise ValueError("invalid guest report")
    required = {"identity","program_present","program_verified","checkout_present","checkout_commit",
                "checkout_clean","control_absent","tls_absent","scripts_verified","endpoint_verified",
                "venv_present","cgroup_v2","systemd_version"}
    if checks=={"identity":False} and checks["identity"] is False:
        return dict(status="IDENTITY_MISMATCH")
    mismatch = checks.pop("mismatch_indices",None)
    if checks.get("checkout_clean") is True:
        if (type(mismatch) is not list or any(type(i) is not int or not 0<=i<len(names) for i in mismatch)
                or mismatch != sorted(set(mismatch)) or checks["scripts_verified"] is not (not mismatch)):
            raise ValueError("invalid script mismatch report")
    elif mismatch is not None or checks.get("scripts_verified") is not False:
        raise ValueError("unverified checkout")
    if set(checks)!=required or any(type(v) is not bool for v in checks.values()):
        raise ValueError("invalid guest report")
    return dict(status="OBSERVED" if all(checks.values()) else "BLOCKED",checks=checks,
                different_scripts=[names[i] for i in mismatch or []])


if __name__=="__main__":
    if sys.argv[1:] != ["--inspect-pair"]:
        raise SystemExit("expected --inspect-pair")
    _,data,_,roles = launch._administrative_inputs()
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    path = launch.ROOT/f"sphere16k-route-{launch.RUN}-{stamp}.json"
    with path.open("xb") as out:
        with ThreadPoolExecutor(max_workers=2) as pool:
            tasks = {r:pool.submit(check,r,data,roles[r]) for r in launch.ROLES}
            reports = {}
            for r,f in tasks.items():
                try:
                    reports[r] = f.result()
                except Exception as exc:
                    reports[r] = dict(status=type(exc).__name__)
        record = dict(run=launch.RUN, observed_utc=stamp,roles=reports,traffic_started=False,
                      admin_sha256=launch.ADMIN_SHA,profile=launch.EXPERIMENTAL,native_admission=False)
        out.write(launch.encode(record))
    print(path.name,json.dumps(record))
    raise SystemExit(0 if all(v["status"]=="OBSERVED" for v in reports.values()) else 2)
