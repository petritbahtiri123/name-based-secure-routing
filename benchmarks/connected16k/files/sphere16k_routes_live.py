"""XDC-only fixed-role channels. No command input from the caller's shell."""
from concurrent.futures import ThreadPoolExecutor
import base64
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import select
import shlex
import subprocess
import time
import zlib

import launch_sphere16k_75 as launch
from finite16k_traffic import _action_digest
from holder_pipe_transport import HolderPipe
from sphere16k_provision import identity,stage_payload

ROLES=launch.ROLES


def require(condition,reason):
    if not condition:
        raise ValueError(reason)


def both(fn):
    with ThreadPoolExecutor(2) as pool:
        jobs={r:pool.submit(fn,r) for r in ROLES}
        return {r:j.result() for r,j in jobs.items()}


def compact(name,scope):
    source=(launch.ROOT/name).read_bytes()
    blob=base64.b64encode(zlib.compress(source,9)).decode()
    loader="import base64,zlib;exec(compile(zlib.decompress(base64.b64decode("+repr(blob)+")),"+repr(name)+",'exec'))"
    return [loader,launch.encode(scope).decode()]


def wait_line(proc,ending,cutoff,*,out=None):
    if out is None:
        out=bytearray()
    while len(out)<4096:
        require(b"password" not in out.lower(),"interactive credential prompt")
        if out.endswith(ending):
            return bytes(out)
        remain=cutoff-time.monotonic()
        if remain<=0 or not select.select([proc.stdout],[],[],remain)[0]:
            raise TimeoutError("administrative handshake")
        c=os.read(proc.stdout.fileno(),1)
        if not c:
            raise EOFError("administrative channel")
        out.extend(c)
    raise ValueError("oversize administrative response")


def admin_handshake(proc,ending,cutoff,role,stage):
    """On failure keep only fixed labels. Never wait for stderr or expose PTY bytes."""
    partial=bytearray()
    try:
        return wait_line(proc,ending,cutoff,out=partial)
    except (EOFError,TimeoutError) as exc:
        reason="unclassified"
        if stage=="login" and isinstance(exc,TimeoutError):
            reason="no-output" if not partial else "before-host-marker"
            if b"NBSR_HOST_OK\n" in partial.replace(b"\r",b""):
                reason="after-host-marker"
        partial.clear()
        try:
            fd=proc.stderr.fileno()
            os.set_blocking(fd,False)
            raw=os.read(fd,4096)
            if b"Connection timed out" in raw:
                reason="connect-timeout"
            elif b"Connection reset" in raw:
                reason="connection-reset"
            elif b"Host key verification failed" in raw:
                reason="host-key-rejected"
            elif b"Permission denied" in raw:
                reason="access-denied"
        except (OSError,ValueError):
            pass
        raise type(exc)(f"administrative channel {role} {stage} {reason}") from exc


def close_child(child):
    if child.poll() is None:
        child.terminate()
        try:
            child.wait(timeout=1)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait(timeout=2)
    for f in (child.stdin,child.stdout,child.stderr):
        if f and not f.closed:
            f.close()


class Routes:
    def __init__(self,routes,pins,package):
        self.routes,self.pins,self.package=routes,pins,package
        self.spec=package.check()[3]
        self.children=[]
        self.tls={}
        self.stages={}
        self.owned={}
        self.baseline={}
        self.endpoint={}

    def frame(self,r,cmd,tty="-T"):
        return self.routes.xdc_direct_transport._frame(r,self.routes.s,self.pins,tty,cmd)

    def spawn(self,argv):
        p=subprocess.Popen(argv,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,bufsize=0)
        self.children.append(p)
        return p

    def close(self):
        for p in reversed(self.children):
            close_child(p)

    def python(self,r,name,scope,seconds):
        py=self.spec[r]["actions"]["start_endpoint"]["program"][0]
        cmd=shlex.join(["/usr/bin/timeout","--kill-after=1s",str(seconds)+"s",py,"-IBc",*compact(name,scope)])
        return self.frame(r,cmd)

    def fetch(self,r,name,scope,data=b"",seconds=9):
        p=subprocess.run(self.python(r,name,scope,seconds),input=data,capture_output=True,timeout=seconds+3)
        if p.returncode or p.stderr or not 0<len(p.stdout)<=32768:
            reason=next((k for k in ("PermissionError","FileNotFoundError","TimeoutError","ValueError","ImportError",
                          "AssertionError","FileExistsError") if k.encode() in p.stderr),"unconfirmed")
            raise RuntimeError(f"{r} {name} {reason} exit={p.returncode} stderr_sha256={sha256(p.stderr).hexdigest()}")
        return json.loads(p.stdout)

    def scope(self,r):
        host,boot=launch.TARGETS[r]
        return dict(host=host,boot=boot,role=r)

    def verify(self,r):
        scope=self.scope(r)
        self.baseline[r]=row=self.fetch(r,"sphere16k_host.py",scope)
        require(row["role"]==r and all(row["checks"].values()),"guest baseline")
        raw=self.package.raw
        request=dict(scope,archive=sha256(raw).hexdigest(),key=self.package.public.hex(),
                     statement=self.package.release[2]["release_sha256"],signed=True)
        return self.fetch(r,"inventory_guest.py",request,raw)

    def clock(self,r):
        scope=dict(self.scope(r),run=launch.RUN)
        source="S="+repr(scope)+"\n"+(launch.ROOT/"clock_guest.py").read_text()
        cmd=shlex.join(["/usr/bin/timeout","--kill-after=1s","150s","/usr/bin/python3","-IBc",source])
        return self.spawn(self.frame(r,cmd))

    def root(self,r,cutoff,op,invocation=None):
        host,boot=launch.TARGETS[r]
        q=shlex.quote
        check=('test "$(/usr/bin/hostname)" = '+q(host)+' && test "$(/usr/bin/cat /proc/sys/kernel/random/boot_id)" = '+q(boot))
        cmd=check+' && test "$(/usr/bin/id -u)" = 60002 && test "$(/usr/bin/id -g)" = 60002 && echo NBSR_HOST_OK && exec /usr/bin/timeout --kill-after=2s 100s /usr/bin/sudo -i'
        proc=self.spawn(self.frame(r,cmd,"-tt"))
        prompt=("root@"+host.split(".")[0]+":~# ").encode()
        out=admin_handshake(proc,prompt,cutoff,r,"login")
        require(b"NBSR_HOST_OK\n" in out.replace(b"\r",b""),"wrong guest login")
        # Switch only this dedicated PTY. No terminal echo, shell history or shell after exec.
        digest=self.endpoint[r] if op=="start_endpoint" else _action_digest(self.spec[r]["actions"][op])
        unit=self.spec[r]["tls_unit" if op.endswith("tls") else "unit"]
        code="EXPECTED="+repr((unit,op,invocation,digest))+"\n"+ROOT_READER
        packed=base64.b64encode(zlib.compress(code.encode())).decode()
        loader="import base64,zlib;exec(zlib.decompress(base64.b64decode("+repr(packed)+")))"
        line=('unset HISTFILE; '+check+' && test "$(/usr/bin/id -u)" = 0 && /usr/bin/stty raw -echo && '
              'exec /usr/bin/python3 -IBc '+q(loader)+' || exit 1\n').encode()
        require(proc.stdin.write(line)==len(line),"short identity check")
        admin_handshake(proc,b"\x1eROOT_READY\n",cutoff,r,"identity")
        return proc

    def action(self,r,op,proc,argv=None,invocation=None):
        spec=self.spec[r]
        template=spec["actions"][op]
        require(launch.pin(template)==spec["action_template_sha256"][op],"changed static command")
        if op=="start_endpoint":
            require(argv is not None and argv[:len(template["systemd"])]==template["systemd"]
                    and argv[len(template["systemd"]): -4]==["--",*template["program"]]
                    and argv[-4::2]==["--pair-sha256","--xdc-public"]
                    and all(re.fullmatch("[0-9a-f]{64}",v) for v in argv[-3::2]),"endpoint command")
            require(self.endpoint[r]==_action_digest(argv),"unbound endpoint command")
        else:
            require(argv is None and op in ("start_tls","stop_tls","stop_endpoint"),"unknown command")
            argv=template
        unit=spec["tls_unit" if op.endswith("tls") else "unit"]
        raw=launch.encode(dict(argv=argv,unit=unit,op=op,invocation=invocation))+b"\n"
        require(len(raw)<=8192 and proc.stdin.write(raw)==len(raw),"short administrative command")
        if op=="start_endpoint":
            return proc
        out=wait_line(proc,b"\n",time.monotonic()+7)
        row=json.loads(out)
        require(row["unit"]==unit and row["op"]==op and proc.wait(timeout=2)==0,"administrative response")
        return row

    def start_tls(self,r,proc):
        row=self.action(r,"start_tls",proc)
        self.tls[r]=row
        scope=identity(r,self.package,sha256(self.pins.raw+r.encode()).hexdigest(),row["invocation"])
        child=self.spawn(self.python(r,"sphere16k_tls_guest.py",scope,19))
        return scope,child,HolderPipe(child.stdin,child.stdout)

    def install(self,r,payload):
        scope,data,argv=payload
        reply=self.fetch(r,"sphere16k_stage.py",scope,data,10)
        require(all(reply[k]==v for k,v in scope.items()) and reply["activated"] is False
                and len(reply["directory"])==2,"unconfirmed stage")
        self.stages[r]=reply
        self.endpoint[r]=_action_digest(argv)
        return reply


ROOT_READER="""import hashlib,json,os,re,subprocess,sys
if os.getuid()!=0:raise ValueError('identity')
print(chr(30)+'ROOT_READY',flush=True)
raw=sys.stdin.buffer.readline(8193)
if not raw.endswith(b'\\n') or len(raw)>8192:raise ValueError('frame')
p=json.loads(raw)
unit=p['unit']
op=p['op']
argv=p['argv']
digest=hashlib.sha256(bytes([0]).join(x.encode() for x in argv)).hexdigest()
if (unit,op,p['invocation'],digest)!=EXPECTED:raise ValueError('unapproved command')
if not re.fullmatch('nbsr-load-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-(source|destination)(-tls-expiry)?[.]service',unit):raise ValueError('unit')
def show():
    data=subprocess.check_output(['/usr/bin/systemctl','--system','show','--property=InvocationID,ActiveState,LoadState,MainPID,Job',unit],timeout=2)
    return dict(line.split('=',1) for line in data.decode().splitlines())
before=show()
if op in ('start_tls','start_endpoint'):
    if before['LoadState']!='not-found' or before['ActiveState']!='inactive' or before['Job'] or before['MainPID']!='0':raise ValueError('existing unit')
    if argv[0]!='/usr/bin/systemd-run' or ('--unit='+unit not in argv and '--unit='+unit[:-8] not in argv):raise ValueError('wrong unit')
    if op=='start_endpoint':os.execv(argv[0],argv)
elif op in ('stop_tls','stop_endpoint'):
    if not re.fullmatch('[0-9a-f]{32}',p['invocation']) or p['invocation']!=before['InvocationID']:raise ValueError('ownership')
    if argv!=['/usr/bin/systemctl','--system','stop',unit]:raise ValueError('stop command')
else:raise ValueError('operation')
subprocess.run(argv,stdin=subprocess.DEVNULL,timeout=6,check=True)
after=show()
if op=='start_tls' and (after['ActiveState']!='active' or not re.fullmatch('[0-9a-f]{32}',after['InvocationID'])):raise ValueError('no holder')
print(json.dumps(dict(op=op,unit=unit,invocation=after['InvocationID'])),flush=True)
"""
