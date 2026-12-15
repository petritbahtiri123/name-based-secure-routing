"""Read-only clock-channel diagnosis. Never starts TLS, issues permits or launches a benchmark."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess

from sphere16k_once import ROOT, RUN, TARGETS, route
from sphere16k_bundle import snapshot

PROBE = """
import time,concurrent.futures
links={}
procs={}
out={"diagnostic_only":True,"traffic_started":False,"samples":[],"status":"INCOMPLETE"}
ns=time.monotonic_ns
def start(role):
    host,boot=targets[role]
    src="S="+repr(dict(host=host,boot=boot,role=role,run=run))+"\\n"+guest
    cmd=shlex.join(["/usr/bin/timeout","--kill-after=1s","150s","/usr/bin/python3","-IBc",src])
    argv=xdc_direct_transport._frame(role,s,pins,"-T",cmd)
    p=procs[role]=subprocess.Popen(argv,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,bufsize=0)
    links[role]=HolderPipe(p.stdin,p.stdout)
def transport(role):
    import ipaddress,re
    proc=procs[role]
    host=next(x.split("=",1)[1] for x in proc.args if x.startswith("Hostname="))
    ip=str(ipaddress.ip_address(host))
    data=subprocess.run(["/usr/bin/ss","-Htinp","dst",ip,"dport","=","22"],capture_output=True,timeout=0.7)
    if data.returncode or data.stderr:return {"unavailable":True}
    lines=data.stdout.decode().splitlines()
    for j,line in enumerate(lines):
        if "pid="+str(proc.pid)+"," not in line:continue
        fields=line.split()
        counters=dict(rx_queue=int(fields[1]),tx_queue=int(fields[2]))
        if j+1<len(lines) and lines[j+1].startswith((" ","\t")):
            for part in lines[j+1].split():
                key,sep,value=part.partition(":")
                if key in ("bytes_sent","bytes_acked","bytes_received","bytes_retrans","unacked","rto","backoff","lastack","lastrcv","lastsnd","retrans") and re.fullmatch("[0-9/]+",value):
                    counters[key]=value
        return counters
    return {"unavailable":True}
def fresh_identity(role):
    host,boot=targets[role]
    code="import os,socket;from pathlib import Path;assert os.getuid()==os.getgid()==60002 and socket.gethostname()=="+repr(host)+" and Path('/proc/sys/kernel/random/boot_id').read_text().strip()=="+repr(boot)+";print('IDENTITY_OK')"
    cmd=shlex.join(["/usr/bin/timeout","--kill-after=1s","3s","/usr/bin/python3","-IBc",code])
    argv=xdc_direct_transport._frame(role,s,pins,"-T",cmd)
    begin=ns()-target
    try:
        p=subprocess.run(argv,input=b"",capture_output=True,timeout=8)
        return dict(start_ns=begin,end_ns=ns()-target,exit=p.returncode,
                    confirmed=p.returncode==0 and not p.stderr and p.stdout.strip()==b"IDENTITY_OK")
    except subprocess.TimeoutExpired:
        return dict(start_ns=begin,end_ns=ns()-target,confirmed=False)
def one(role):
    before=ns()
    try:
        b,a,g,raw,boot,utc,end=sample(links[role],i,not_before=target,cutoff=target+BRACKET_NS)
        return dict(index=i,dispatch=b-target,elapsed=a-b,guest_offset=g-target,guest_span=end-g,accepted=True)
    except TimeoutError:
        item=dict(index=i,dispatch=before-target,expired=ns()-target,accepted=False)
        item["socket_at_timeout"]=transport(role)
        check_identity=independent.submit(fresh_identity,role)
        # Only observe a late reply on this same stream. No new token or re-admission.
        try:
            row=_read(links[role],target+10*NS)
            if type(row) is list and len(row)==6 and all(type(x) is int for x in row) and row[0]==i:
                item.update(late_ns=ns()-target,guest_offset=row[1]-target,guest_span=row[5]-row[1])
        except (TimeoutError,EOFError,ValueError):
            pass
        item["socket_after_wait"]=transport(role)
        item["fresh_identity"]=check_identity.result()
        return item
with armed_binding.PublicPins() as pins:
    try:
        with concurrent.futures.ThreadPoolExecutor(2) as pool, concurrent.futures.ThreadPoolExecutor(2) as independent:
            list(pool.map(start,ROLES))
            t0=ns()+4*NS
            ready_pair(links,run=run,boots={r:targets[r][1] for r in ROLES},cutoff=t0)
            out["baseline"]={r:transport(r) for r in ROLES}
            if any(v.get("unavailable") for v in out["baseline"].values()):raise ValueError("missing socket")
            for i in range(128):
                target=t0+i*NS
                time.sleep(max(0,(target-ns())/NS))
                readings=dict(zip(ROLES,pool.map(one,ROLES)))
                out["samples"].append(readings)
                if not all(v["accepted"] for v in readings.values()):
                    out["status"]="DEADLINE_MISSED"
                    break
            else:
                out["status"]="NO_TIMEOUT_OBSERVED"
    except Exception as exc:
        out["error"]=type(exc).__name__
    finally:
        for p in procs.values():
            p.stdin.close()
        out["exit"]={}
        for role,p in procs.items():
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait(timeout=2)
            out["exit"][role]=p.returncode
            p.stdout.close()
            p.stderr.close()
out["pins_removed"]=pins.removed
print(json.dumps(out))
"""


def main():
    files=snapshot()
    controller=ROOT/"sphere16k-xdc-8048232619b6e74e.zip"
    import zipfile
    assert sha256(controller.read_bytes()).hexdigest()=="8048232619b6e74e52cc471e889a75a60e7f20462d0b0818e072c1d6f5d1cbff"
    with zipfile.ZipFile(controller) as z:
        def read(name):
            raw=files[name]
            if raw!=z.read(name):
                raise ValueError("different clock source")
            return raw.decode()
        code="\n".join([read("sphere16k_routes.py"),read("xdc-harmonized-20261212/holder_pipe_transport.py"),
                    read("xdc-harmonized-20261212/holder_clock_lane.py"),
                    "guest="+repr(read("clock_guest.py")),"targets="+repr(TARGETS),"run="+repr(RUN),PROBE])
    compile(code,"clock_diagnosis","exec")
    dest=ROOT/"clock-diagnosis-reachability-after-10.json"
    if dest.exists():
        raise FileExistsError(dest)
    argv=route("source")[:-1]+["controller.example.invalid","/usr/bin/timeout --kill-after=2s 158s /usr/bin/python3 -IB -"]
    p=subprocess.run(argv,input=code.encode(),capture_output=True,timeout=176)
    if p.returncode or p.stderr:
        raise RuntimeError((p.returncode,sha256(p.stderr).hexdigest()))
    result=json.loads(p.stdout)
    with dest.open("xb") as f:
        f.write(p.stdout)
    print({k:v for k,v in result.items() if k!="samples"},len(result["samples"]),result["samples"][-1:])

if __name__=="__main__":
    main()
