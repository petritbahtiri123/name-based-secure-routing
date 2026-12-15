"""Inspect the exact two guest module resolutions without starting endpoints."""
import base64
from hashlib import sha256
import json
import shlex
import subprocess
import sys
import zlib

import sphere16k_delta as delta
from sphere16k_delta import launch, transport

RECEIPT = "4f6cc2162597225a9f12e9e6f65e3a3791e97ef76954d112f6994b3976af3314"
SOURCE = "f46b028dd06d1c304f91b362193594e584854432d3a99ba2f50ba59ab70a1b14"

GUEST = """
import socket,sys
s=json.loads(sys.stdin.buffer.read(16385))
if (socket.gethostname()!=s['host'] or Path('/proc/sys/kernel/random/boot_id').read_text().strip()!=s['boot']
        or os.getuid()!=60002 or os.getgid()!=60002):
    raise ValueError('wrong VM')
checkout=Path(s['checkout'])
with selected_sources(checkout,checkout.parent,s['expected'],s['receipt'],s['role']) as root:
    check_import(root,checkout,s['python'],s['argv'],s['role'])
print(json.dumps(dict(role=s['role'],inventory=INVENTORY,archive=DELTA,removed=True)))
"""


def inspect(role,data,roles,receipts,expected):
    code=launch._verified(launch.ROOT/"xdc-harmonized-20261212/finite16k_selection.py",SOURCE,8192)
    script=code+b"\n"+GUEST.encode()
    setup="import zlib,base64;exec(compile(zlib.decompress(base64.b64decode("+repr(base64.b64encode(zlib.compress(script)))+")),'selection','exec'))"
    args=transport.route(role)+[shlex.join(["/usr/bin/timeout","--kill-after=1s","12s","/usr/bin/python3","-I","-B","-c",setup])]
    spec=roles[role]
    config=data["config"][role]
    raw=launch.encode(dict(role=role,host=spec["host"],boot=spec["boot"],checkout=config["checkout"],
            python=spec["actions"]["start_endpoint"]["program"][0],argv=data[role]["argv"],
            receipt=receipts[role],expected=expected))
    if len(raw)>16384 or sum(len(v.encode())+1 for v in args)>8192:
        raise ValueError("inspection extent")
    proc=subprocess.run(args,input=raw,capture_output=True,timeout=26)
    if proc.returncode or proc.stderr or not 0<len(proc.stdout)<=512:
        reasons=("unsafe source metadata","different transferred archive","endpoint import failed",
                 "unexpected endpoint profile","wrong VM","unbound source inventory")
        return dict(error=next((m for m in reasons if m.encode() in proc.stderr),"unconfirmed inspection"),
                    status=proc.returncode)
    result=json.loads(proc.stdout)
    if result!=dict(role=role,inventory=launch.pin(expected),archive=receipts[role]["digest"],removed=True):
        raise ValueError("source receipt mismatch")
    return result


if __name__=="__main__":
    if sys.argv[1:]!=["--inspect"]:
        raise SystemExit("expected --inspect")
    _,data,_,roles=launch._administrative_inputs()
    _,expected=launch._collector()
    record=json.loads(launch._verified(delta.EVIDENCE,RECEIPT,16384))
    if record["verified"] is not True or record["readback"]!=record["written"]:
        raise ValueError("unverified transfer")
    import datetime
    stamp=datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    path=launch.ROOT/f"selection19-{launch.RUN}-{stamp}.json"
    with path.open("xb") as f:
        reports=delta.paired(lambda r:inspect(r,data,roles,record["readback"],expected))
        f.write(launch.encode(dict(run=launch.RUN,source=SOURCE,reports=reports,traffic_started=False)))
    print(path.name,reports)
    raise SystemExit(2 if any("error" in v for v in reports.values()) else 0)
