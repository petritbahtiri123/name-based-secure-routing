"""XDC TLS signing and stage binding for the original observed pair."""
import base64
from hashlib import sha256
import json
from pathlib import Path
import secrets
import time
from launch_sphere16k_75 import RUN, TARGETS, ROLES, ROOT, NS, encode
from holder_initial_clock import xdc_utc_window
from holder_noload_issuer import issuer
from finite16k_observed_lease import prepare
from sphere16k_controller import NativePair


def identity(role,package,route,invocation):
    host,boot=TARGETS[role]
    return dict(run=RUN,role=role,host=host,boot=boot,unit=package.release[3][role]["tls_unit"],
                invocation=invocation,challenge=secrets.token_hex(32),route_pin=route)


def provision(session,authority,package,receipts,scopes,channels,fd,signer):
    """Keep role private keys on the guests and the CA signing key in process memory."""
    w=session.watch
    def check():
        if (session.stop.is_set() or not session.thread.is_alive() or w.failed
                or any(p.poll() is not None for p in session.processes.values())
                or w.clock()>=w.t0+20*NS):
            raise InterruptedError("TLS clock veto")
    try:
        check()
        if set(channels)!=set(ROLES) or len({id(c) for c in channels.values()})!=2:
            raise ValueError("missing distinct TLS channels")
        cutoff=w.t0+20*NS
        holders,requests={},{}
        for r in ROLES:
            item=json.loads(channels[r].read_line(cutoff))
            h=holders[r]=item["holder"]
            if (set(h)!=set(scopes[r])|{"pid","origin_ns","directory","runtime_ns"}
                    or any(h[k]!=v for k,v in scopes[r].items())
                    or (h["host"],h["boot"])!=TARGETS[r] or h["role"]!=r or h["run"]!=RUN
                    or h["runtime_ns"]!=75*NS or h["unit"]!=package.release[3][r]["tls_unit"]):
                raise ValueError("TLS channel identity")
            requests[r]=base64.b64decode(item["csr"],validate=True)
            check()
        now=(w.clock(),time.time_ns(),w.clock())
        first,last=xdc_utc_window(now,t0_ns=w.t0,clock_ns=w.clock(),reserve_seconds=60)
        signed=issuer(signer,utc_earliest=first,utc_latest=last,deadline_ns=cutoff,clock=w.clock)(requests)
        for r in ROLES:
            check()
            files={k:base64.b64encode(signed[k]).decode() for k in ("ca.der",r+".der")}
            data=encode(dict(holder=holders[r],files=files))+b"\n"
            if channels[r].write_frame(data,cutoff)!=len(data):
                raise ValueError("short TLS frame")
            channels[r].close_input()
        for r in ROLES:
            check()
            digests={k:sha256(signed[k]).hexdigest() for k in ("ca.der",r+".der")}
            if json.loads(channels[r].read_line(cutoff))!=dict(holder=holders[r],digests=digests):
                raise ValueError("TLS installation mismatch")
        w.initial_frames()
        check()
        pair=prepare(session,package,holders,signed["ca.der"],{r:signed[r+".der"] for r in ROLES},
                     receipts,reserve_ns=NS)
        return NativePair(session,authority,pair,fd)
    except BaseException:
        session._abort()
        raise


def stage_payload(owner,role):
    raw,auth,argv=owner.installation(role)
    host,boot=TARGETS[role]
    scope=dict(role=role,host=host,boot=boot,archive=owner.stages[role],size=len(raw),
               authorization=sha256(auth).hexdigest(),site=argv[argv.index("--site-public")+1])
    return scope,raw+auth,argv
