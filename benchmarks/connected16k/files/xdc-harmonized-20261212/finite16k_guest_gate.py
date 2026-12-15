"""Separate 16k guest service gate, review-only until native integration."""
import hashlib
import json
import re

NS=1_000_000_000
ZONE=".example.invalid"
TARGETS={
    "source":("client"+ZONE,"00000000-0000-4000-8000-000000000001"),
    "destination":("server"+ZONE,"00000000-0000-4000-8000-000000000002")}
FIELDS={"run","role","argv_sha256","service","host","boot","origin_ns","readiness_ns","active_ns"}


def argv_pin(argv):
    if type(argv) not in (list,tuple) or not argv or any(
            type(arg) is not str or not arg or "\x00" in arg for arg in argv):
        raise ValueError("invalid endpoint arguments")
    raw=json.dumps(list(argv),separators=(",",":"),ensure_ascii=True).encode("ascii")
    if len(raw)>8192:
        raise ValueError("endpoint arguments extent")
    return hashlib.sha256(raw).hexdigest()


def _unique(pairs):
    out={}
    for key,val in pairs:
        if key in out:
            raise ValueError("duplicate scope field")
        out[key]=val
    return out


def check_guest_entry(raw, expected_digest, *, argv, facts, now_ns, claim):
    if type(raw) is not bytes or not 0<len(raw)<=4096 or (
            hashlib.sha256(raw).hexdigest()!=expected_digest):
        raise ValueError("pinned guest scope hash")
    scope=json.loads(raw,object_pairs_hook=_unique)
    if type(scope) is not dict or set(scope)!=FIELDS:
        raise ValueError("exact guest load fields")
    run,role=scope["run"],scope["role"]
    if (type(run) is not str or not re.fullmatch("[0-9a-f]{32}",run) or run=="0"*32
            or type(role) is not str or role not in TARGETS):
        raise ValueError("exact guest load role")
    host,boot=TARGETS[role]
    service=f"nbsr-load-{run}-{role}.service"
    invocation=facts.get("invocation")
    if ((scope["host"],scope["boot"],scope["service"])!=(host,boot,service)
            or (facts.get("host"),facts.get("boot"),facts.get("cgroup"))!=(host,boot,"/system.slice/"+service)
            or any(type(facts.get(k)) is not int or facts[k]!=60002 for k in ("uid","gid"))
            or type(invocation) is not str or not re.fullmatch("[0-9a-f]{32}",invocation) or invocation=="0"*32):
        raise ValueError("guest service identity")
    if (argv_pin(argv)!=scope["argv_sha256"] or tuple(argv[:6])!=
            ("python3","-B","-m","scripts.performance.linux_native_finite_endpoint","--role",role)):
        raise ValueError("fixed endpoint arguments")
    start,ready,active=(scope[k] for k in ("origin_ns","readiness_ns","active_ns"))
    if (any(type(t) is not int for t in (start,ready,active,now_ns)) or not 0<=start<=now_ns<ready
            or ready!=start+20*NS or active!=start+60*NS):
        raise ValueError("original guest phase")
    claim(dict(run=run,role=role,service=service,invocation=invocation,
               scope_sha256=expected_digest,readiness_ns=ready,active_ns=active,native_admission=False))
    return {"status":"GUEST_GATE_REVIEW_ONLY","native_admission":False}
