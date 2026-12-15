"""Fixture-only active TLS callback. No dispatch or native admission."""
from copy import deepcopy
from time import monotonic_ns

from phases import CUTS
from start_readback_contract import NS, ROLES, verify_start_readback

PROFILE = dict(rate=16000, streams=8, payload=1024, depth=1, warmup=3, measured=20)

def gate(lease, *, run, profile, t0_ns, read_pair, clock=monotonic_ns):
    """Build a single-use readiness barrier for a separately authenticated pair."""
    if type(profile) is not dict or set(profile)!=set(PROFILE) or any(
            type(profile[k]) is not int or profile[k]!=v for k,v in PROFILE.items()):
        raise ValueError("fixed 16k profile")
    proof = deepcopy(lease)
    reserve=proof.get("reserve_ns")
    if type(reserve) is not int or reserve<=0:
        raise ValueError("original lease reserve required")
    if proof.get("native_admission") is not False or proof.get("mode")!="OFFLINE_FIXTURE_ONLY" or set(proof)!={"native_admission","mode","reserve_ns",*ROLES}:
        raise ValueError("exact fixture lease pair")
    for r in ROLES:
        p=proof[r]
        if p["binding"].get("run")!=run or p["binding"].get("role")!=r:
            raise ValueError("same finite run and role")
        low,high,coverage,expiry,cutoff=(p[k] for k in (
            "t0_remote_lo_ns","t0_remote_hi_ns","coverage_until_ns","not_after_ns","active_cutoff_ns"))
        if (any(type(x) is not int for x in (low,high,coverage,expiry,cutoff))
                or not 0 <= low <= high
                or coverage != high+CUTS["active"]*NS
                or cutoff != low+CUTS["active"]*NS
                or expiry <= coverage+max(NS,reserve)):
            raise ValueError("insufficient original holder active coverage")
    deadline=t0_ns+CUTS["readiness"]*NS
    used=False

    def check():
        nonlocal used
        if used:
            raise ValueError("active TLS barrier already attempted")
        used=True
        before=clock()
        if not t0_ns<=before<deadline:
            raise ValueError("original readiness deadline")
        frames,dirs=read_pair(deadline)
        after=clock()
        if not before<=after<deadline:
            raise ValueError("original readiness deadline")
        for r in ROLES:
            if frames[r]["xdc_bracket_ns"][0]<before:
                raise ValueError("reused active TLS readback")
        return verify_start_readback(proof,frames,dirs,t0_ns=t0_ns,now_ns=after)

    return check
