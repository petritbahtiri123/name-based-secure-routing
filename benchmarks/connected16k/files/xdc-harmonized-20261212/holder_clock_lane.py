"""Bounded timing observations on preopened, pinned guest clock streams.

Uses the existing read-only clock protocol. Does not launch or authorize anything.
"""
from concurrent.futures import ThreadPoolExecutor
import json
import time

ROLES = ("source", "destination")
NS = 1_000_000_000
BRACKET_NS = 250_000_000


def _read(link, cutoff):
    line = link.read_line(cutoff)
    if type(line) is not bytes or len(line)>256 or not line.endswith(b"\n") or line.count(b"\n")!=1:
        raise ValueError("clock frame extent")
    return json.loads(line.decode("ascii"))


def ready_pair(links, *, run, boots, cutoff):
    if (set(links)!=set(ROLES) or set(boots)!=set(ROLES)
            or links[ROLES[0]] is links[ROLES[1]] or len(set(boots.values()))!=2):
        raise ValueError("distinct clock streams and boots")

    def ready(role):
        row = _read(links[role],cutoff)
        if row != [run,role,boots[role]]:
            raise ValueError("clock stream identity")
        return tuple(row)

    with ThreadPoolExecutor(max_workers=2) as pool:
        return dict(zip(ROLES,pool.map(ready,ROLES)))


def sample(link, index, *, not_before, cutoff):
    if type(index) is not int or not 0<=index<128:
        raise ValueError("clock sequence")
    token = str(index).encode("ascii")+b"\n"
    before = time.monotonic_ns()
    if not not_before<=before<cutoff:
        raise TimeoutError("clock round deadline")
    if link.write_frame(token,cutoff)!=len(token):
        raise ValueError("clock token write")
    row = _read(link,cutoff)
    after = time.monotonic_ns()
    if not before<after<=cutoff:
        raise TimeoutError("clock response deadline")
    if (type(row) is not list or len(row)!=6 or any(type(n) is not int or n<0 for n in row)
            or row[0]!=index or not 0<=row[5]-row[1]<=BRACKET_NS):
        raise ValueError("clock response sequence or schema")
    return (before,after,*row[1:])


def collect(links, ready, *, run, boots, t0_ns, initial, stop):
    """Retain each role's original first sample. Caller owns process settlement."""
    if (set(ready)!=set(ROLES) or set(links)!=set(ROLES)
            or any(tuple(ready[r])!=(run,r,boots[r]) for r in ROLES)):
        raise ValueError("clock collection scope")
    result = {r:[] for r in ROLES}
    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            for index in range(128):
                target = t0_ns + index*NS
                if stop.wait(max(0,(target-time.monotonic_ns())/NS)):
                    raise OSError("clock collection cancelled")
                def one(role):
                    return sample(links[role],index,not_before=target,cutoff=target+BRACKET_NS)
                for role,row in zip(ROLES,pool.map(one,ROLES)):
                    result[role].append(row)
                if index==0:
                    initial({r:(tuple(ready[r]),result[r][0]) for r in ROLES})
    finally:
        for role in ROLES:
            links[role].close_input()
    return result,{r:ready[r][2] for r in ROLES}
