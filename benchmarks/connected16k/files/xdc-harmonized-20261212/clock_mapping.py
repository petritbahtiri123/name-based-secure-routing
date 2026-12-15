"""Fixture-only review of run-bound, bracketed monotonic evidence. No transport."""
import hashlib,json
NS=1000000000
KEYS={'run','boot','role','unit','invocation','ca','source_cert','destination_cert','route_pin','challenge'}

def map_role(raw,*,expected,t0_ns,now_ns,drift_ns,valid_until_ns):
    if type(raw)!=bytes or len(raw)>16384:raise ValueError('clock evidence extent')
    if set(expected)!=KEYS or any(type(v)!=str or not v for v in expected.values()):raise ValueError('complete expected binding')
    if any(type(v)!=int for v in (t0_ns,now_ns,drift_ns,valid_until_ns)) or not 0<=t0_ns<=now_ns<t0_ns+20*NS or drift_ns<0 or valid_until_ns<t0_ns+60*NS:raise ValueError('clock proof horizon')
    # This is a LOCAL fixture adapter, not a substitute for authenticated collection.
    from archive_json import scan
    scan(raw)
    def unique(pairs):
        row={}
        for key,value in pairs:
            if key in row:raise ValueError("duplicate clock field")
            row[key]=value
        return row
    row=json.loads(raw,object_pairs_hook=unique)
    if set(row)!={'binding','probes'} or row['binding']!=expected or len(row['probes'])!=3:raise ValueError('fresh authenticated binding required')
    lo=-10**30;hi=10**30;previous=t0_ns-NS
    for seq,probe in enumerate(row['probes']):
        if set(probe)!={'seq','before_ns','remote_ns','after_ns'} or type(probe['seq'])!=int or probe['seq']!=seq:raise ValueError('clock sequence')
        b,r,a=(probe[k] for k in ('before_ns','remote_ns','after_ns'))
        if any(type(v)!=int or v<0 for v in (b,r,a)) or not previous<=b<=a<=now_ns or a-b>250000000:raise ValueError('clock bracket/freshness')
        lo=max(lo,r-a);hi=min(hi,r-b);previous=a
    if lo>hi:raise ValueError('inconsistent clock interval')
    return dict(t0_remote_lo_ns=t0_ns+lo-drift_ns,t0_remote_hi_ns=t0_ns+hi+drift_ns,
                active_cutoff_ns=t0_ns+60*NS+lo-drift_ns,
                coverage_until_ns=t0_ns+60*NS+hi+drift_ns,
                evidence_sha256=hashlib.sha256(raw).hexdigest(),binding=dict(expected),
                native_admission=False)

def admit_pair_fixture(records,*,expected,t0_ns,now_ns,drift_ns,valid_until_ns,lease_origin_ns,reserve_ns):
    if set(records)!={'source','destination'} or set(expected)!={'source','destination'}:raise ValueError('both roles')
    if type(reserve_ns)!=int or reserve_ns<=0:raise ValueError('explicit reserve')
    out={}
    for role in ('source','destination'):
        e=expected[role]
        if e['role']!=role or any(e[k]!=expected['source'][k] for k in ('run','ca','source_cert','destination_cert')):raise ValueError('paired certificate/run binding')
        m=map_role(records[role],expected=e,t0_ns=t0_ns,now_ns=now_ns,drift_ns=drift_ns[role],valid_until_ns=valid_until_ns)
        origin=lease_origin_ns[role]
        if type(origin)!=int or origin<0:raise ValueError('lease origin')
        # Unchanged 75s lifetime; no use of 5s destruction grace.
        current_lo=m['t0_remote_lo_ns']+now_ns-t0_ns
        current_hi=m['t0_remote_hi_ns']+now_ns-t0_ns
        if not origin<=current_lo<=current_hi<origin+75*NS or origin+75*NS<=m['coverage_until_ns']+reserve_ns:raise ValueError('original lease coverage')
        out[role]=m
    return out
