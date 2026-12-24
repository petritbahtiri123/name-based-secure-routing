"""Offline source comparison for a reconciled Q7 run. Never starts a trial."""
from bisect import bisect_left, bisect_right
from collections import defaultdict
from pathlib import Path
import base64, json, struct, sys
from windows_q6 import windows
from stability import require

STEP=10_000_000

def overlap(left,right,starts,ends):
    # Half-open intervals with ordered, disjoint reads.
    return bisect_left(starts,right)>bisect_right(ends,left)

def classify(a,b,lo,hi,starts,ends):
    require(a<b and lo<=hi)
    if not starts:return 'unmeasured'
    if not overlap(a+lo,b+hi,starts,ends):return 'outside'
    if a+hi<b+lo and overlap(a+hi,b+lo,starts,ends):return 'overlap'
    return 'uncertain'

def read_waits(folder):
    log,=[l.split()[2] for l in (folder/'stderr').read_text().splitlines()
          if l.startswith('NBSR_CPU147 ')]
    data=base64.b64decode(log+'='*(-len(log)%4),altchars=b'-_',validate=True)
    samples=[]
    waits=[]
    for us,wait in struct.iter_unpack('!HH',data):
        i=len(samples)
        if us==65535:
            require(0<wait<=181201-i)
            samples.extend([None]*wait)
            waits.extend([None]*wait)
        else:
            require(us<10000 and i<181201)
            samples.append(i*STEP+us*1000)
            waits.append(None if wait==65535 else wait)
    return samples,waits

def interrupted_ticks(folder,waits):
    """Diagnostics only. Require the original rejection and complete native frames."""
    from math import isqrt
    import accounting
    from stability import Refused
    with (folder/'stdout').open() as out,(folder/'stderr').open() as err:
        try:accounting.reconcile(out,err)
        except Refused:pass
        else:raise ValueError('use normal reconciliation for a complete run')
    with (folder/'stderr').open() as f:
        lines=[l for l in f if l.startswith(('NBSR_MINUTE28','NBSR_TICKS28'))]
    minutes=accounting.native_rows(lines)
    ticks=[]
    for l in lines[30:]:
        body=l.split()[2]
        for offset in range(0,30000,5):
            v=0
            for ch in body[offset:offset+5]:v=(v<<6)|accounting.INDEX[ch]
            i=len(ticks)
            n=(isqrt(8*(v>>14)+1)-1)//2
            delta=waits[i+1] if i+1<len(waits) else None
            ticks.append((i,n,280-n,(v>>14)-n*(n+1)//2,v&16383,delta))
    require(len(ticks)==180000)
    for i,(_,done,slow) in enumerate(minutes):
        chunk=ticks[6000*i:6000*(i+1)]
        require((sum(t[1] for t in chunk),sum(t[3] for t in chunk))==(done,slow))
    return ticks

def report(folder,*,baseline=False,interrupted=False):
    require(not (baseline and interrupted))
    samples,waits=read_waits(folder)
    ticks=interrupted_ticks(folder,waits) if interrupted else windows(folder)
    with (folder/'stdout').open() as f:origin=json.loads(f.readline())
    lo,hi=origin['origin_lo_ns'],origin['origin_hi_ns']
    require(origin['schema']=='nbsr-origin-monotonic-v1' and 0<lo<=hi)
    record=json.loads((folder/'pulse-timing.json').read_bytes())
    spans=list(struct.iter_unpack('!QQ',bytes.fromhex(record.get('client_reads_mono_hex',''))))
    require((baseline and not spans) or (not baseline and 0<len(spans)<=24000))
    require(all(0<=a<b<=a+250_000_000 for a,b in spans))
    require(all(x[1]<=y[0] for x,y in zip(spans,spans[1:])))
    starts=[a for a,b in spans]
    ends=[b for a,b in spans]
    if spans:require(starts[0]<hi+STEP and ends[-1]>=lo+1800*10**9-250_000_000)
    counters=[json.loads(l)['service']['values'] for l in (folder/'counters.jsonl').read_bytes().splitlines()]
    require(len(counters)>1)
    out=dict(diagnostic_only=True,interrupted=interrupted,periodic_snapshots=len(spans),origin_uncertainty_ns=hi-lo,
        throttled_periods=counters[-1]['nr_throttled']-counters[0]['nr_throttled'],
        throttled_us=counters[-1]['throttled_usec']-counters[0]['throttled_usec'])
    groups=defaultdict(lambda:dict(windows=0,completed=0,missed=0,ge400=0,
        windows_with_misses=0,unknown_wait=0,wait_ge400=0,missed_wait_ge400=0,wait_us=0))
    for i,n,missed,slow,peak,wait in ticks:
        tick=classify(i*STEP,(i+1)*STEP,lo,hi,starts,ends)
        if wait is None:sample='unknown'
        else:
            require(samples[i] is not None and samples[i+1] is not None)
            sample=classify(samples[i],samples[i+1],lo,hi+999,starts,ends)
        for label in ('all','tick_'+tick,'sample_'+sample):
            v=groups[label]
            v['windows']+=1
            v['completed']+=n
            v['missed']+=missed
            v['ge400']+=slow
            v['windows_with_misses']+=int(missed>0)
            if wait is None:v['unknown_wait']+=1
            else:
                v['wait_us']+=wait
                if wait>=400:
                    v['wait_ge400']+=1
                    v['missed_wait_ge400']+=missed
    for prefix in ('tick_','sample_'):
        require(all(sum(v[k] for n,v in groups.items() if n.startswith(prefix))==value
                   for k,value in groups['all'].items()))
    out['groups']=dict(groups)
    return out

if __name__=='__main__':
    require(len(sys.argv) in (2,3) and sys.argv[2:] in ([],['--interrupted'],['--baseline']))
    print(json.dumps(report(Path(sys.argv[1])/'source',interrupted='--interrupted' in sys.argv,
                            baseline='--baseline' in sys.argv),sort_keys=True))
