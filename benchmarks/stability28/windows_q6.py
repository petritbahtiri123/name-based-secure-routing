"""Offline 10 ms source accounting and schedstat association. No launch or publish."""
from pathlib import Path
import base64, sys, struct
from math import isqrt
import accounting
from stability import require

def windows(folder):
    with (folder/'stdout').open() as out,(folder/'stderr').open() as err:
        minutes=accounting.reconcile(out,err)
    lines=(folder/'stderr').read_text().splitlines()
    log,=[l.split()[2] for l in lines if l.startswith('NBSR_CPU147 ')]
    samples=[]
    for phase,wait in struct.iter_unpack('!HH',base64.b64decode(log+'='*(-len(log)%4),altchars=b'-_',validate=True)):
        if phase==65535:
            require(wait>0 and len(samples)+wait<=181201)
            samples.extend([None]*wait)
        else:
            require(phase<10000 and len(samples)<181201)
            samples.append(None if wait==65535 else wait)
    rows=[]
    for l in lines:
        if not l.startswith('NBSR_TICKS28 '):continue
        body=l.split()[2]
        for k in range(0,len(body),5):
            v=0
            for c in body[k:k+5]:v=(v<<6)|accounting.INDEX[c]
            n=(isqrt(8*(v>>14)+1)-1)//2
            over=(v>>14)-n*(n+1)//2
            i=len(rows)
            # The sample in bucket i+1 gives the delta since the one in i.
            # Sample phases vary, so the association is not exact attribution.
            wait=samples[i+1] if i+1<len(samples) else None
            rows.append((i,n,280-n,over,v&16383,wait))
    require(len(rows)==180000)
    for i,m in enumerate(minutes):
        batch=rows[i*6000:i*6000+6000]
        require([sum(r[k] for r in batch) for k in (1,2,3)]==[m.completed,m.unissued,m.ge400])
    return rows

if __name__=='__main__':
    for path in sys.argv[1:]:
        d=Path(path)
        rows=windows(d/'source')
        losses=[r for r in rows if r[2]]
        print(d.name,'miss windows',len(losses),'loss',sum(r[2] for r in losses),
              'unknown wait loss',sum(r[2] for r in losses if r[-1] is None),
              'wait >=400 us loss',sum(r[2] for r in losses if r[-1] is not None and r[-1]>=400),
              'ge400',sum(r[3] for r in rows))
