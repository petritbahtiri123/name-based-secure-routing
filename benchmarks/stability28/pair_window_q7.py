"""Diagnostic only. Map retained BEFORE28 samples to reservation cohorts."""
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

from accounting import INDEX
from gap_q7 import STEP, report as gaps
from stability import require
from windows_q6 import windows
from worker_wait_q7 import frames


def decode(blob):
    require(0<len(blob)<=26000*24 and len(blob)%24==0)
    values={}
    for j in range(0,len(blob),24):
        word=0
        for ch in blob[j:j+24]:
            require(ch in INDEX)
            word=(word<<6)|INDEX[ch]
        item=word>>68
        part=item>>67
        seq=(((item>>55)&4095)<<11)+73+part*157
        key=(part,seq)
        require(part<12 and key not in values)
        hi=(word>>36)&0xffffffff
        # Mask off the GRO indicator in age only. Preserve sentinels as unknown.
        fields=((item>>39)&65535,(item>>26)&8191,(item>>13)&8191,item&8191,
                (hi>>20)&2047,(hi>>10)&1023,hi&1023,(word>>24)&4095,
                (word>>12)&4095,word&4095)
        caps=(65534,8190,8190,8190,2045,1023,1023,4093,4095,4093)
        age=hi>>20
        group=None if age in (2045,2046,2047,4093,4094,4095) else age>=2048
        values[key]=[x if x<cap else None for x,cap in zip(fields,caps,strict=True)]+[group]
    return values


def offered(part,i,lost):
    return (280*i+11-part)//12-sum(n for t,_,n in lost if t//STEP<i)


def offset(anchors,count):
    # Estimate from the intersection across all LAYER78 markers. The
    # issue and completion timestamps can straddle the cohort boundary.
    low,high=0,2**23-1
    for seq,duration,t in anchors:
        require(0<=duration<=t and t<(180000+500)*STEP)
        low=max(low,seq-count(min(180000,t//STEP+1)))
        high=min(high,seq-count(min(180000,(t-duration)//STEP))-1)
    require(low==high)
    return low


def locate(rank,count):
    require(0<rank<=count(180000))
    i,j=0,180000
    while j-i>1:
        mid=(i+j)//2
        if count(mid)<rank:i=mid
        else:j=mid
    return i


def report(d):
    digests=json.loads((d/'record-hashes.json').read_bytes())
    def read(name):
        data=(d/name).read_bytes()
        require(hashlib.sha256(data).hexdigest()==digests[name])
        return data
    m=json.loads(read('measured.json'))
    require(m['settled'] and m['accounting_reconciled'] and d.name=='trial-'+m['run'][:16])
    read('source/stdout')
    client,server=[read(role+'/stderr').decode().splitlines() for role in ('source','destination')]
    def field(lines,key):
        line,=[s[len(key)+1:] for s in lines if s.startswith(key+' ')]
        return line
    lost=json.loads(field(client,'NBSR_GAPS49'))
    bad={x['index'] for x in gaps(d)}
    ticks=windows(d/'source')
    layer=frames(json.loads(field(client,'NBSR_LAYER78'))[2])
    require(all(s>>56<12 and s%8192==0 for s in layer))
    require(layer.keys()==frames(json.loads(field(server,'NBSR_LAYER78'))[2]).keys())
    a,b=[decode(field(lines,'NBSR_BEFORE28_LONG')) for lines in (client,server)]
    require(a.keys()<=b.keys())
    out=[]
    offsets=[]
    matches=Counter()
    slow=Counter()
    for p in range(12):
        def count(i):return offered(p,i,lost[p])
        marks=[(s&((1<<56)-1),dt,t) for s,(dt,t) in layer.items() if s>>56==p]
        start=offset(marks,count)
        offsets.append(start)
        end=start+count(180000)
        expected=range(73+p*157,end+1,2048)
        require({s for part,s in a if part==p}=={s for s in expected if s>start})
        require({s for part,s in b if part==p}==set(expected))
        for seq in expected:
            if seq<=start:continue
            k=p,seq
            i=locate(seq-start,count)
            latency=a[k][0]
            require(latency is not None and latency<=ticks[i][4])
            matches[i]+=1
            slow[i]+=int(latency>=400)
            require(slow[i]<=ticks[i][3] and matches[i]-slow[i]<=ticks[i][1]-ticks[i][3])
            if any(abs(i-x)<=6 for x in bad):
                out.append(dict(index=i,partition=p,seq=seq,client=a[k],server=b[k],unissued=ticks[i][2]))
    gro={}
    for slow_class in (False,True):
        keys=[k for k in a if (a[k][0]>=400)==slow_class]
        gro['slow' if slow_class else 'fast']={role:[sum(v[k][-1] is flag for k in keys)
              for flag in (False,True,None)] for role,v in [('client',a),('server',b)]}
    return dict(diagnostic_only=True,trial=d.name,offsets=offsets,samples=len(a),gro=gro,
                slow_samples=sum(slow.values()),nearby=sorted(out,key=lambda x:x['index']))


if __name__=='__main__':
    require(len(sys.argv)>1)
    print(json.dumps([report(Path(arg)) for arg in sys.argv[1:]],sort_keys=True))
