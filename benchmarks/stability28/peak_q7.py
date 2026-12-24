"""Offline mapping of server-local peaks to missed Q7 reservation cohorts."""
import hashlib
import json
import sys
from pathlib import Path

from accounting import INDEX
from gap_q7 import report as gaps
from stability import require
from worker_wait_q7 import STEP, estimate, frames

# The reviewed short-profile decoder accepts blocks up to 3,200 rows.
# Its per-row phase bounds apply unchanged. Keep absolute indices here.
DECODER=Path(__file__).resolve().parents[1]/'connected22k/peak199.py'
raw=DECODER.read_bytes()
require(hashlib.sha256(raw).hexdigest()=='dcc02d40560964b989ef1a8d0ac170e0ad0b21cbd3c91831acbba596f9ece2a2')
decoder={}
exec(compile(raw,str(DECODER),'exec'),decoder)


def decode(chunks,parts,echoed):
    require(1<=len(chunks)<=31 and all(len(c)==36000 for c in chunks[:-1]))
    require(0<len(chunks[-1])<=36000 and len(chunks[-1])%6==0)
    body=''.join(chunks)
    n=len(body)//6
    require(n<=181200 and len(parts)==2*n)
    total=0
    result=[]
    for offset in range(0,n,3000):
        rows=[]
        for j in range(offset,min(n,offset+3000)):
            word=0
            for ch in body[6*j:6*j+6]:
                require(ch in INDEX)
                word=(word<<6)|INDEX[ch]
            count,missing,peak=word>>26,(word>>16)&1023,word&65535
            require(missing<=count and (count>missing or peak==0))
            total+=count
            rows.append(dict(tick=len(rows)+1,count=count,missing=missing,peak_us=peak))
        line='NBSR_PEAK199 '+parts[2*offset:2*(offset+len(rows))]
        bounds=decoder['decode_peaks'](line,rows)
        result.extend((r['peak_us'],b,r['missing']) for r,b in zip(rows,bounds,strict=True))
    require(total==echoed and len(result)==n)
    return result


def candidates(gap,low,high,n):
    # Bracket by the observed maxima, even when from different requests.
    # The cross-host projection itself is approximate.
    require(0<=high-low<STEP)
    first=(gap['index']*STEP+low)//STEP
    last=((gap['index']+1)*STEP-1+high+gap['write_max_ns']+gap['response_max_ns'])//STEP
    require(0<=first<=last<n)
    return range(first,last+1)


def report(path):
    hashes=json.loads((path/'record-hashes.json').read_bytes())
    def read(name):
        b=(path/name).read_bytes()
        require(hashlib.sha256(b).hexdigest()==hashes[name])
        return json.loads(b) if name.endswith('.json') else b.decode().splitlines()
    m=read('measured.json')
    require(m['settled'] and m['accounting_reconciled'] and path.name=='trial-'+m['run'][:16])
    read('source/stdout')
    client,server=read('source/stderr'),read('destination/stderr')
    def one(lines,name):
        value,=[row[len(name)+1:] for row in lines if row.startswith(name+' ')]
        return value
    def anchors(lines):
        return frames(json.loads(one(lines,'NBSR_LAYER78'))[2])
    a,b=anchors(client),anchors(server)
    chunks=[]
    for line in server:
        if line.startswith('NBSR_TICKS28 '):
            tag,num,payload=line.split(' ')
            require(num==str(len(chunks)+1))
            chunks.append(payload)
    rows=decode(chunks,one(server,'NBSR_PEAK199'),read('destination/outcome.json')['server']['echoed_frames'])
    top=json.loads(one(server,'NBSR_TOP28'))
    require(type(top) is list and len(top)<=24)
    prior=2**64
    ids=set()
    for ns,tick,seq,tx,rx,wake in top:
        require(all(type(v) is int and 0<=v<2**64 for v in (ns,tick,seq,tx,rx,wake)))
        require(400000<=ns<=prior and seq>>56<12 and seq not in ids)
        require(1<=tick<=len(rows) and ns==tx+rx+wake and min(65535,ns//1000)<=rows[tick-1][0])
        ids.add(seq)
        prior=ns
    matches=[]
    for gap in gaps(path):
        i=gap['index']
        low,high,count=estimate(a,b,i*STEP+STEP//2)
        span=candidates(gap,low,high,len(rows))
        require(span.start>0 and span.stop<len(rows))
        wider=rows[span.start-1:span.stop+1]
        j=max(span,key=lambda k:rows[k][0])
        matches.append(dict(index=i,missed=gap['unissued'],anchors=count,
            client_response_max_ns=gap['response_max_ns'],server_first=span.start,
            server_last=span.stop-1,peak_index=j,peak_us_floor=rows[j][0],
            peak_parts=rows[j][1],saturated=any(rows[k][0]==65535 for k in span),
            missing=sum(rows[k][2] for k in span),
            expanded_max_us_floor=max(row[0] for row in wider),
            expanded_missing=sum(row[2] for row in wider)))
    require(sum(x['missed'] for x in matches)==sum(x['unissued'] for x in m['minutes']))
    return dict(diagnostic_only=True,trial=path.name,server_rows=len(rows),
        missing=sum(x[2] for x in rows),top_count=len(top),
        top_over_14s=[t-1 for ns,t,*_ in top if ns>14*10**9],
        top_rx_over_14s=sum(rx>14*10**9 for ns,t,seq,tx,rx,wake in top),
        saturated_ticks=[i for i,r in enumerate(rows) if r[0]==65535],windows=matches)


if __name__=='__main__':
    require(len(sys.argv)>1)
    print(json.dumps([report(Path(arg)) for arg in sys.argv[1:]],sort_keys=True))
