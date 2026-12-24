"""Offline reconciliation of the long-profile native streams. No live PASS authority."""
from dataclasses import dataclass
from math import isqrt
import json
import re

from stability import NS, require

MINUTES = 30
SECONDS = MINUTES*60
PER_MINUTE = 1_680_000
TOTAL = PER_MINUTE*MINUTES
DURATION = SECONDS*NS
ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
INDEX = {c:i for i,c in enumerate(ALPHABET)}
COUNTS = ("offered","reserved","issued","completed","missed","unreserved_current")


@dataclass(frozen=True)
class Minute:
    number:int
    completed:int
    unissued:int
    errors:int
    timeouts:int
    ge400:int

    @property
    def target(self):
        return (self.completed==PER_MINUTE and self.unissued==self.errors==self.timeouts==0
                and self.ge400*100<=self.completed)


def unique(items):
    obj=dict(items)
    require(len(obj)==len(items))
    return obj


def read_tick(line):
    require(len(line)==30_000 and line.isascii())
    completed=slow=0
    for offset in range(0,len(line),5):
        word=0
        for char in line[offset:offset+5]:
            require(char in INDEX)
            word=(word<<6)|INDEX[char]
        rank=word>>14
        peak=word & 16383
        count=(isqrt(8*rank+1)-1)//2
        over=rank-count*(count+1)//2
        require(0<=over<=count<=280 and (over>0)==(peak>=400) and (count or not peak))
        completed+=count
        slow+=over
    return completed,slow


def native_rows(stderr):
    ticks=[]
    minutes=[]
    size=0
    for line in stderr:
        size+=len(line)
        require(size<=64*1024*1024 and len(line)<=4*1024*1024 and line.endswith("\n"))
        if line.startswith('NBSR_MINUTE28'):
            match=re.fullmatch(r"NBSR_MINUTE28 ([1-9][0-9]?) ([0-9]{1,7}) ([0-9]{1,7}) ([0-9]{1,7})\n",line)
            require(match and len(minutes)<MINUTES and not ticks)
            i,issued,done,slow=map(int,match.groups())
            require(i==len(minutes)+1 and 0<=slow<=done==issued<=PER_MINUTE)
            minutes.append((issued,done,slow))
        elif line.startswith('NBSR_TICKS28'):
            prefix=f"NBSR_TICKS28 {len(ticks)+1} "
            require(len(minutes)==MINUTES and line.startswith(prefix) and len(ticks)<MINUTES)
            values=read_tick(line[len(prefix):-1])
            require(values==minutes[len(ticks)][1:])
            ticks.append(values)
    require(len(ticks)==len(minutes)==MINUTES)
    return minutes


def counts(row):
    values=tuple(row[k] for k in COUNTS)
    require(all(type(n) is int and 0<=n<=TOTAL for n in (*values,row["timeouts"],row["errors"])))
    off,res,issued,done,miss,unused=values
    require(done<=issued<=res<=off and res+miss+unused==off and res-done<=12)
    require(row['evidence_valid'] is True)
    group=dict(zip(COUNTS,values),group_id=0)
    require(row['group_counters']==[group] and all(type(n) is int for n in row['group_counters'][0].values()))
    return values


def progress(stdout):
    errors=[0]*MINUTES
    timeouts=[0]*MINUTES
    prior=(0,)*6
    end=n=0
    origin=summary=None
    for line in stdout:
        require(summary is None and len(line)<65536 and line.endswith('\n'))
        row=json.loads(line,object_pairs_hook=unique,parse_constant=lambda _:require(False))
        schema=row["schema"]
        if schema=="nbsr-origin-monotonic-v1":
            require(origin is None and n==0)
            lo,hi=row['origin_lo_ns'],row['origin_hi_ns']
            require(type(lo) is type(hi) is int and 0<lo<=hi<=lo+250_000_000)
            origin=lo
            continue
        require(origin is not None)
        v=counts(row)
        require(all(a<=b for a,b in zip(prior[:5],v[:5])))
        prior=v
        if schema=="nbsr-b5-grouped-final-v1":
            require(n in (SECONDS,SECONDS+1) and end>=DURATION)
            for key,value in dict(groups=1,payload_bytes=1024,streams_per_group=12,
                outstanding_per_stream=1,measurement_duration_ns=DURATION,collector_overflow_count=0,
                drain_duration_ns=end-DURATION,unreserved_current=0,offered=TOTAL).items():
                require(type(row[key]) is int and row[key]==value)
            require(row["all_groups_joined"] is True and
                    type(row["max_outstanding_observed"]) is int and 0<row["max_outstanding_observed"]<=12)
            require(v[1]==v[2]==v[3] and v==last and row['errors']==sum(errors) and row['timeouts']==sum(timeouts))
            summary=row
            continue
        n+=1
        require(schema=="nbsr-b5-grouped-progress-v1" and row['event']=='b5_grouped_progress')
        require(all(type(row[k]) is int for k in ('window_index','interval_start_ns','interval_end_ns',
                'issue_deadline_ns','elapsed_ns','sample_overflow_count','sample_stride','sample_count','sample_capacity')))
        require(n<=SECONDS+1 and n==row["window_index"] and row['interval_start_ns']==end)
        start,end=end,row['interval_end_ns']
        require(start<end==row['elapsed_ns'] and row["issue_deadline_ns"]==DURATION)
        require((n<=SECONDS and n*NS<=end<(n+1)*NS) or
                (n==SECONDS+1 and DURATION<=start<end<DURATION+NS))
        require(row["phase"]==("steady" if end<=DURATION else "mixed" if start<DURATION else "drain"))
        require(row["sample_overflow_count"]==0 and row["sample_stride"]==64
                and 0<=row["sample_count"]<=row["sample_capacity"]==881)
        bucket=min((n-1)//60,MINUTES-1)
        errors[bucket]+=row['errors']
        timeouts[bucket]+=row['timeouts']
        last=v
    require(summary is not None)
    return summary,errors,timeouts


def reconcile(stdout,stderr):
    # Attribution follows the 10 ms reservation cohort, including replies drained later.
    summary,errors,timeouts=progress(stdout)
    rows=native_rows(stderr)
    require(sum(v[0] for v in rows)==summary['issued'] and sum(v[1] for v in rows)==summary['completed'])
    return tuple(Minute(i+1,done,PER_MINUTE-issued,errors[i],timeouts[i],slow)
                 for i,(issued,done,slow) in enumerate(rows))


def meets_target(rows):
    require(len(rows)==MINUTES and all(type(r) is Minute and r.number==i for i,r in enumerate(rows,1)))
    return all(r.target for r in rows) and sum(r.ge400 for r in rows)*100<=TOTAL
