"""Offline timing association only. Never changes Q7 acceptance or authorization."""
import hashlib
import json
import sys
from pathlib import Path

from cpu_q7 import STEP, read_waits
from gap_q7 import report as gaps
from stability import require


def frames(rows):
    require(type(rows) is list and 0 < len(rows) <= 26000)
    by_id = {}
    for row in rows:
        require(type(row) is list and len(row) >= 3)
        seq, duration, elapsed = row[:3]
        require(all(type(v) is int and 0 <= v < 2**64 for v in row[:3]))
        require(seq not in by_id)
        by_id[seq] = duration, elapsed
    return by_id


def estimate(source, destination, middle):
    # The server echo precedes client completion. Assume a locally constant
    # offset and use the client round trip as an approximate envelope.
    require(source.keys() == destination.keys())
    points = [(destination[k][1]-ts, duration) for k,(duration,ts) in source.items()
              if abs(ts-middle) <= 3_000_000_000]
    require(len(points) >= 2)
    low = max(d for d,_ in points)
    high = min(d+duration for d,duration in points)
    require(low <= high and high-low < STEP)
    return low, high, len(points)


def adjacent(samples, waits, start, low, high):
    # Include any interval with possible overlap, accounting for timestamps
    # truncated to microseconds. Do not apportion a delta across buckets.
    a, b = start+low, start+STEP+high
    require(len(samples) == len(waits) and 0 <= b-a-STEP < STEP)
    first, last = a//STEP-1, (b-1)//STEP+1
    require(0 <= first < last < len(samples))
    result = []
    for i in range(first+1,last+1):
        x,y = samples[i-1:i+1]
        require(x is not None and y is not None and x < y)
        if x < b and y+999 > a:
            result.append((i,waits[i]))
    require(result)
    return result


def report(d):
    hashes = json.loads((d/'record-hashes.json').read_bytes())
    for name in ('source/stdout','source/stderr','destination/stderr','measured.json'):
        require(hashlib.sha256((d/name).read_bytes()).hexdigest() == hashes[name])
    verified = json.loads((d/'measured.json').read_bytes())
    require(verified['accounting_reconciled'] is True and verified['settled'] is True
            and d.name == 'trial-'+verified['run'][:16])
    def load(role):
        lines = (d/role/'stderr').read_text().splitlines()
        raw, = [line.split(' ',1)[1] for line in lines if line.startswith('NBSR_LAYER78 ')]
        return frames(json.loads(raw)[2])
    source, destination = load('source'), load('destination')
    require(source.keys() == destination.keys())
    samples, waits = read_waits(d/'destination')
    rows = []
    for gap in gaps(d):
        start = gap['index']*STEP
        low, high, n = estimate(source,destination,start+STEP//2)
        rows.append(dict(index=gap['index'], unissued=gap['unissued'],
                         client_us=gap['adjacent_cpu_wait_us'], anchors=n,
                         estimated_offset_ns=[low,high],
                         adjacent_server_us=adjacent(samples,waits,start,low,high)))
    require(sum(r['unissued'] for r in rows) == sum(m['unissued'] for m in verified['minutes']))
    return dict(trial=d.name, diagnostic_only=True, matched=len(source), windows=rows)


if __name__ == '__main__':
    for arg in sys.argv[1:]:
        print(json.dumps(report(Path(arg)),sort_keys=True))
