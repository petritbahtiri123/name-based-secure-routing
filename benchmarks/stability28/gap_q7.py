"""Read only. Explain Q6 source misses where all bounded detail was retained."""
import json
import sys
from pathlib import Path
from stability import require
from windows_q6 import windows

STEP = 10_000_000


def integers(row, width):
    require(type(row) is list and len(row) == width)
    require(all(type(n) is int and 0 <= n < 2**64 for n in row))


def indexed(values):
    require(type(values) is list and len(values) <= 24)
    result = {}
    for row in values:
        integers(row, 10)
        index = row[0] - 1
        require(0 <= index < 180000 and index not in result)
        result[index] = row
    return result


def join(ticks, gaps, service, edges):
    # PacingWindow keeps only the first 16 gaps per partition. Service
    # detail is limited to 24 windows. Never extrapolate missing evidence.
    require(type(gaps) is list and len(gaps) == 12)
    by_window = {}
    for partition, intervals in enumerate(gaps):
        require(type(intervals) is list and len(intervals) <= 16)
        last = 0
        for row in intervals:
            integers(row, 3)
            begin, end, missed = row
            index = begin // STEP
            require(last <= begin < end and end // STEP == index + 1)
            # Match Rust cumulative() at each end of the 10 ms bucket.
            before = (280 * index + 11 - partition) // 12
            after = (280 * (index + 1) + 11 - partition) // 12
            require(0 < missed <= after - before)
            by_window.setdefault(index, []).append((end - begin, missed))
            last = end

    reads, split = indexed(service), indexed(edges)
    require(reads.keys() == split.keys())
    lost = {i: (n, m, wait) for i, n, m, _, _, wait in ticks if m}
    require(lost.keys() == by_window.keys() and lost.keys() <= reads.keys())
    results = []
    for i, (done, missed, wait) in sorted(lost.items()):
        parts = by_window[i]
        require(done + missed == 280 and sum(m for _, m in parts) == missed)
        _, count, _, _, write, response, _, gap, carry, _ = reads[i]
        _, known, unknown, _, _, pending, resume, longest, pre, post = split[i]
        require(count == done == known + unknown and carry <= 12)
        require(pre <= pending and post <= resume and pre + post <= longest)
        results.append(dict(index=i, unissued=missed, streams=len(parts),
                            gap_max_ns=max(t for t, _ in parts), write_max_ns=write,
                            response_max_ns=response, next_reservation_gap_max_ns=gap,
                            crossed_end=carry, unclassified=unknown,
                            before_wake_max_ns=pending if known else None,
                            resume_max_ns=resume if known else None,
                            adjacent_cpu_wait_us=wait))
    return results


def report(trial):
    folder = trial / 'source'
    ticks = windows(folder)
    lines = (folder / 'stderr').read_text().splitlines()
    def field(marker):
        line, = [s for s in lines if s.startswith(marker + ' ')]
        return json.loads(line.split(' ', 1)[1])
    return join(ticks, field('NBSR_GAPS49'), field('NBSR_SERVICE60'), field('NBSR_SPLIT77'))


if __name__ == '__main__':
    for arg in sys.argv[1:]:
        print(json.dumps(dict(trial=Path(arg).name, diagnostic_only=True, windows=report(Path(arg)))))
