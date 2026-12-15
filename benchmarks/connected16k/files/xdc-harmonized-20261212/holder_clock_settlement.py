"""Check EOF and exit of the exact two existing read-only clock processes."""
from concurrent.futures import ThreadPoolExecutor
import os
import select
import time

from holder_clock_lane import NS, ROLES


def _settled(link, proc, cutoff):
    if (proc.stdin is not link._stdin or proc.stdout is not link._stdout
            or not proc.stdin.closed or link._pending or proc.stderr is None):
        return False
    fds = {proc.stdout.fileno(), proc.stderr.fileno()}
    for fd in fds:
        os.set_blocking(fd, False)
    while fds:
        remaining = cutoff - time.monotonic_ns()
        if remaining <= 0:
            return False
        readable, _, _ = select.select(list(fds), [], [], remaining / NS)
        if not readable:
            return False
        for fd in readable:
            try:
                chunk = os.read(fd, 1)
            except BlockingIOError:
                continue
            if chunk:
                # No protocol bytes or stderr are expected after the last sample.
                return False
            fds.remove(fd)
    remaining = cutoff - time.monotonic_ns()
    return remaining > 0 and proc.wait(timeout=remaining / NS) == 0 and time.monotonic_ns() <= cutoff


def settlement(links, processes):
    if set(links) != set(ROLES) or set(processes) != set(ROLES):
        raise ValueError("clock settlement roles")
    pair = tuple((links[r], processes[r]) for r in ROLES)
    if pair[0][1].pid == pair[1][1].pid:
        raise ValueError("clock subprocess alias")

    def verify(cutoff):
        def one(args):
            return _settled(*args, cutoff)
        with ThreadPoolExecutor(max_workers=2) as pool:
            return all(list(pool.map(one, pair)))
    return verify
