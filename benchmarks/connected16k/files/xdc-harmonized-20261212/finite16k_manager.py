"""Cooperative systemctl wait during a monitored guest holder check."""
from contextvars import ContextVar
import subprocess
import time

from holder_guest_observer import FIELDS, manager as original_manager

guard = ContextVar("finite16k_manager_guard", default=None)


def manager(unit):
    check = guard.get()
    if check is None:
        return original_manager(unit)
    # Lower only the transient reader priority. The caller retains its original deadlines.
    argv = ("/usr/bin/taskset","--cpu-list","1","/usr/bin/nice","-n","10",
            "/usr/bin/systemctl", "--system", "show", "--property="+",".join(FIELDS), unit)
    check()
    end = time.monotonic()+2
    child = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE)
    try:
        while True:
            remaining = end-time.monotonic()
            if remaining <= 0:
                raise subprocess.TimeoutExpired(argv,2)
            try:
                out, err = child.communicate(timeout=min(.05,remaining))
            except subprocess.TimeoutExpired:
                check()
                continue
            break
        check()
        if time.monotonic() >= end:
            raise subprocess.TimeoutExpired(argv,2)
        if child.returncode != 0:
            raise subprocess.CalledProcessError(child.returncode,argv)
    except BaseException:
        child.kill()
        child.wait(timeout=1)
        raise
    finally:
        child.stdout.close()
        child.stderr.close()
    if err or not 0 < len(out) <= 4096:
        raise ValueError("incomplete manager read")
    rows = [line.split("=",1) for line in out.decode("ascii").splitlines()]
    record = dict(rows)
    if len(rows) != len(FIELDS) or set(record) != set(FIELDS):
        raise ValueError("manager fields")
    return record
