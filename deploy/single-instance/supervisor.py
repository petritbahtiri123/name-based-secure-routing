"""Container-local supervision of one isolated development role."""
import os
import signal
import subprocess
import sys
import time


def main(role):
    if role not in ("application", "server", "client", "origin") or os.geteuid() == 0:
        return 2
    # init reaps orphaned grandchildren. A role always owns its own group.
    stopping = False

    def stop(*_):
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGTERM, stop)
    end = time.monotonic() + 75
    worker = subprocess.Popen([sys.executable, "-B", "stage5_local.py", "compose-development", role],
                              start_new_session=True, stderr=subprocess.DEVNULL)
    try:
        while not stopping and time.monotonic() < end:
            try:
                return worker.wait(timeout=0.05)
            except subprocess.TimeoutExpired:
                pass
        return 0 if stopping else 124
    finally:
        # Stop all descendants, including a blocked backend or operator.
        until = time.monotonic() + 4
        try:
            os.killpg(worker.pid, signal.SIGTERM)
            while time.monotonic() < until:
                worker.poll()
                os.killpg(worker.pid, 0)
                time.sleep(0.02)
            os.killpg(worker.pid, signal.SIGKILL)
            raise RuntimeError("unconfirmed role cleanup")
        except ProcessLookupError:
            pass
        finally:
            worker.wait(timeout=0.5)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1]))
