"""Deadline-bounded line I/O on an existing Linux holder session.

This adapter does not open a connection, dispatch a command or establish cleanup.
"""
import os
import select
import time

LINE_MAX = 4096
INPUT_MAX = 2400


def _wait(fd, deadline, *, writing=False):
    remaining = deadline - time.monotonic_ns()
    if remaining <= 0:
        raise TimeoutError("holder pipe deadline")
    readable, writable, _ = select.select(
        [] if writing else [fd], [fd] if writing else [], [], remaining / 1e9
    )
    if not (writable if writing else readable) or time.monotonic_ns() >= deadline:
        raise TimeoutError("holder pipe deadline")


class HolderPipe:
    def __init__(self, stdin, stdout):
        self._stdin, self._stdout = stdin, stdout
        os.set_blocking(stdin.fileno(), False)
        os.set_blocking(stdout.fileno(), False)
        self._pending = b""

    def write_frame(self, frame, cutoff_ns):
        if (type(frame) is not bytes or not 1 < len(frame) <= INPUT_MAX
                or not frame.endswith(b"\n") or frame.count(b"\n") != 1):
            raise ValueError("holder input frame")
        fd = self._stdin.fileno()
        while True:
            _wait(fd, cutoff_ns, writing=True)
            try:
                # Frames fit in Linux PIPE_BUF: no retry after any partial write.
                return os.write(fd, frame)
            except BlockingIOError:
                continue

    def read_line(self, cutoff_ns):
        fd = self._stdout.fileno()
        while True:
            if time.monotonic_ns() >= cutoff_ns:
                raise TimeoutError("holder pipe deadline")
            i = self._pending.find(b"\n")
            if i >= 0:
                line, self._pending = self._pending[:i+1], self._pending[i+1:]
                return line
            room = LINE_MAX - len(self._pending)
            if room == 0:
                raise ValueError("holder output frame extent")
            _wait(fd, cutoff_ns)
            try:
                chunk = os.read(fd, min(2048, room))
            except BlockingIOError:
                continue
            if not chunk:
                raise EOFError("holder output closed")
            self._pending += chunk

    def close_input(self):
        self._stdin.close()
