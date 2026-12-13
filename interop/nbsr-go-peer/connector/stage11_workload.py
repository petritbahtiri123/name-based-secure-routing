"""Controller and workload sides of the separate Stage 11 test container."""
import json
import os
import re
import subprocess
import sys


def _message(raw, limit, fields):
    def unique(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError("duplicate bootstrap field")
        return result

    if len(raw) >= limit:
        raise ValueError("oversize bootstrap message")
    data = json.loads(raw, object_pairs_hook=unique)
    if not isinstance(data, dict) or data.keys() != fields:
        raise ValueError("unexpected bootstrap fields")
    return data


class IsolatedWorkload:
    """Relay only the public bootstrap between supervised, isolated peers."""

    def __init__(self, worker, read, write):
        self.process, self.queue = worker
        self.read, self.write = read, write
        self.pending = None

    def exchange(self, application, label, epoch):
        if self.pending is not None or self.read(self.queue) != f"WAIT {label}".encode():
            raise ValueError("unexpected workload state")
        self.pending = label
        self.write(self.process, b"START\n")
        public = self.read(self.queue)
        _message(public, 8192, {"PID", "Leaf", "Proof"})
        self.write(application[0], public + b"\n")
        raw = self.read(application[1])
        data = _message(raw, 16384, {"Address", "Server", "Issuer", "Grant", "Epoch", "Denied"})
        if (not isinstance(data["Address"], str)
                or not re.fullmatch(r"10\.203\.17\.2:[1-9][0-9]{3,4}", data["Address"])
                or not 1024 <= int(data["Address"].split(":")[1]) <= 65535
                or type(data["Epoch"]) is not int or data["Epoch"] != epoch
                or data["Denied"] is not (label != "allow")):
            raise ValueError("unexpected workload admission")
        self.write(self.process, raw + b"\n")

    def confirm(self, label):
        if (self.pending != label or self.read(self.queue) != b"PASS"
                or self.read(self.queue) != f"REAPED {label}".encode()):
            raise ValueError("unconfirmed workload completion")
        self.pending = None


def main():
    if os.environ.get("NBSR_STAGE6_PAIR") != "vm" or os.geteuid() == 0:
        return 2
    for label in ("allow", "controller", "normal", "emergency"):
        print("WAIT", label, flush=True)
        if sys.stdin.buffer.raw.readline(32) != b"START\n":
            return 2
        child = subprocess.run(
            ["./go-ingress", "-test.run=^TestStage11ContainerClient$", "-test.count=1", "-test.timeout=14s"],
            env=dict(os.environ, NBSR_S11_WORKLOAD="fixture"), timeout=16,
        )
        if child.returncode:
            return 3
        print("REAPED", label, flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
