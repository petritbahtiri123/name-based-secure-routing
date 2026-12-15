"""Signed paired-clock veto v1. A proof cannot grant traffic or move any cutoff."""
import json
import os
import re
import select

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from finite16k_pair import encode, pin, ROLES
from finite16k_deadline import NS, BRACKET_NS
from finite16k_service import _channel_check

DOMAIN = b"NBSR/SPHERE/16k/paired-clock-veto/v1\0"
LIMIT = 65536


def enrollment(public):
    if type(public) is not bytes or len(public) != 32 or not any(public):
        raise ValueError("invalid veto key")
    return "veto-"+public.hex()+".json", dict(purpose="VETO_ONLY", public=public.hex())


def enrolled(release):
    inventory = release[0]["sha256"]
    name, = [k for k in inventory if k.startswith("veto-")]
    public = bytes.fromhex(name[5:-5])
    expected, record = enrollment(public)
    if name != expected or inventory[name] != pin(record) or public.hex() == release[2]["site_public"]:
        raise ValueError("wrong veto enrollment")
    return Ed25519PublicKey.from_public_bytes(public)


def message(role, pair_digest, traffic, count):
    # The consumed traffic statement includes both claims, stages and TLS readback.
    if (role not in ROLES or type(count) is not int or not 3 <= count <= 60
            or any(not re.fullmatch("[0-9a-f]{64}", x) for x in (pair_digest, traffic))):
        raise ValueError("wrong veto scope")
    return DOMAIN+encode([role, pair_digest, traffic, count])


def proof_cutoff(pair, role, n):
    # The lease origin already subtracts one observation bracket. For proof
    # delivery use the earliest T0 from the authenticated first sample only.
    # Never shift the lease origin, active cutoff or any other phase.
    lease = pair["lease"][role]["t0_remote_lo_ns"]
    before, after, guest, *_ = pair["roles"][role]["first_sample"]
    t0 = pair["t0"]
    if (any(type(x) is not int for x in (before, after, guest, t0, lease, n))
            or not t0 <= before < after <= t0+BRACKET_NS or not 3 <= n <= 60):
        raise ValueError("invalid paired clock anchor")
    earliest = min(guest-(after-t0), lease+BRACKET_NS)
    return min(lease+60*NS, earliest+n*NS+BRACKET_NS)


class GuestFeed:
    """Single reader after permit exchange. Only the original control line reaches stdin."""
    def __init__(self, monitor, link, release, traffic):
        self.monitor = monitor
        self.link = link
        self.public = enrolled(release)
        self.traffic = traffic
        self.role = monitor.role
        self.window = monitor.active.window
        self.receipts = []
        self.count = 0
        self.until = None
        self.failed = False
        self.input, link._pending = link._pending, b""
        self.output = b""
        self.sent = False
        self.out = None
        os.set_blocking(link._stdout.fileno(), False)

    def _now(self):
        now = self.window.check("active" if self.count else "readiness")
        if self.until is not None and (now >= self.until or
                self.window.last_boot >= self.until+self.window.low):
            raise TimeoutError("paired clock veto expired")
        return now

    def _accept(self, line):
        if line.startswith(b"!"):
            match = re.fullmatch(rb"!(\d{2}):([0-9a-f]{128})\n", line)
            if not match:
                raise ValueError("invalid paired clock frame")
            n = int(match[1])
            if self.count and n != self.count+1:
                raise ValueError("nonconsecutive paired clock proof")
            scope = message(self.role, self.monitor.digest, self.traffic, n)
            self.public.verify(bytes.fromhex(match[2].decode("ascii")), scope)
            now = self._now()  # The previous deadline still applies during verification.
            if now < self.window.origin+(n-1)*NS:
                raise ValueError("future paired clock proof")
            self.until = proof_cutoff(self.monitor.active.pair, self.role, n)
            self._now()
            self.receipts.append([n, now, match[2].decode("ascii")])
            self.count = n
            return
        if not self.count or self.sent or self.out is None:
            raise ValueError("unsolicited endpoint input")
        obj = json.loads(line)
        if (type(obj) is not dict or (self.role == "destination" and obj != {"op":"ack"})
                or (self.role == "source" and (set(obj) != {"op","value"} or obj["op"] != "readiness"))
                or (json.dumps(obj, allow_nan=False)+"\n").encode() != line):
            raise ValueError("wrong endpoint command")
        self.output = line
        self.sent = True

    def check(self):
        if self.failed:
            raise RuntimeError("paired clock veto latched")
        try:
            _channel_check(self.link)
            self._now()
            # PTY input and output can share O_NONBLOCK. The endpoint needs
            # blocking output, so this sole reader must check readiness first.
            fd = self.link._stdout.fileno()
            if select.select([fd], [], [], 0)[0]:
                try:
                    chunk = os.read(fd, 4096)
                except BlockingIOError:
                    pass
                else:
                    if not chunk:
                        raise InterruptedError("closed supervision pipe")
                    self.input += chunk
            while b"\n" in self.input:
                line, _, self.input = self.input.partition(b"\n")
                if len(line) >= LIMIT:
                    raise ValueError("oversize control line")
                self._accept(line+b"\n")
            if len(self.input) >= LIMIT or (self.input.startswith(b"!") and len(self.input) >= 133):
                raise ValueError("oversize pending frame")
            self._now()
            if self.output:
                try:
                    written = os.write(self.out, self.output)
                    if written <= 0:
                        raise OSError("short endpoint command")
                    self.output = self.output[written:]
                except BlockingIOError:
                    pass
        except BaseException:
            self.failed = True
            raise

    def arm(self, out):
        self.until = self._now()+BRACKET_NS
        while True:
            self.monitor._counters.poll()
            self.check()
            if self.count:
                break
            select.select([self.link._stdout], [], [], .01)
        os.set_blocking(out, False)
        self.out = out
        self.monitor.active.cancel = self.check

    def finish(self):
        self.check()
        if not self.sent or self.input or self.output or self.failed:
            raise ValueError("unsettled supervised control")
        return dict(rows=self.receipts, end_ns=self._now())


def verify_receipts(report, role, pair, traffic, public, sent):
    """Verify only evidence captured under the same signed release and guest clock."""
    digest = pin(pair)
    trace = report["paired_veto_v1"]
    rows = trace["rows"]
    end = trace["end_ns"]
    origin = pair["lease"][role]["t0_remote_lo_ns"]
    started = report["started_ns"]
    if (report["role"] != role or report["pair_sha256"] != digest or type(rows) is not list
            or not 1 <= len(rows) <= len(sent) <= 60 or type(end) is not int
            or type(started) is not int or not origin <= started <= end < origin+60*NS):
        raise ValueError("wrong supervision evidence")
    previous = origin
    until = origin+20*NS
    for i, (n, stamp, signature) in enumerate(rows):
        if (type(stamp) is not int or not previous <= stamp < until
                or n != sent[i] or (i and n != rows[i-1][0]+1)
                or stamp < origin+(n-1)*NS or not re.fullmatch("[0-9a-f]{128}",signature)):
            raise ValueError("discontinuous supervision evidence")
        public.verify(bytes.fromhex(signature), message(role, digest, traffic, n))
        previous = stamp
        until = proof_cutoff(pair, role, n)
    if not rows[0][1] <= started or not previous <= end < until:
        raise ValueError("uncovered endpoint lifetime")
