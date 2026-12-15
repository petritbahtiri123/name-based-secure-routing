"""Observe the fixed XDC schedule. Observations can veto, never grant a lease."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from threading import Lock, Event, current_thread
import time

from finite16k_guest_gate import TARGETS
from finite16k_pair import encode, pin, readiness
from holder_clock_coverage import check_coverage
from holder_clock_lane import BRACKET_NS, NS, ROLES, ready_pair, sample
from phases import CUTS


def probe_record(binding, rows):
    """Use the first monotonic read inside each of the three original XDC brackets."""
    if len(rows) != 3:
        raise ValueError("three original clock rounds required")
    return dict(binding=binding, probes=[
        dict(seq=i, before_ns=row[0], remote_ns=row[2], after_ns=row[1])
        for i, row in enumerate(rows)])


class ClockWatch:
    """One run on already pinned streams. The owner supervises and settles both processes."""

    def __init__(self, run, t0, *, clock=time.monotonic_ns):
        if type(t0) is not int or t0 < 0:
            raise ValueError("original T0 required")
        self.run, self.t0, self.clock = run, t0, clock
        self.boots = {r: TARGETS[r][1] for r in ROLES}
        self.rows = {r: [] for r in ROLES}
        self.lock = Lock()
        self.failed = self.started = self.settled = self.finished = False
        self.bounds = self.digest = self.prefix = self.ready = None
        self.last = 0
        self.barrier_issued = False
        self.archive_deadline = None
        self.initial = Event()
        self.publishable = Event()
        self.collector = self.signed_prefix = self.transcript = None

    @contextmanager
    def _guard(self):
        with self.lock:
            if self.failed or self.finished:
                raise RuntimeError("clock watch closed")
            try:
                now = self.clock()
                if type(now) is not int or now < self.last:
                    raise ValueError("XDC clock reversal")
                self.last = now
                yield now
            except BaseException:
                self.failed = True
                raise

    def _mapped(self, role, row):
        # The actual guest observation must be possible somewhere inside its XDC bracket.
        lo, hi = self.bounds[role]
        b, a, g, _, _, _, end = row
        if not lo+b-self.t0 <= g <= end <= hi+a-self.t0:
            raise ValueError("guest clock outside original lease mapping")

    def _append(self, index, readings):
        with self._guard() as now:
            target = self.t0 + index*NS
            for r in ROLES:
                row = readings[r]
                b, a, g, raw, boot, utc, end = row
                if (len(self.rows[r]) != index or any(type(x) is not int or x < 0 for x in row)
                        or not target <= b < a <= now <= target+BRACKET_NS
                        or not 0 <= end-g <= BRACKET_NS or not utc):
                    raise ValueError("missed original clock round")
                if index:
                    prev = self.rows[r][-1]
                    if (g <= prev[-1] or any(row[j] <= prev[j] or
                            abs(row[j]-prev[j]-(g-prev[2])) > 50_000_000 for j in (3,4,5))):
                        raise ValueError("guest clock step or suspend")
                    first = self.rows[r][0]
                    if boot-end > first[4]-first[2] or boot-g < first[4]-first[6]:
                        raise ValueError("guest suspend since first sample")
                if self.bounds is not None:
                    self._mapped(r, row)
            for r in ROLES:
                self.rows[r].append(tuple(readings[r]))

    def collect(self, links, stop, settle):
        with self._guard() as now:
            if self.started or now >= self.t0:
                raise ValueError("preopened clock pair required")
            self.started = True
            self.collector = current_thread()
        try:
            try:
                self.ready = ready_pair(links, run=self.run, boots=self.boots, cutoff=self.t0)
                with ThreadPoolExecutor(max_workers=2) as pool:
                    for index in range(128):
                        target = self.t0 + index*NS
                        if stop.wait(max(0, (target-self.clock())/NS)):
                            raise InterruptedError("clock watch cancelled")
                        def one(role):
                            try:
                                return sample(links[role], index, not_before=target,
                                              cutoff=target+BRACKET_NS)
                            except BaseException:
                                with self.lock:
                                    self.failed = True
                                raise
                        self._append(index, dict(zip(ROLES, pool.map(one, ROLES))))
                        if index == 2:
                            self.initial.set()
                        if index == 119:
                            self.publishable.set()
            finally:
                try:
                    links["source"].close_input()
                finally:
                    links["destination"].close_input()
            end = self.t0+129*NS
            result = settle(end)
            with self._guard() as now:
                if result is not True or now > end:
                    raise ValueError("unsettled clock pair")
                self.settled = True
        except BaseException:
            with self.lock:
                self.failed = True
            raise
        finally:
            self.initial.set()
            self.publishable.set()

    def initial_frames(self):
        if not self.initial.wait(max(0, (self.t0+3*NS-self.clock())/NS)):
            with self.lock:
                self.failed = True
            raise TimeoutError("initial clock pair unavailable")
        with self._guard() as now:
            self._fresh(now)
            return {r:(self.ready[r], self.rows[r][0]) for r in ROLES}

    def lease_inputs(self, bindings):
        frames = self.initial_frames()
        with self._guard() as now:
            self._fresh(now)
            if (not self.collector or not self.collector.is_alive() or self.digest is not None
                    or now >= self.t0+CUTS["readiness"]*NS or set(bindings) != set(ROLES)):
                raise ValueError("original clock collector required before preparation")
            records, digests = {}, {}
            for r in ROLES:
                b = bindings[r]
                if (b["run"], b["role"], b["boot"]) != self.ready[r]:
                    raise ValueError("clock holder scope")
                record = probe_record(b, self.rows[r][:3])
                records[r], digests[r] = encode(record), pin(record)
            return frames, dict(records=records, expected_digests=digests, t0_ns=self.t0, now_ns=now)

    def _check_probes(self, pair):
        # Check consistency only. These samples cannot supply a future drift bound.
        for role in ROLES:
            proof = pair["lease"][role]
            rows = self.rows[role][:3]
            record = probe_record(proof["binding"], rows)
            if (pin(record) != proof["evidence_sha256"] or rows[-1][1] > pair["prepared"]):
                raise ValueError("lease from different clock probes")
            low = self.t0 + max(row[2]-row[1] for row in rows)
            high = self.t0 + min(row[2]-row[0] for row in rows)
            left = low-proof["t0_remote_lo_ns"]
            right = proof["t0_remote_hi_ns"]-high
            if low > high or left < 0 or left != right:
                raise ValueError("lease outside original probe intersection")

    def _running(self, pair, now):
        self._fresh(now)
        if (self.collector is None or not self.collector.is_alive() or self.settled
                or self.digest != pin(pair) or now >= self.t0+CUTS["readiness"]*NS
                or len(self.rows["source"]) != len(self.rows["destination"])
                or any(self.ready[r] != (self.run,r,self.boots[r]) for r in ROLES)):
            raise ValueError("original running clock pair required")

    def signing_prefix(self, pair):
        with self._guard() as now:
            self._running(pair, now)
            if not self.barrier_issued or self.signed_prefix is not None:
                raise ValueError("single clock prefix after TLS barrier required")
            self._check_probes(pair)
            self.signed_prefix = dict(count=len(self.rows["source"]), sha256=pin(self.rows))
            return dict(self.signed_prefix)

    def acknowledge(self, pair, transcript):
        with self._guard() as now:
            self._running(pair, now)
            if self.transcript is not None or self.signed_prefix is None:
                raise ValueError("missing or duplicate clock acknowledgement")
            self._verify_signed_prefix()
            self.transcript = transcript

    def _verify_signed_prefix(self):
        if self.signed_prefix is not None:
            original = {r:self.rows[r][:self.signed_prefix["count"]] for r in ROLES}
            if pin(original) != self.signed_prefix["sha256"]:
                raise ValueError("signed clock samples replaced")

    def _fresh(self, now):
        n = len(self.rows["source"])
        if n < 3 or now >= self.t0+n*NS+BRACKET_NS:
            raise TimeoutError("incomplete or stale clock stream")

    def bind(self, pair):
        with self._guard() as now:
            self._fresh(now)
            if (self.bounds is not None or pair["run"] != self.run or pair["t0"] != self.t0
                    or not self.t0 <= pair["prepared"] <= now < self.t0+CUTS["readiness"]*NS):
                raise ValueError("wrong pair or late binding")
            self.digest = pin(pair)
            self.bounds = {}
            for role in ROLES:
                p = pair["lease"][role]
                b = p["binding"]
                if (b["run"], b["role"], b["boot"]) != (self.run, role, self.boots[role]):
                    raise ValueError("clock identity")
                if tuple(pair["roles"][role]["first_sample"]) != self.rows[role][0]:
                    raise ValueError("replaced clock anchor")
                self.bounds[role] = p["t0_remote_lo_ns"], p["t0_remote_hi_ns"]
                for row in self.rows[role]:
                    self._mapped(role, row)

    def bind_service(self, pair):
        self.bind(pair)
        with self._guard() as now:
            self._running(pair, now)
            self._check_probes(pair)

    def check(self, pair, phase):
        with self._guard() as now:
            self._fresh(now)
            if (phase not in ("readiness", "active", "local", "cleanup")
                    or self.digest != pin(pair) or now >= self.t0+CUTS[phase]*NS):
                raise ValueError("changed pair or phase expired")

    def check_readback(self, pair, role, before, after, stamps):
        """Veto stale TLS observations without changing the original mapping or schedule."""
        with self._guard() as now:
            if (self.digest != pin(pair) or role not in ROLES or type(stamps) is not list
                    or len(stamps) != 2 or any(type(v) is not int or v < 0 for v in (before, after, *stamps))
                    or not pair["prepared"] <= before < after <= now < self.t0+CUTS["readiness"]*NS
                    or after-before > BRACKET_NS or not 0 <= stamps[1]-stamps[0] <= BRACKET_NS):
                raise ValueError("invalid TLS readback bracket")
            self._fresh(now)
            self._mapped(role, (before, after, stamps[0], None, None, None, stamps[1]))

    def controller_check(self, pair, cancel):
        """Combine the existing Manager cancellation hook with XDC time, without guest I/O.

        This can veto management actions, including further sends. No successful
        return grants readiness or retracts an already delivered control frame.
        """
        if not callable(cancel):
            raise TypeError("original cancellation hook required")
        self.check(pair, "active")

        def check_cancelled():
            self.check(pair, "active")
            try:
                cancel()
            except BaseException:
                with self.lock:
                    self.failed = True
                raise
            self.check(pair, "active")

        return check_cancelled

    def readiness_barrier(self, pair, claims, read_pair):
        """Clock failures during either TLS read veto the entire single-use exchange."""
        with self._guard() as now:
            self._fresh(now)
            if (self.barrier_issued or self.digest != pin(pair)
                    or now >= self.t0+CUTS["readiness"]*NS):
                raise ValueError("one readiness barrier per original pair")
            self.barrier_issued = True

        def checked_read(deadline):
            self.check(pair, "readiness")
            result = read_pair(deadline)
            self.check(pair, "readiness")
            return result
        barrier = readiness(pair, claims, checked_read, clock=self.clock)

        def check_once():
            result = barrier()
            self.check(pair, "readiness")
            return result
        return check_once

    def pending(self):
        with self._guard() as now:
            self._fresh(now)
            if (not self.digest or self.prefix is not None or len(self.rows["source"]) < 120
                    or now >= self.t0+CUTS["publication"]*NS):
                raise ValueError("clock publication window")
            self._verify_signed_prefix()
            if self.signed_prefix is not None and self.transcript is None:
                raise ValueError("unacknowledged signed clock samples")
            self.prefix = dict(status="CLOCK_VALIDATION_PENDING", run=self.run, t0=self.t0,
                               pair_sha256=self.digest, count=len(self.rows["source"]),
                               trace_sha256=pin(self.rows), native_admission=False)
            if self.transcript is not None:
                self.prefix["transcript_sha256"] = self.transcript
            return dict(self.prefix)

    def begin_archive(self, saved, phases):
        """Call only after writing the pending receipt. Keep the existing phase owner's cutoff."""
        with self._guard() as now:
            if (not self.prefix or pin(saved) != pin(self.prefix) or self.archive_deadline is not None
                    or phases.t0 != self.t0 / NS or now >= self.t0+CUTS["publication"]*NS):
                raise ValueError("clock publication owner")
            deadline = phases.archive()
            self.archive_deadline = int(deadline*NS)
            if not now < self.archive_deadline < self.t0+(CUTS["publication"]+60)*NS:
                raise TimeoutError("archive ownership deadline")
            return deadline

    def finish(self, saved):
        with self._guard() as now:
            if (not self.settled or not self.prefix or pin(saved) != pin(self.prefix)
                    or self.archive_deadline is None or now >= self.archive_deadline):
                raise ValueError("clock completion or archive cutoff")
            self._verify_signed_prefix()
            if saved.get("transcript_sha256") != self.transcript:
                raise ValueError("changed service transcript")
            prefix = {r: self.rows[r][:saved["count"]] for r in ROLES}
            if pin(prefix) != saved["trace_sha256"]:
                raise ValueError("clock prefix replaced")
            initial = {r: (self.ready[r], self.rows[r][0]) for r in ROLES}
            result = check_coverage(initial, self.rows, self.boots, reported={
                r: self.ready[r][2] for r in ROLES}, run=self.run, t0_ns=self.t0)
            if not now <= self.clock() < self.archive_deadline:
                raise TimeoutError("clock validation overrun")
            self.finished = True
            return dict(result, pair_sha256=self.digest, trace_sha256=pin(self.rows),
                        transcript_sha256=self.transcript, future_drift_guarantee=False)
