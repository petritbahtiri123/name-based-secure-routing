"""75 s TLS lifetime supervisor for an owned finite endpoint.

This monitor cannot create launch authority or start a worker. The service owns
the child, its cgroup and independent cleanup. Reaping a child is not VM cleanup.
"""
import os
from pathlib import Path
import subprocess
from threading import Lock

import finite16k_pair as binding
from finite16k_guest_runtime import read_cgroup
from finite16k_guest_gate import NS
from phases import CUTS


def _child_identity(child, role, row):
    root = Path("/proc")/str(child.pid)
    raw = (root/"stat").read_bytes()
    head, sep, tail = raw.rpartition(b") ")
    fields = tail.split()
    if (not sep or len(raw)>4096 or not head.startswith(str(child.pid).encode()+b" (")
            or len(fields)<20 or int(fields[1]) != os.getpid() or int(fields[19]) <= 0
            or role != row["scope"]["role"]
            or read_cgroup((root/"cgroup").read_bytes()) != "/system.slice/"+row["scope"]["service"]):
        raise ValueError("endpoint process identity")
    expected = b"\0".join(os.fsencode(v) for v in row["argv"])+b"\0"
    with (root/"cmdline").open("rb") as f:
        if f.read(len(expected)+1) != expected:
            raise ValueError("endpoint command changed")
    return child.pid, int(fields[19])


def _reap(child):
    # No grace for continued work after uncertainty. Only the owned Popen is signalled.
    if child.poll() is None:
        child.kill()
    return child.wait(timeout=1)


class Supervisor75:
    def __init__(self, active, raw, state_fd):
        self.active = active
        self.role = active.role
        self.digest = binding.pin(active.pair)
        self.claim_digest = binding.pin(active.claims)
        from finite16k_service import inputs, validate_pair
        data = inputs(raw)
        validate_pair(data, active.pair, self.digest)
        self.fixed = data[self.role]
        self.authority = data["config"][self.role]["authority"]
        self.state_fd = state_fd
        self.lock = Lock()
        self.used = False
        self.observation = None
        self.evidence = dict(role=self.role, pair_sha256=self.digest,
                             reaped=False, postflight=False, samples=[], native_admission=False)

    def _check(self):
        a = self.active
        if binding.pin(a.pair) != self.digest or binding.pin(a.claims) != self.claim_digest:
            raise ValueError("supervisor scope changed")
        a.check_cancelled()
        a._identity()
        binding._check_claim(self.state_fd, a.claims[self.role])
        a.window.check("active")
        return a.window.last_mono

    def _holder(self):
        a = self.active
        row = a.pair["roles"][self.role]
        proof = a.pair["lease"][self.role]
        self._check()
        from finite16k_service import _identity
        _identity(self.role, self.fixed)
        fd = os.open(self.authority,
                     os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            binding._check_claim(fd, a.claims[self.role])
            path = "/run/"+self.fixed["holder_unit"].removesuffix("-expiry.service")
            binding._holder(fd, path, row, proof, self.role)
        finally:
            os.close(fd)
        return self._check()

    def observe(self):
        """Produce the original same-process TLS observation inside the XDC bracket."""
        with self.lock:
            if self.used or self.observation is not None:
                raise RuntimeError("supervisor readback already attempted")
            try:
                self._check()
                a = self.active
                start = a.window.check("readiness")
                observed = binding.refresh_guest(a.pair, self.digest, self.role,
                                                 self.fixed["argv"], a.claims[self.role])
                observed["guest_bracket_ns"] = [start, a.window.check("readiness")]
                self.observation = binding.pin(observed)
                return observed
            except BaseException:
                self.used = True
                self.active.closed = True
                raise

    def confirm_readback(self, statement):
        """Recheck the original holder after signature verification and before ACK."""
        with self.lock:
            if self.used or self.observation is None:
                raise RuntimeError("missing or consumed observation")
            self.used = True
            try:
                if (statement["native_admission"] is not False
                        or statement["pair_sha256"] != self.digest
                        or statement["claims_sha256"] != self.claim_digest
                        or statement["observations"][self.role] != self.observation):
                    raise ValueError("supervisor readback scope")
                self.active.window.check("readiness")
                self._holder()
                self.active.window.check("readiness")
                self.evidence["transcript_sha256"] = binding.pin(statement)
                return self.evidence["transcript_sha256"]
            except BaseException:
                self.active.closed = True
                raise

    def resource_owner(self, host_namespaces, progress):
        """Prepare mandatory service checks before the owner obtains an endpoint."""
        from finite16k_runtime75 import Resources
        with self.lock:
            if self.used or self.observation is not None:
                raise RuntimeError("supervisor consumed")
            try:
                resources = Resources(self, host_namespaces)
                if self.role == "source" and not callable(getattr(progress, "poll", None)):
                    raise ValueError("source progress observer required")
                self.active.window.check("readiness")
                if self.role == "source" and os.sched_getaffinity(0) != {0,1}:
                    raise ValueError("support affinity changed")
                resources.security_snapshot(self.role)
                self._holder()
                resources.counters.poll()
                row = resources.sample(self.role)
                resources.guard.sample(**{k:v for k,v in row.items() if k != "cpu_max"})
                self.active.window.check("readiness")
                self._holder()
                self.evidence["initial_resources"] = row
                self.used = True
            except BaseException:
                self.active.closed = True
                self.used = True
                raise
        consumed = False

        def monitor(child):
            nonlocal consumed
            with self.lock:
                if consumed:
                    raise RuntimeError("owned monitor consumed")
                consumed = True
            return self._supervise(child, counters=resources.counters, progress=progress,
                                   guard=resources.guard, sample=resources.sample,
                                   security_snapshot=resources.security_snapshot)
        return monitor

    def supervise(self, child, *, counters, progress, guard, sample, security_snapshot):
        """Monitor an existing dedicated child with the original counter and resource guards."""
        with self.lock:
            if self.used or self.observation is not None:
                raise RuntimeError("supervisor consumed")
            self.used = True
        return self._supervise(child, counters=counters, progress=progress, guard=guard,
                               sample=sample, security_snapshot=security_snapshot)

    def _supervise(self, child, *, counters, progress, guard, sample, security_snapshot):
        if not isinstance(child, subprocess.Popen) or child.pid <= 0:
            raise ValueError("owned endpoint process required")
        a = self.active
        role = self.role
        row = a.pair["roles"][role]
        try:
            identity = _child_identity(child, role, row)
            self.evidence.update(pid=identity[0], start_ticks=identity[1])
            a.window.check("readiness")
            security_snapshot(role)
            started = self._holder()
            self.evidence.update(started_ns=started, active_cutoff_ns=row["scope"]["active_ns"])
            a.window.check("readiness")
            end = row["scope"]["active_ns"]
            if (end != a.window.origin+CUTS["active"]*NS or
                    end-started <= 23*NS):
                raise TimeoutError("full fixed workload does not fit")
            due = started
            while True:
                now = self._check()
                if child.poll() is not None:
                    break
                counters.poll()
                if now >= due:
                    if now-due >= NS:
                        raise TimeoutError("missed resource sample")
                    if _child_identity(child, role, row) != identity:
                        raise ValueError("endpoint replaced")
                    if role == "source" and os.sched_getaffinity(0) != {0,1}:
                        raise ValueError("support affinity changed")
                    sample_row = sample(role)
                    self.evidence["samples"].append(dict(sample_row))
                    if sample_row["cpu_max"] != "100000 100000":
                        raise ValueError("wrong CPU quota")
                    if role == "source":
                        progress.poll(guard, sample_row["now"])
                    guard.sample(**{k:v for k,v in sample_row.items() if k != "cpu_max"})
                    if self._holder()-due >= NS:
                        raise TimeoutError("overrun during resource sample")
                    due += NS
                remaining = end-self._check()
                if remaining <= 0:
                    raise TimeoutError("active cutoff")
                try:
                    child.wait(timeout=min(.05, remaining/NS))
                except subprocess.TimeoutExpired:
                    pass
            if child.returncode != 0 or due == started:
                raise RuntimeError("endpoint failed or exited before monitoring")
            counters.poll(force=True)
            if role == "source":
                progress.poll(guard, self._check()/NS)
                if (not progress.origin or started > progress.origin["origin_lo_ns"]
                        or os.sched_getaffinity(0) != {0,1}):
                    raise ValueError("source origin or affinity")
            self.evidence["counter_trace"] = counters.result()
            if role == "source":
                self.evidence["progress_origin"] = dict(progress.origin)
            security_snapshot(role)
            self._check()
            a.postflight()
            self.evidence["postflight"] = True
        except BaseException as exc:
            self.evidence["failure"] = type(exc).__name__
            raise
        finally:
            a.closed = True
            try:
                self.evidence["exit"] = _reap(child)
                self.evidence["reaped"] = True
            except BaseException as exc:
                self.evidence["reap_failure"] = type(exc).__name__
                raise
            finally:
                if "counter_trace" not in self.evidence:
                    try:
                        self.evidence["counter_trace"] = counters.result()
                    except Exception as exc:
                        self.evidence["counter_failure"] = type(exc).__name__
        return dict(self.evidence)
