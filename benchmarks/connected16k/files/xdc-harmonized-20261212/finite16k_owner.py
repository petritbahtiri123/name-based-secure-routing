"""Fixed guest ownership from same-process TLS observation to terminal child reap."""
from copy import deepcopy
import json
import os
from pathlib import Path
import stat
import select
import time
import subprocess
import sys
import threading

import finite16k_pair as binding
from finite16k_guest_gate import NS, TARGETS, argv_pin, check_guest_entry
from finite16k_guest_runtime import claim_once, linux_facts
from finite16k_deadline import GuestDeadline
from finite16k_service import RUN, ROLES, _identity, _channel_check, _owned_file, _send, _read, observed_policy
from finite16k_supervisor75 import Supervisor75, _reap
from finite16k_traffic import release_blockers, verify_actions
from finite16k_exchange import guest_exchange
from phases import CUTS
from finite16k_veto import GuestFeed


def validate_scope(pair, digest, release):
    if release_blockers(*release,experimental=True):
        raise ValueError("unapproved native release")
    _,data,admin,roles=release
    lease=pair["lease"]
    if (binding.pin(pair)!=digest or pair["run"]!=RUN or pair["native_admission"] is not True
            or set(pair["roles"])!=set(ROLES) or lease["native_admission"] is not True
            or lease["mode"]!="EXPERIMENTAL_XDC_LIVE_V1"
            or binding.encode(pair["clock_policy"])!=binding.encode(observed_policy())
            or pair["administrative"]["inputs_sha256"]!=admin["inputs_sha256"]
            or type(lease["reserve_ns"]) is not int or lease["reserve_ns"]<=0
            or not 0<=pair["t0"]<=pair["prepared"]<pair["t0"]+CUTS["readiness"]*NS):
        raise ValueError("unbound native pair")
    for r in ROLES:
        row,proof,fixed=pair["roles"][r],lease[r],data[r]
        lo,hi=proof["t0_remote_lo_ns"],proof["t0_remote_hi_ns"]
        end=proof["not_after_ns"]
        holder=proof["binding"]
        expected=dict(run=RUN,role=r,host=TARGETS[r][0],boot=TARGETS[r][1],service=fixed["service"],
                      argv_sha256=fixed["argv_sha256"],origin_ns=lo,readiness_ns=lo+CUTS["readiness"]*NS,
                      active_ns=lo+CUTS["active"]*NS)
        if (binding.encode(row["scope"])!=binding.encode(expected)
                or row["argv"]!=fixed["argv"] or argv_pin(row["argv"])!=fixed["argv_sha256"]
                or fixed["binary"]!=roles[r]["binary"] or fixed["service"]!=roles[r]["unit"]
                or fixed["holder_unit"]!=roles[r]["tls_unit"]
                or data["config"][r]["authority"]!="/run/"+fixed["holder_unit"].removesuffix("-expiry.service")
                or (holder["run"],holder["role"],holder["boot"],holder["unit"])!=
                    (RUN,r,TARGETS[r][1],fixed["holder_unit"])
                or any(type(x) is not int for x in (lo,hi,end))
                or not 0<=lo<=hi or proof["active_cutoff_ns"]!=expected["active_ns"]
                or proof["coverage_until_ns"]!=hi+CUTS["active"]*NS
                or end<=proof["coverage_until_ns"]+max(NS,lease["reserve_ns"])
                or not 0<=end-75*NS<=lo+pair["prepared"]-pair["t0"]):
            raise ValueError("different native scope or TLS lifetime")


def _claim(pair,role,state_fd,window):
    row=pair["roles"][role]
    scope=row["scope"]
    proof=pair["lease"][role]
    result={}
    def consume(value):
        path="/run/nbsr-load-"+RUN+"-"+role+"-tls"
        fd=os.open(path,os.O_DIRECTORY|os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
        try:
            window.check("readiness")
            binding._holder(fd,path,row,proof,role)
            value.update(pair_sha256=binding.pin(pair),pid=os.getpid(),start_ticks=binding._start_ticks(),
                         holder_invocation=proof["binding"]["invocation"])
            for target in (state_fd,fd):
                window.check("readiness")
                claim_once(target,value,ready_ns=scope["readiness_ns"])
                binding._check_claim(target,value)
            result.update(value)
        finally:
            os.close(fd)
    check_guest_entry(binding.encode(scope),binding.pin(scope),argv=row["argv"],facts=linux_facts(),
                      now_ns=window.check("readiness"),claim=consume)
    window.check("readiness")
    return result


class _Active(binding.ActiveChecks):
    """Only constructed after signed stage verification and durable paired claims."""
    def __init__(self,pair,claims,role,window,link):
        self.pair,self.claims=pair,claims
        self.role,self.window=role,window
        self.expected=binding._claim_scope(pair,claims)[role]
        self.cancel=lambda:_channel_check(link)
        self.closed=False
        self._identity()
        self.window.check("readiness")

    def postflight(self):
        try:
            self.check_cancelled()
            self._identity()
            proof=self.pair["lease"][self.role]
            row=self.pair["roles"][self.role]
            path="/run/nbsr-load-"+RUN+"-"+self.role+"-tls"
            fd=os.open(path,os.O_DIRECTORY|os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
            try:
                binding._check_claim(fd,self.claims[self.role])
                public=binding._holder(fd,path,row,proof,self.role)
            finally:
                os.close(fd)
            self.check_cancelled()
            self._identity()
            now=self.window.last_mono
            if not proof["admitted_now_lo_ns"]<=now<min(proof["active_cutoff_ns"],proof["not_after_ns"]):
                raise TimeoutError("native postflight outside holder window")
            return public
        finally:
            self.closed=True


class _EndpointProcess(subprocess.Popen):
    """Use a single kernel wait for a supervisor slice. Leave teardown unchanged."""
    def wait(self, timeout=None):
        if timeout is None or not 0 < timeout <= .05:
            return super().wait(timeout=timeout)
        end = time.monotonic() + timeout
        if self.returncode is not None:
            return self.returncode
        # Only this owner reaps the child. Until then its PID remains allocated.
        fd = os.pidfd_open(self.pid)
        try:
            select.select([fd], [], [], max(0.0, end - time.monotonic()))
        finally:
            os.close(fd)
        status = self.poll()
        if status is None:
            raise subprocess.TimeoutExpired(self.args, timeout)
        return status


class _Monitor(Supervisor75):
    """A single resource reservation. The exchange has its own independent latch."""
    def __init__(self,active,state_fd,data):
        self.active,self.role,self.state_fd=active,active.role,state_fd
        self.digest=binding.pin(active.pair)
        self.claim_digest=binding.pin(active.claims)
        self.fixed=data[self.role]
        self.authority=data["config"][self.role]["authority"]
        self.lock=threading.Lock()
        self.used=False
        self.observation=None
        self.evidence=dict(role=self.role,pair_sha256=self.digest,reaped=False,postflight=False,
                           samples=[],native_admission=False)


    def _holder(self):
        # The original CPU account starts before both readback and permit exchange.
        # Preserve it through the first child sample, including all intervening checks.
        from finite16k_manager import guard
        def check():
            self._counters.poll()
            self.active.check_cancelled()
        self._counters.poll()
        token=guard.set(check)
        try:
            stamp=super()._holder()
        finally:
            guard.reset(token)
        self._counters.poll()
        return stamp

    def resource_owner(self, host_namespaces, progress):
        """Prepare mandatory service checks before the owner obtains an endpoint."""
        from finite16k_runtime75 import Resources
        with self.lock:
            if self.used or self.observation is not None:
                raise RuntimeError("supervisor consumed")
            try:
                resources = Resources(self, host_namespaces)
                self._counters = resources.counters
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


class _Observation:
    def __init__(self,monitor):
        self.owner=monitor
        self.active,self.role=monitor.active,monitor.role
        self.digest,self.claim_digest=monitor.digest,monitor.claim_digest
        self.state_fd,self.evidence=monitor.state_fd,monitor.evidence
        self.lock=threading.Lock()
        self.used=False
        self.observation=None

    def _holder(self):
        return self.owner._holder()

    def observe(self):
        with self.lock:
            if self.used or self.observation is not None or not self.owner.used:
                raise RuntimeError("missing reservation or duplicate readback")
            active=self.active
            try:
                start=active.window.check("readiness")
                self._holder()
                row=active.pair["roles"][self.role]
                proof=active.pair["lease"][self.role]
                path=self.owner.authority
                fd=os.open(path,os.O_DIRECTORY|os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
                try:
                    binding._check_claim(fd,active.claims[self.role])
                    public=binding._holder(fd,path,row,proof,self.role)
                finally:
                    os.close(fd)
                self.owner._check()
                observation=dict(claim=active.claims[self.role],public=public,holder_pid=row["pid"],
                                 guest_bracket_ns=[start,active.window.check("readiness")])
                self.observation=binding.pin(observation)
                return observation
            except BaseException:
                active.closed=True
                raise

class _Progress:
    def __init__(self,output,validator):
        self.path=output/"peer"/"stdout"
        self.validator=validator
        self.offset=0
        self.pending=b""
        self.identity=self.origin=None

    def poll(self,guard,now):
        try:
            fd=os.open(self.path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
        except FileNotFoundError:
            if self.identity is None:
                return
            raise
        with os.fdopen(fd,"rb") as f:
            st=os.fstat(fd)
            if (not stat.S_ISREG(st.st_mode) or st.st_uid!=60002 or st.st_nlink!=1
                    or self.path.resolve(strict=True)!=self.path or not self.offset<=st.st_size<=4*1024**2):
                raise ValueError("progress file identity or extent")
            if self.identity is None:
                self.identity=(st.st_dev,st.st_ino)
                guard.monitor_progress=True
                guard.last_progress=[now]
            if self.identity!=(st.st_dev,st.st_ino):
                raise ValueError("progress file replaced")
            f.seek(self.offset)
            chunk=f.read(65537)
        if len(chunk)>65536:
            raise ValueError("progress backlog")
        self.offset+=len(chunk)
        lines=(self.pending+chunk).split(b"\n")
        self.pending=lines.pop()
        if len(self.pending)>8192:
            raise ValueError("overlong progress line")
        for line in lines:
            row=json.loads(line)
            schema=row.get("schema")
            if schema=="nbsr-origin-monotonic-v1":
                lo,hi,a,b=(row[k] for k in ("origin_lo_ns","origin_hi_ns","sample_before_ns","sample_after_ns"))
                if (self.origin is not None or any(type(v) is not int for v in (lo,hi,a,b))
                        or not 0<=lo<=hi<=b or not 0<=b-a==hi-lo<=1_000_000):
                    raise ValueError("invalid progress origin")
                self.origin=row
            elif schema=="nbsr-b5-grouped-progress-v1":
                self.validator.accept(row)
                if row["completed"]>guard.completed[0]:
                    guard.progress(0,row["completed"],now)
            elif schema=="nbsr-b5-grouped-final-v1":
                self.validator.finish(row)
            elif row.get("event")=="p2a_progress":
                if schema!="nbsr-b5-progress-v1" or row["errors"]!=0 or row["timeouts"]!=0:
                    raise ValueError("progress integrity")
                guard.progress(0,row["completed_total"],now)


def _execute(monitor,link,host_namespaces,progress,selected,checkout,grant):
    """Arm resource guards before observing TLS, then transfer the same pipes exactly once."""
    active=monitor.active
    child=None
    try:
        supervise=monitor.resource_owner(host_namespaces,progress)
        observer=_Observation(monitor)
        digest=guest_exchange(observer,link,**grant)
        if (not observer.used or not monitor.used or active.closed
                or digest!=monitor.evidence["traffic_statement_sha256"]):
            raise ValueError("missing paired permit confirmation")
        expected=dict(run=RUN,role=active.role,traffic_sha256=digest,pair_sha256=monitor.digest)
        if _owned_file(monitor.state_fd,"traffic-release.claim",1024)!=binding.encode(expected):
            raise ValueError("different persisted permit")
        _channel_check(link)
        feed=GuestFeed(monitor,link,grant["release"],digest)
        argv=monitor.fixed["argv"]
        row=active.pair["roles"][active.role]
        if argv!=row["argv"] or argv_pin(argv)!=row["scope"]["argv_sha256"]:
            raise ValueError("changed endpoint argv")
        end=row["scope"]["active_ns"]
        env=dict(PATH=str(Path(sys.executable).parent)+":/usr/bin:/bin",PYTHONPATH=str(checkout),
                 PYTHONDONTWRITEBYTECODE="1",PYTHONNOUSERSITE="1",GIT_OPTIONAL_LOCKS="0",
                 BENCHMARK_DEADLINE_MONOTONIC=str(end/NS))
        if not os.path.samefile(Path(sys.executable).parent/"python3",sys.executable):
            raise ValueError("unexpected python executable")
        os.set_blocking(link._stdin.fileno(),True)
        reader,writer=os.pipe()
        with os.fdopen(reader,"rb",buffering=0) as control, os.fdopen(writer,"wb",buffering=0) as relay:
            feed.arm(relay.fileno())
            monitor._holder()
            feed.check()
            if end-active.window.check("readiness")<=23*NS:
                raise TimeoutError("insufficient remaining workload window")
            child=_EndpointProcess(argv,executable=sys.executable,cwd=selected,env=env,
                                   stdin=control,stdout=link._stdin,stderr=sys.stderr,close_fds=True)
            control.close()
            report=supervise(child)
            report["paired_veto_v1"]=feed.finish()
        if not report["reaped"] or not report["postflight"] or report["exit"]!=0:
            raise RuntimeError("unsettled endpoint")
        return report
    finally:
        active.closed=True
        if child is not None and child.poll() is None:
            _reap(child)


def serve(pair,digest,role,release,link,state_fd,host_namespaces,selected,progress,grant):
    """Only the pinned stage loader supplies release, namespace evidence and verification keys."""
    pair,release,grant=deepcopy((pair,release,grant))
    validate_scope(pair,digest,release)
    if set(grant)!={"public","readback_public","stages","actions","authorization"}:
        raise ValueError("wrong grant fields")
    verify_actions(pair,release[3],grant["stages"],grant["actions"],grant["public"],
                   release[2],grant["authorization"])
    if grant["authorization"]["statement"]["readback_public"]!=grant["readback_public"].hex():
        raise ValueError("changed initial service key")
    grant["release"]=release
    data=release[1]
    window=GuestDeadline(pair["roles"][role])
    window.check("readiness")
    _channel_check(link)
    _identity(role,data[role])
    claim=_claim(pair,role,state_fd,window)
    cutoff=pair["roles"][role]["scope"]["readiness_ns"]
    _send(link,claim,cutoff)
    claims=_read(link,cutoff)
    if binding.encode(claims[role])!=binding.encode(claim):
        raise ValueError("replaced service claim")
    active=_Active(pair,claims,role,window,link)
    monitor=_Monitor(active,state_fd,data)
    checkout=Path(data["config"][role]["checkout"])
    return _execute(monitor,link,host_namespaces,progress,selected,checkout,grant)
