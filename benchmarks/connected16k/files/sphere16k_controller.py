"""One-shot XDC side of the native exchange. Guest state stays owned by UID 60002."""
from copy import deepcopy
import os
import stat
from hashlib import sha256
from finite16k_exchange import PairedIssuer, _collect_readback, _ack
from finite16k_traffic import (DOMAIN, _verify, _authorized_statement, release_blockers,
                               verify_actions, exchange_release, _check_links, _action_digest)
from finite16k_service import RUN, INPUT_SHA, _read, _send, NS
from finite16k_pair import pin, encode, ROLES, _claim_scope
from holder_pipe_transport import HolderPipe
from phases import CUTS
import launch_sphere16k_75 as launch


def _owner(fd):
    s=os.fstat(fd)
    if (not stat.S_ISDIR(s.st_mode) or stat.S_IMODE(s.st_mode)!=0o700
            or (os.getuid(),os.geteuid(),s.st_uid)!=(60001,60001,60001)
            or s.st_gid!=os.getegid() or s.st_nlink<1):
        raise ValueError("original XDC private directory required")


def _read_marker(fd,name):
    _owner(fd)
    flags=os.O_NOFOLLOW|os.O_RDONLY|os.O_CLOEXEC|os.O_NONBLOCK
    with os.fdopen(os.open(name,flags,dir_fd=fd),"rb") as f:
        st=os.fstat(f.fileno())
        if (not stat.S_ISREG(st.st_mode) or st.st_nlink!=1 or not 0<st.st_size<=1024
                or (st.st_uid,st.st_gid,stat.S_IMODE(st.st_mode))!=(60001,os.getegid(),0o600)):
            raise ValueError("XDC claim ownership")
        raw=f.read(1025)
        if len(raw)!=st.st_size:
            raise ValueError("XDC claim extent")
        return raw


def _burn(fd,name,row,*,ready_ns,clock):
    _owner(fd)
    raw=encode(row)
    if (name not in ("load-entry.claim","readback.claim","traffic-release.claim")
            or row["run"]!=RUN or row["role"]!="xdc" or len(raw)>1024):
        raise ValueError("XDC claim scope")
    if clock()>=ready_ns:
        raise TimeoutError("XDC claim expired")
    flags=os.O_WRONLY|os.O_EXCL|os.O_CREAT|os.O_NOFOLLOW|os.O_CLOEXEC
    with os.fdopen(os.open(name,flags,0o600,dir_fd=fd),"wb") as f:
        if f.write(raw)!=len(raw):
            raise OSError("short XDC claim")
        f.flush()
        os.fsync(f.fileno())
    os.fsync(fd)
    if _read_marker(fd,name)!=raw:
        raise ValueError("changed XDC claim")
    if clock()>=ready_ns:
        raise TimeoutError("late XDC claim")


class ControllerIssuer(PairedIssuer):
    """Same two signatures and clock checks, with controller-owned durable state."""
    def issue(self, fd, pair, claims, readback, stages, actions, authorization):
        if os.getpid()!=self._owner:
            raise ValueError("different XDC process")
        with self._lock:
            key,self._key=self._key,None
        if key is None:
            raise ValueError("traffic issuer consumed")
        from launch_sphere16k_75 import _administrative_inputs
        pair,claims,readback,stages,actions,authorization=deepcopy(
            (pair,claims,readback,stages,actions,authorization))
        if pin(pair)!=self._pair:
            raise ValueError("different XDC pair")
        expected=_authorized_statement(pair,claims,readback,stages,actions,self.public,
                                      _administrative_inputs(experimental=True),authorization)
        session=self._session
        watch=session.watch
        cutoff=watch.t0+CUTS["readiness"]*1_000_000_000
        digest=pin(readback)
        def check():
            session.check_active(pair,digest)
            watch.check(pair,"readiness")
            if (session.watch is not watch or encode(watch.signed_prefix)!=encode(readback["clocks"])
                    or watch.clock()>=cutoff):
                raise ValueError("changed XDC clock or expired readiness")
        check()
        marker=dict(run=RUN,role="xdc",transcript_sha256=digest,native_admission=False)
        if _read_marker(fd,"readback.claim")!=encode(marker):
            raise ValueError("different XDC readback")
        _burn(fd,"traffic-release.claim",dict(run=RUN,role="xdc",traffic_sha256=pin(expected),
                               pair_sha256=self._pair),ready_ns=cutoff,clock=watch.clock)
        check()
        frame=dict(statement=expected,signature=key.sign(DOMAIN+encode(expected)).hex())
        _verify(frame,expected,self.public)
        check()
        return frame


def continue_xdc(issuer, links, fd, pair, claims, stages, actions, authorization):
    """Collect the original observations and keep both channels open through release."""
    from launch_sphere16k_75 import _administrative_inputs
    session=issuer._session
    watch=session.watch
    checked=False
    try:
        pair,claims,stages,actions,authorization=deepcopy((pair,claims,stages,actions,authorization))
        links=dict(links)
        release=_administrative_inputs(experimental=True)
        if release_blockers(*release,experimental=True):
            raise ValueError("no approved traffic release")
        verify_actions(pair,release[3],stages,actions,issuer.public,release[2],authorization)
        cutoff=watch.t0+CUTS["readiness"]*NS
        _check_links(issuer,links,pair)
        checked=True
        readback=_collect_readback(watch,pair,claims,links,cutoff)
        _authorized_statement(pair,claims,readback,stages,actions,issuer.public,release,authorization)
        if (watch.transcript is not None or watch.signed_prefix is None
                or encode(readback["clocks"])!=encode(watch.signed_prefix)):
            raise ValueError("missing or consumed original signed clock prefix")
        if (authorization["statement"]["readback_public"]!=issuer.readback_public.hex()
                or watch.digest!=pin(pair) or not watch.barrier_issued):
            raise ValueError("missing bound readback signer or TLS barrier")
        signature=issuer.sign_readback(readback)
        for role in ROLES:
            _check_links(issuer,links,pair)
            reply=dict(status="XDC_READBACK_ONLY",native_admission=False,
                       request_sha256=readback["requests"][role])
            _send(links[role],dict(statement=readback,signature=signature,reply=reply),cutoff)
        for role in ROLES:
            ack=_read(links[role],cutoff)
            if encode(ack)!=encode(_ack(role,claims,readback)):
                raise ValueError("unconfirmed paired readback")
        _check_links(issuer,links,pair)
        watch.acknowledge(pair,pin(readback))
        session.check_active(pair,pin(readback))
        _burn(fd,"readback.claim",dict(run=RUN,role="xdc",transcript_sha256=pin(readback),
                                       native_admission=False),ready_ns=cutoff,clock=watch.clock)
        return exchange_release(issuer,links,fd,pair,claims,readback,stages,actions,authorization)
    except BaseException as failure:
        issuer.close()
        session._abort()
        if checked:
            for link in links.values():
                try:
                    link.close_input()
                except OSError as error:
                    failure.add_note("service channel closure unconfirmed: "+type(error).__name__)
        raise



class NativePair:
    """One XDC session owns staging, both service pipes and the handoff to Manager."""
    def __init__(self,session,authority,pair,state_fd):
        from sphere16k_session import current_native
        from finite16k_owner import validate_scope
        self.session=session
        self.pair=deepcopy(pair)
        self.fd=state_fd
        self.claims={}
        self.used=False
        self.issuer=None
        try:
            package=current_native()
            if type(session) is not launch.ObservedSession or package is None:
                raise ValueError("original observed XDC session required")
            release=package.check()
            digest=pin(self.pair)
            validate_scope(self.pair,digest,release)
            watch=session.watch
            self.cutoff=watch.t0+CUTS["readiness"]*NS
            self.check()
            _burn(state_fd,"load-entry.claim",dict(run=RUN,role="xdc",pair_sha256=digest,
                  inputs_sha256=INPUT_SHA,native_admission=False),ready_ns=self.cutoff,clock=watch.clock)
            self.issuer=issuer=ControllerIssuer(session,self.pair)
            self.specs=release[3]
            self.args={r:("--role",r,"--pair-sha256",digest,"--xdc-public",issuer.readback_public.hex())
                       for r in ROLES}
            self.raw={r:launch._control_stage(self.pair,r,self.specs[r],self.args[r]) for r in ROLES}
            self.stages,self.actions,self.authorization=authority.authorize(issuer,self.pair,self.raw)
            self.veto=authority.take_veto(package)
            self.check()
        except BaseException:
            self.abort()
            raise

    def abort(self):
        self.used=True
        if hasattr(self,"veto"):
            self.veto.close()
        self.session._abort()
        if self.issuer is not None:
            self.issuer.close()

    def check(self):
        s=self.session
        if (s.stop.is_set() or any(v.is_set() for v in s.veto.values())
                or s.thread is not s.watch.collector or not s.thread.is_alive()
                or set(s.processes)!=set(ROLES) or any(p.poll() is not None for p in s.processes.values())):
            raise InterruptedError("lost original clock streams")
        s.watch.check(self.pair,"readiness")

    def installation(self,role):
        try:
            self.check()
            if self.used or sha256(self.raw[role]).hexdigest()!=self.stages[role]:
                raise ValueError("changed or consumed control stage")
            spec=self.specs[role]["actions"]["start_endpoint"]
            argv=[*spec["systemd"],"--",*spec["program"],*self.args[role][2:]]
            if _action_digest(argv)!=self.actions[role]["start_endpoint"]:
                raise ValueError("different service command")
            verify_actions(self.pair,self.specs,self.stages,self.actions,self.issuer.public,
                           launch._administrative_inputs(experimental=True)[2],self.authorization)
            return self.raw[role],encode(self.authorization),argv
        except BaseException:
            self.abort()
            raise

    def connect(self,children):
        links={}
        try:
            self.check()
            if self.used or set(children)!=set(ROLES):
                raise ValueError("missing or consumed endpoints")
            self.used=True
            streams=[f.fileno() for child in children.values() for f in (child.stdin,child.stdout)]
            if (len(set(streams))!=4 or any(child.poll() is not None for child in children.values())
                    or any(child in self.session.processes.values() for child in children.values())):
                raise ValueError("different dedicated endpoints required")
            for r,child in children.items():
                links[r]=launch._WatchedLink(self.session,self.pair,HolderPipe(child.stdin,child.stdout))
            _check_links(self.issuer,links,self.pair)
            for r in ROLES:
                self.claims[r]=_read(links[r],self.cutoff)
            self.scope=_claim_scope(self.pair,self.claims)
            for r in ROLES:
                _send(links[r],self.claims,self.cutoff)
            self.traffic=continue_xdc(self.issuer,links,self.fd,self.pair,self.claims,
                                      self.stages,self.actions,self.authorization)
            _check_links(self.issuer,links,self.pair)
            for v in links.values():
                if v.link._pending:
                    raise ValueError("unsolicited endpoint bytes before release")
                for f in (v.link._stdin,v.link._stdout):
                    os.set_blocking(f.fileno(),True)
            self.transcript=self.session.watch.transcript
            self.session.check_active(self.pair,self.transcript)
            self.check()
            return self.traffic
        except BaseException:
            self.abort()
            for v in links.values():
                try:
                    v.close_input()
                except (ValueError,OSError):
                    pass
            raise
        finally:
            self.issuer.close()
