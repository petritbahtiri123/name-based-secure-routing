"""XDC owner of the assigned, single-attempt connected pair."""
import json
from contextlib import contextmanager
import os
from pathlib import Path
import time
import traceback
import subprocess
import sys,select,secrets

import launch_sphere16k_75 as launch
from finite16k_pair import _claim_scope,pin
from holder_pipe_transport import HolderPipe
from phases import Phases
from sphere16k_session import AdministrativeKey
from sphere16k_routes_live import Routes,both,require
from sphere16k_provision import provision,stage_payload
from sphere16k_result import save,settle
from sphere16k_relay import relay

NS=10**9
ROLES=launch.ROLES


def describe(error):
    return dict(kind=type(error).__name__,where=[[Path(f.filename).name,f.lineno,f.name]
                for f in traceback.extract_tb(error.__traceback__)[-7:]])


class ClockPipe(HolderPipe):
    """Preserve the last read outcome on each dedicated clock pipe, never its contents."""
    last_read=None

    def read_line(self,cutoff_ns):
        try:
            line=super().read_line(cutoff_ns)
        except TimeoutError:
            self.last_read=(cutoff_ns,"timeout")
            raise
        except EOFError:
            self.last_read=(cutoff_ns,"eof")
            raise
        except Exception:
            self.last_read=(cutoff_ns,"read_error")
            raise
        self.last_read=(cutoff_ns,"line_received")
        return line


def failed_sample(session):
    """Identify the first reported timeout after teardown, without logging frame contents."""
    from holder_clock_lane import sample,BRACKET_NS
    if not isinstance(session.error,TimeoutError):
        return None
    for frame,_ in traceback.walk_tb(session.error.__traceback__):
        if frame.f_code is not sample.__code__:
            continue
        fields=frame.f_locals
        roles=[r for r in ROLES if fields.get("link") is session.links[r]]
        index=fields.get("index")
        before=fields.get("before")
        if len(roles)!=1 or type(index) is not int or not 0<=index<128 or type(before) is not int:
            return None
        target=session.watch.t0+index*NS
        if fields.get("not_before")==target and fields.get("cutoff")==target+BRACKET_NS:
            detail=dict(role=roles[0],index=index,dispatch_delay_ns=before-target,
                        bracket_ns=BRACKET_NS)
            # Only inspect the original timeout after the session has stopped.
            # No descriptor, stream bytes or additional clock reads are recorded.
            from holder_pipe_transport import _wait
            for inner,_ in traceback.walk_tb(session.error.__traceback__):
                if inner.f_code is not _wait.__code__:
                    continue
                wait=inner.f_locals
                remaining=wait.get("remaining")
                if (wait.get("deadline")==target+BRACKET_NS and wait.get("writing") is False
                        and type(remaining) is int and 0<remaining<=BRACKET_NS
                        and type(wait.get("readable")) is list):
                    detail["read_wait_budget_ns"]=remaining
                    detail["read_ready_on_return"]=bool(wait["readable"])
            return detail
    return None


@contextmanager
def clock_failure(session,record):
    """Read only after session exit. Don't copy exception messages or partial wire data."""
    try:
        yield
    except BaseException:
        alive=session.thread.is_alive()
        info=record["clock_diagnostic"]={"collector_alive":alive}
        if not alive:
            watch=session.watch
            info.update(failed=watch.failed,finished=watch.finished,
                        rounds={r:len(watch.rows[r]) for r in ROLES},
                        last_xdc_delta_ns=watch.last-watch.t0 if watch.last else None)
            if session.error is not None:
                info["collector_error"]=describe(session.error)
                try:
                    # Only retain XDC timing from accepted rounds after the collector stops.
                    # These deltas cannot stand in for the validated paired clock record.
                    from holder_clock_lane import BRACKET_NS
                    reads={}
                    for role in ROLES:
                        link=session.links[role]
                        if type(link) is ClockPipe and link.last_read is not None:
                            deadline,status=link.last_read
                            index,remainder=divmod(deadline-watch.t0-BRACKET_NS,NS)
                            if remainder==0 and 0<=index<128:
                                reads[role]=dict(index=index,status=status)
                    if reads:
                        info["last_reads"]=reads
                    timings={}
                    for role in ROLES:
                        timings[role]=[]
                        for index,row in enumerate(watch.rows[role]):
                            before,after=row[:2]
                            delay=before-watch.t0-index*NS
                            if type(before) is not int or type(after) is not int or not 0<=delay<after-watch.t0-index*NS<=BRACKET_NS:
                                raise ValueError("invalid clock timing")
                            timings[role].append([delay,after-before])
                    info["accepted_dispatch_and_elapsed_ns"]=timings
                except Exception:
                    pass
                try:
                    detail=failed_sample(session)
                except Exception:
                    detail=None  # Optional diagnostics must never mask the original veto.
                if detail is not None:
                    info["failed_sample"]=detail
        raise


def cleanup(routes,owner,t0,r):
    scope=dict(routes.scope(r),op="observe",mounts=routes.baseline[r]["mounts"])
    if r in routes.stages:
        scope["stage"]=routes.stages[r]
    if owner and set(owner.claims)==set(ROLES):
        scope.update(expected=_claim_scope(owner.pair,owner.claims)[r],
                     deadline=owner.pair["lease"][r]["t0_remote_lo_ns"]+119*NS)
    def read():
        return routes.fetch(r,"sphere16k_observe.py",scope,seconds=7)
    row=read()
    for index,op in enumerate(("stop_endpoint","stop_tls")):
        state=row["units"][index]
        if state["ActiveState"]=="active":
            invocation=routes.tls.get(r,{}).get("invocation") if index else scope.get("expected",{}).get("invocation")
            if invocation and invocation==state["InvocationID"]:
                proc=routes.root(r,min(t0+110,time.monotonic()+10),op,invocation)
                routes.action(r,op,proc,invocation=invocation)
                row=read()
    if scope.get("stage") and "receipts" in row:
        if not row["units_absent"]:
            return row
        if "owner-final.json" in row["receipts"]:
            scope["report_hash"]=row["receipts"]["owner-final.json"]["report_sha256"]
            report=routes.python(r,"sphere16k_observe.py",dict(scope,op="report"),7)
            proc=subprocess.run(report,stdin=subprocess.DEVNULL,capture_output=True,timeout=10)
            require(proc.returncode==0 and not proc.stderr and 0<len(proc.stdout)<=2097152,
                    "missing owner report")
            data=json.loads(proc.stdout)
            require(pin(data)==scope["report_hash"] and data["role"]==r
                    and data["pair_sha256"]==pin(owner.pair),"owner report mismatch")
            save(routes.root_path/(r+"-owner-report.json"),data)
        scope.update(op="retire",receipt_hash=pin(row["receipts"]))
        save(routes.root_path/(r+"-receipts.json"),row)
        try:
            retired=read()
            row["control_removed"]=retired==dict(role=r,control_removed=True)
        except BaseException as error:
            row["retire_error"]=describe(error)
    return row


def execute(routes,authority,guests,root,state_fd,record):
    routes.root_path=root
    worker=routes.routes.Worker("00000000-0000-4000-8000-000000000003")
    record["phase"]="prepare-hosts"
    roots=both(lambda r:routes.root(r,time.monotonic()+12,"start_tls"))
    clocks=both(routes.clock)
    links={r:ClockPipe(p.stdin,p.stdout) for r,p in clocks.items()}
    t0=worker.check()+4*NS
    session=launch.ObservedSession(t0,links,clocks)
    owner=None
    with clock_failure(session,record),session:
        while time.monotonic_ns()<t0:
            if session.stop.wait(.01):
                raise RuntimeError("clock startup failed")
        phases=Phases(t0/NS)
        record.update(phase="tls",t0=t0)
        try:
            require(session.watch.ready and not session.watch.failed,"unready clock channels")
            channels=both(lambda r:routes.start_tls(r,roots[r]))
            record.update(phase="provision",holders=routes.tls)
            owner=provision(session,authority,routes.package,guests,{r:v[0] for r,v in channels.items()},
                            {r:v[2] for r,v in channels.items()},state_fd,(launch.ROOT/"sign_public.py").read_bytes())
            for _,proc,link in channels.values():
                require(proc.wait(timeout=2)==0 and not link._pending and not proc.stdout.read(1)
                        and not proc.stderr.read(1),"TLS channel settlement")
            save(root/"pair.json",owner.pair)
            save(root/"authorization.json",owner.authorization)
            record.update(phase="stage",pair_sha256=pin(owner.pair))
            payload={r:stage_payload(owner,r) for r in ROLES}
            both(lambda r:routes.install(r,payload[r]))
            owner.check()
            save(root/"deployment.json",routes.stages)
            record["phase"]="endpoint-login"
            admins=both(lambda r:routes.root(r,phases.end("readiness"),"start_endpoint"))
            owner.check()
            for r in ROLES:
                require(owner.installation(r)[2]==payload[r][2],"endpoint command replaced")
            record.update(phase="exchange",service_dispatch=True,traffic_started=None)
            children=both(lambda r:routes.action(r,"start_endpoint",admins[r],argv=payload[r][2]))
            record["phase"]="relay"
            report=relay(owner,root,phases,children)
            record.update(phase="cleanup",traffic_started=True)
            save(root/"relay.json",report)
        finally:
            if owner is not None:
                owner.veto.close()
                record.update(claims=owner.claims,permit=getattr(owner,"traffic",None))
            def observe(r):
                try:
                    return cleanup(routes,owner,t0/NS,r)
                except BaseException as exc:
                    return dict(error=describe(exc))
            observed=both(observe)
            record["observation"]=observed
            save(root/"observation.json",observed)
        record["phase"]="validation"
        return settle(root,routes,owner,report,observed,phases)


def run(routes_module,archive,*,previous=None):
    from sphere16k_attempt import PARENT,SECOND,THIRD,FOURTH,FIFTH,SIXTH,SEVENTH,EIGHTH,NINTH,TENTH,ELEVENTH,TWELFTH,THIRTEENTH,FOURTEENTH,FIFTEENTH,SIXTEENTH,SEVENTEENTH,EIGHTEENTH,NINETEENTH,TWENTIETH,TWENTYFIRST,TWENTYSECOND,TWENTYTHIRD,TWENTYFOURTH,TWENTYFIFTH,TWENTYSIXTH,TWENTYSEVENTH,TWENTYEIGHTH,OLD_KEY,SECOND_KEY,THIRD_KEY,FOURTH_KEY,FIFTH_KEY,SIXTH_KEY,SEVENTH_KEY,EIGHTH_KEY,NINTH_KEY,TENTH_KEY,ELEVENTH_KEY,TWELFTH_KEY,THIRTEENTH_KEY,FOURTEENTH_KEY,FIFTEENTH_KEY,SIXTEENTH_KEY,SEVENTEENTH_KEY,EIGHTEENTH_KEY,NINETEENTH_KEY,TWENTIETH_KEY,TWENTYFIRST_KEY,TWENTYSECOND_KEY,TWENTYTHIRD_KEY,TWENTYFOURTH_KEY,TWENTYFIFTH_KEY,TWENTYSIXTH_KEY,TWENTYSEVENTH_KEY,TWENTYEIGHTH_KEY,reserve
    from hashlib import sha256
    if previous not in (None,PARENT,SECOND,THIRD,FOURTH,FIFTH,SIXTH,SEVENTH,EIGHTH,NINTH,TENTH,ELEVENTH,TWELFTH,THIRTEENTH,FOURTEENTH,FIFTEENTH,SIXTEENTH,SEVENTEENTH,EIGHTEENTH,NINETEENTH,TWENTIETH,TWENTYFIRST,TWENTYSECOND,TWENTYTHIRD,TWENTYFOURTH,TWENTYFIFTH,TWENTYSIXTH,TWENTYSEVENTH,TWENTYEIGHTH):
        raise ValueError("unexpected prior attempt")
    root=Path.home()/("nbsr-single16k-"+launch.RUN)
    if previous is None:
        root.mkdir(mode=0o700)
    else:
        root=reserve(root,xdc=True,previous=previous)
    lineage=dict(attempt={None:1,PARENT:2,SECOND:3,THIRD:4,FOURTH:5,FIFTH:6,SIXTH:7,SEVENTH:8,EIGHTH:9,NINTH:10,TENTH:11,ELEVENTH:12,TWELFTH:13,THIRTEENTH:14,FOURTEENTH:15,FIFTEENTH:16,SIXTEENTH:17,SEVENTEENTH:18,EIGHTEENTH:19,NINETEENTH:20,TWENTIETH:21,TWENTYFIRST:22,TWENTYSECOND:23,TWENTYTHIRD:24,TWENTYFOURTH:25,TWENTYFIFTH:26,TWENTYSIXTH:27,TWENTYSEVENTH:28,TWENTYEIGHTH:29}[previous],previous=previous)
    record=dict(run=launch.RUN,archive=archive,status="INCOMPLETE",traffic_started=False,phase="inventory",**lineage)
    try:
        state=root/"state"
        state.mkdir(mode=0o700)
        fd=os.open(state,os.O_DIRECTORY|os.O_NOFOLLOW|os.O_RDONLY)
        try:
            with AdministrativeKey() as authority,routes_module.armed_binding.PublicPins() as pins:
                if previous is not None:
                    require(sha256(bytes.fromhex(authority.public)).hexdigest() not in (OLD_KEY,SECOND_KEY,THIRD_KEY,FOURTH_KEY,FIFTH_KEY,SIXTH_KEY,SEVENTH_KEY,EIGHTH_KEY,NINTH_KEY,TENTH_KEY,ELEVENTH_KEY,TWELFTH_KEY,THIRTEENTH_KEY,FOURTEENTH_KEY,FIFTEENTH_KEY,SIXTEENTH_KEY,SEVENTEENTH_KEY,EIGHTEENTH_KEY,NINETEENTH_KEY,TWENTIETH_KEY,TWENTYFIRST_KEY,TWENTYSECOND_KEY,TWENTYTHIRD_KEY,TWENTYFOURTH_KEY,TWENTYFIFTH_KEY,TWENTYSIXTH_KEY,TWENTYSEVENTH_KEY,TWENTYEIGHTH_KEY),"reused signing key")
                package=authority.native_package()
                routes=Routes(routes_module,pins,package)
                try:
                    guests=both(routes.verify)
                    require(authority.confirm(guests),"unverified signed guest package")
                    save(root/"inventory.json",guests)
                    save(root/"baseline.json",routes.baseline)
                    record["phase"]="notification"
                    token=secrets.token_hex(32)
                    print(json.dumps(dict(status="PREPARED",archive=archive,run=launch.RUN,token=token,
                                          hosts=routes.baseline,release=authority._deployment,**lineage)),flush=True)
                    if not select.select([sys.stdin],[],[],100)[0] or sys.stdin.buffer.readline(128)!=("GO "+token+"\n").encode():
                        raise TimeoutError("missing one-shot start signal")
                    result=execute(routes,authority,guests,root,fd,record)
                finally:
                    routes.close()
            require(pins.removed,"pin cleanup")
        finally:
            os.close(fd)
        record.update(phase="complete",status="PASS",result=result)
    except BaseException as exc:
        record.update(status="FAILED",error=describe(exc))
        if isinstance(exc,(ValueError,RuntimeError,TimeoutError,EOFError)) and len(str(exc))<=180:
            record["detail"]=str(exc)
    save(root/"attempt.json",record)
    return record
