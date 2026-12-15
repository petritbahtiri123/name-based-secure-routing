"""Hand the original two XDC pipes to the bounded finite management protocol."""
import os
import queue
import select
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from finite16k_veto import message, NS, BRACKET_NS
from hashlib import sha256
import threading
from scripts.performance.linux_native_lifecycle_coordinator import Manager
from scripts.performance.linux_native_finite_control import FiniteLedger,drive
from scripts.performance.load_capture import Budget,MANAGER_CAP
from finite16k_pair import ROLES,pin
from finite16k_traffic import _action_digest


class PairedVeto:
    """A single signer for the two original relay pipes. No traffic signing method."""
    def __init__(self):
        self._key = Ed25519PrivateKey.generate()
        self.public = self._key.public_key().public_bytes_raw()
        self.pid = os.getpid()
        self.last = 0
        self.sent = {role: [] for role in ROLES}
        self.scope = None

    def close(self):
        self._key = None

    def send(self, owner, children, finished):
        try:
            session = owner.session
            watch = session.watch
            if (self._key is None or os.getpid() != self.pid or not owner.used
                    or set(children) != set(ROLES) or set(session.processes) != set(ROLES)
                    or any(event.is_set() for event in session.veto.values())):
                raise InterruptedError("lost paired supervision")
            with watch._guard() as now:
                watch._fresh(now)
                count = len(watch.rows["source"])
                if count != len(watch.rows["destination"]):
                    raise ValueError("unpaired clock round")
            if count == self.last:
                return
            digest = pin(owner.pair)
            scope = (digest, owner.traffic, owner.transcript, tuple(children[r] for r in ROLES))
            if self.scope is not None and (scope != self.scope or count != self.last+1):
                raise ValueError("discontinuous veto stream")
            deadline = watch.t0 + (self.last or count)*NS + BRACKET_NS
            session.check_active(owner.pair, owner.transcript)
            self.scope = scope
            for role in ROLES:
                if role in finished:
                    continue
                fd = children[role].stdin.fileno()
                signature = self._key.sign(message(role, digest, owner.traffic, count))
                frame = f"!{count:02d}:{signature.hex()}\n".encode("ascii")
                session.check_active(owner.pair, owner.transcript)
                if watch.clock() >= deadline:
                    raise TimeoutError("paired veto delivery expired")
                # Only the coordinator writes. Never block on a full SSH pipe.
                if (children[role].poll() is not None or not select.select([], [fd], [], 0)[1]
                        or os.write(fd, frame) != len(frame)):
                    raise InterruptedError("paired veto delivery failed")
                self.sent[role].append(count)
            self.last = count
        except BaseException:
            self.close()
            raise


def reader(manager,role,child):
    while not manager.stop.is_set():
        try:
            wire=child.stdout.readline(65537)
            if wire and not wire.lstrip().startswith(b"{"):
                manager.record(action="unexpected-control-frame",role=role,size=len(wire),
                               sha256=sha256(wire).hexdigest(),python_traceback=wire.startswith(b"Traceback "))
                raise ValueError("non-object management frame")
        except Exception as exc:
            wire=exc
        while not manager.stop.is_set():
            try:
                manager.messages.put((role,wire or None),timeout=.05)
                break
            except queue.Full:
                continue
        if not wire or isinstance(wire,BaseException) or len(wire)>65536 or not wire.endswith(b"\n"):
            return


def relay(owner,output,phases,children):
    """Call with supervised SSH processes, before any reader consumes service claims."""
    from paired_validation import require_prior_settlement
    if (set(children)!=set(ROLES) or len(set(children.values()))!=2
            or type(owner.pair["t0"]) is not int or type(owner.session.watch.t0) is not int
            or owner.pair["t0"]!=owner.session.watch.t0
            or phases.t0!=owner.pair["t0"]/NS or owner.used):
        raise ValueError("wrong relay ownership")
    armed=False
    finished=set()
    def check():
        phases.check("active")
        owner.session.check_active(owner.pair,owner.transcript)
        if armed and not any(t.is_alive() for t in manager.writers):
            owner.veto.send(owner,children,finished)
    ledger=FiniteLedger()
    manager=Manager(None,output,capture_budget=Budget(output,MANAGER_CAP),ledger=ledger,
                    check_cancelled=check,diagnostic_seconds=20)
    manager.deadline=min(manager.deadline,phases.end("active"))
    manager.close_absolute=phases.end("local")
    try:
        try:
            for r,child in children.items():
                owner.check()
                _,_,argv=owner.installation(r)
                manager.record(action="start",role=r,command_sha256=_action_digest(argv))
                errors=manager.capture_budget.open(output/(r+"-stderr.log"))
                manager.errors[r]=errors
                manager.children[r]=child
                manager.capture_budget.attach(child.stderr,errors)
            digest=owner.connect(children)
            armed=True
            check()
            manager.record(action="consumed",traffic_sha256=digest,pair_sha256=pin(owner.pair))
            for r in ROLES:
                manager.check()
                thread=threading.Thread(target=reader,args=(manager,r,children[r]),daemon=True)
                manager.readers[r]=thread
                thread.start()
            started=set()
            def start(r):
                manager.check()
                phases.check("readiness")
                if r in started or manager.children[r] is not children[r]:
                    raise ValueError("duplicate or replaced endpoint")
                started.add(r)
            def send(r,msg):
                if r=="source":
                    phases.check("readiness")
                    owner.check()
                    if (started!=set(ROLES) or msg["op"]!="readiness" or owner.traffic!=digest
                            or digest is None or not owner.used):
                        raise ValueError("unconfirmed traffic transfer")
                manager.send(r,msg)
                if r=="source":
                    phases.check("readiness")
            def observe(r,event):
                if event["event"]=="complete":
                    finished.add(r)
                if event["event"] in ("owned","ready","readiness_transferred"):
                    phases.check("readiness")
            manager.on_receive=observe
            drive(start,manager.wait,send,manager.finish)
            check()
        finally:
            owner.veto.close()
            cleanup=manager.close()
        require_prior_settlement(manager)
        phases.check("local")
        owner.session.watch.check(owner.pair,"local")
        return dict(cleanup=cleanup,events={r:[v for (role,_),v in ledger.received.items()
                                             if role==r] for r in ROLES},expected=owner.scope)
    except BaseException:
        owner.abort()
        raise
