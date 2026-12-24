"""Trial 244 successor. Independent renewal and accounting checks, no VM authority.

Time arguments are integer ns relative to the original agreed measurement start.
The caller must supply verified common-clock brackets, signed plan provenance,
fresh TLS and owner observations, durable claims and service cancellation.
An accepted slice alone cannot start a worker or extend any OS or TLS deadline.
"""
from dataclasses import asdict, dataclass
from functools import wraps
from hashlib import sha256
import json
import os
from threading import Lock

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

NS = 1_000_000_000
STEP = 20
BRACKET = 250_000_000
ROLES = ('source','destination')
DOMAIN = b'NBSR/SPHERE/28k/paired-stability/v1\x00'


class Refused(ValueError):
    pass


def require(ok):
    if not ok:
        raise Refused("stability condition failed")


def pin(data):
    return sha256(data).hexdigest()


def encode(obj):
    return json.dumps(obj,sort_keys=True,separators=(',',':'),allow_nan=False).encode('ascii')


def digest(value):
    return (type(value) is str and len(value)==64 and value!='0'*64
            and all(c in '0123456789abcdef' for c in value))


def public_keys(keys):
    return tuple(k.public_key().public_bytes_raw().hex() for k in keys)


@dataclass(frozen=True)
class Plan:
    trial: str
    pair: str
    release: str
    seconds: int
    keys: tuple
    parent: str | None

    def __post_init__(self):
        require(all(digest(v) for v in (self.trial,self.pair,self.release)))
        require(type(self.seconds) is int and self.seconds in (1800,7200))
        require(self.parent is None if self.seconds==1800 else digest(self.parent))
        require(type(self.keys) is tuple and len(self.keys)==2*(self.seconds//STEP)
                and all(digest(k) for k in self.keys) and len(set(self.keys))==len(self.keys))

    def fingerprint(self):
        return pin(DOMAIN+encode(dict(scope=asdict(self), rate=28000,streams=12,
                                       depth=1,payload=1024,step=STEP,bracket=BRACKET)))


@dataclass(frozen=True)
class Sample:
    role: str
    epoch: int
    start: int
    end: int
    tls: str
    observation: str
    clocks: str

    def validate(self, role, epoch, now):
        require(self.role==role and type(self.epoch) is int and self.epoch==epoch)
        require(type(self.start) is int and type(self.end) is int
                and epoch*STEP*NS-2*NS<=self.start<=self.end<=now<epoch*STEP*NS
                and now-self.start<=BRACKET)
        require(all(digest(v) for v in (self.tls,self.observation,self.clocks)))


def checked(fn):
    @wraps(fn)
    def invoke(self,*args,**kwargs):
        with self.lock:
            require(not self.failed and self.owner==os.getpid())
            self.failed=True
            try:
                value=fn(self,*args,**kwargs)
            except (InvalidSignature, TypeError, KeyError, ValueError, AttributeError, IndexError) as exc:
                raise Refused(fn.__name__) from exc
            self.failed=False
            return value
    return invoke


class _Chain:
    def __init__(self, plan):
        self.plan=plan
        self.previous=plan.fingerprint()
        self.owner=os.getpid()
        self.failed=False
        self.lock=Lock()
        self.last=-2*NS
        self.next=0
        self.pending=None
        self.confirmed=None

    def _time(self, now):
        require(type(now) is int and self.last<=now<self.plan.seconds*NS)
        self.last=now

    def _message(self, epoch, rows):
        require(epoch<self.plan.seconds//STEP and type(rows) is tuple and len(rows)==2
                and all(type(r) is Sample for r in rows))
        for row,role in zip(rows,ROLES,strict=True):
            row.validate(role,epoch,self.last)
        a,b=rows
        require(a.tls!=b.tls and a.observation!=b.observation and a.clocks==b.clocks)
        return DOMAIN+encode(dict(previous=self.previous,epoch=epoch,
                                  first=epoch*STEP*NS,stop=(epoch+1)*STEP*NS,
                                  samples=[asdict(r) for r in rows]))

    def _stage(self,frame,rows):
        self.pending=pin(frame)
        self.stale=min(row.start for row in rows)+BRACKET

    def _receipts(self):
        return tuple(pin(DOMAIN+b'ack/'+role.encode()+self.pending.encode()) for role in ROLES)

    def _decision(self):
        require(self.pending is not None and self.confirmed is None)
        require(self.last<=self.stale and self.last<self.next*STEP*NS)
        return DOMAIN+b'paired-commit/'+encode(self._receipts())

    @checked
    def disconnect(self):
        raise Refused("lost original channel")


class Pair(_Chain):
    """Called on the XDC after both authenticated channels supplied live proofs."""
    def __init__(self,plan,keys):
        super().__init__(plan)
        self.keys=list(keys)
        require(public_keys(self.keys)==plan.keys)

    @checked
    def issue(self,now,rows):
        self._time(now)
        require(self.pending is None)
        message=self._message(self.next,rows)
        i=2*self.next
        key,self.keys[i]=self.keys[i],None
        signature=key.sign(message)
        frame=encode([asdict(r) for r in rows])+signature
        self._stage(frame,rows)
        return frame

    @checked
    def commit(self,now,receipts):
        """Receipts must be read in role order from separate authenticated channels."""
        self._time(now)
        message=self._decision()
        require(receipts==self._receipts())
        i=2*self.next+1
        key,self.keys[i]=self.keys[i],None
        signature=key.sign(message)
        self.previous=pin(self.pending.encode()+signature)
        self.pending=None
        self.next+=1
        return signature


class Guest(_Chain):
    def __init__(self,plan,role):
        super().__init__(plan)
        require(role in ROLES)
        self.role=role
        self.pending=None

    @checked
    def receive(self,now,local,frame):
        self._time(now)
        require(self.pending is None and type(frame) is bytes and 64<len(frame)<=2048)
        body,signature=frame[:-64],frame[-64:]
        raw=json.loads(body)
        require(type(raw) is list and len(raw)==2 and encode(raw)==body)
        rows=tuple(Sample(**v) for v in raw)
        message=self._message(self.next,rows)
        local.validate(self.role,self.next,now)
        require(rows[ROLES.index(self.role)]==local)
        pub=Ed25519PublicKey.from_public_bytes(bytes.fromhex(self.plan.keys[2*self.next]))
        pub.verify(signature,message)
        self._stage(frame,rows)
        return self._receipts()[ROLES.index(self.role)]

    @checked
    def confirm(self,now,signature):
        self._time(now)
        message=self._decision()
        require(type(signature) is bytes and len(signature)==64)
        pub=Ed25519PublicKey.from_public_bytes(bytes.fromhex(self.plan.keys[2*self.next+1]))
        pub.verify(signature,message)
        self.confirmed=pin(self.pending.encode()+signature)

    @checked
    def consume(self,now):
        self._time(now)
        require(self.confirmed is not None and self.next*STEP*NS<=now<self.next*STEP*NS+BRACKET)
        self.previous,self.pending,self.confirmed=self.confirmed,None,None
        self.next+=1
        return self.next-1

    @checked
    def check(self,now):
        self._time(now)
        require(self.next>0 and now<self.next*STEP*NS)
        return self.next*STEP*NS


class Counting:
    """Streaming full-population counter. Independently verified source data only."""
    def __init__(self,plan):
        self.ticks=plan.seconds*100
        self.seen=self.slow=0
        self.closed=False

    def observe(self,tick,offered,issued,completed,errors,timeouts,slow):
        self.closed_before_check()
        require(all(type(i) is int for i in (tick,offered,issued,completed,errors,timeouts,slow)))
        require(tick==self.seen<self.ticks and offered==issued==completed==280
                and errors==timeouts==0 and 0<=slow<=completed)
        self.seen+=1
        self.slow+=slow
        self.closed=False

    def closed_before_check(self):
        require(not self.closed)
        self.closed=True

    def finish(self):
        self.closed_before_check()
        require(self.seen==self.ticks and 100*self.slow<=280*self.ticks)
        return 280*self.ticks,self.slow
