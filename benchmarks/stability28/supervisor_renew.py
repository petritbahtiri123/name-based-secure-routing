"""30 minute supervisory protocol over two already authenticated SPHERE channels.

Only the site owner may supply the immutable release, durable trial claim,
clock mapping, process and TLS checks. This module never grants initial access.
Times on the control channel are conservative relative ns from one fixed origin.
"""
from dataclasses import dataclass, asdict
from struct import pack
from threading import Lock
import os

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from stability import (BRACKET, DOMAIN, NS, STEP, ROLES, Guest, Pair, Sample,
                       checked, digest, encode, pin, require)
from accounting import DURATION

PROFILE = dict(seconds=1800, rate=28000, streams=12, depth=1, payload=1024,
               warmup=3, spin_us=125, tick_ns=10_000_000, clock_samples=128,
               clock_bracket_ns=BRACKET, cpu_max=[100000,100000], memory_max=536870912,
               workers=1, period=STEP, same_processes=True, same_connection=True, channels=9, seconds_per_channel=200, grant_set='0b3d72286a16aca8a9046f582d6af1b3153274ea9335af8ab4aef1d9e75c7b49')


@dataclass(frozen=True)
class Owner:
    role:str
    boot:str
    pid:int
    start_ticks:int
    invocation:str
    binary:str
    holder:str
    session:str
    public:str
    origin_boot_ns:int

    def __post_init__(self):
        require(self.role in ROLES and all(type(x) is int and x>0 for x in
                (self.pid,self.start_ticks,self.origin_boot_ns)))
        require(all(digest(x) for x in (self.boot,self.invocation,self.binary,
                                        self.holder,self.session,self.public)))


def binding(owners):
    require(type(owners) is tuple and len(owners)==2 and
            all(type(o) is Owner and o.role==r for o,r in zip(owners,ROLES)))
    a,b=owners
    require(a.session==b.session and a.boot!=b.boot and a.public!=b.public
            and a.holder!=b.holder and a.binary!=b.binary)
    return pin(DOMAIN+b'owners/'+encode([PROFILE,*map(asdict,owners)]))


@dataclass(frozen=True)
class Health:
    owner:Owner
    observed:int
    clocks:str
    tls:str
    holder_before:str
    service:str
    holder_after:str
    resources:str
    # Conservative earliest stop from independent checks, never extended by the lease.
    tls_stop:int
    service_stop:int
    protocol_stop:int
    clock_stop:int
    resource_stop:int
    active:int
    staged:int | None
    route_receipt:str
    chain:str

    def check(self,expected,now):
        require(type(self.owner) is Owner and self.owner==expected and type(now) is int
                and type(self.observed) is int and self.observed<=now<=self.observed+BRACKET)
        proofs=(self.clocks,self.tls,self.holder_before,self.service,self.holder_after,self.resources)
        require(all(digest(x) for x in proofs) and len(set(proofs))==len(proofs))
        stops=(self.tls_stop,self.service_stop,self.protocol_stop,self.clock_stop,self.resource_stop)
        require(all(type(x) is int and x>now for x in stops))
        require(self.tls_stop<=self.observed+75*NS and self.service_stop<=self.observed+70*NS
                and self.clock_stop<=self.observed+NS and digest(self.route_receipt) and digest(self.chain))
        require(type(self.active) is int and 0<=self.active<=8)
        cut=(self.active+1)*200*NS
        require(cut+40*NS<=self.protocol_stop<=cut+60*NS)
        require((self.active*200-20)*NS<=now<=cut+10*NS)
        if self.staged is not None:
            require(type(self.staged) is int and self.active<8 and self.staged==self.active+1
                    and cut-35*NS<=now<=cut+10*NS)
        elif self.active<8:
            require(now<cut)
        return min(stops)

    def sample(self,owner,epoch,now):
        self.check(owner,now)
        require(epoch//10 in (self.active,self.staged))
        require(min(self.service_stop,self.tls_stop,self.protocol_stop) >= (epoch+1)*STEP*NS)
        return Sample(owner.role,epoch,self.observed,now,self.tls,pin(encode(asdict(self))),self.clocks)


def signed(scope,kind,role,data):
    return DOMAIN+encode([scope.fingerprint(),kind,role,data])


def verify(owner,signature,message):
    require(type(signature) is bytes and len(signature)==64)
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(owner.public)).verify(signature,message)


class Controller(Pair):
    """One non-restartable issuer. Both role acknowledgements are signed separately."""
    def __init__(self,plan,keys,owners):
        require(plan.seconds==1800 and plan.pair==binding(owners))
        super().__init__(plan,keys)
        self.owners=owners
        self.cycle=Lock()
        self.used=set()

    def maintain(self,clock,wait_until,links):
        """One controller cycle per boundary. No retries or worker creation."""
        require(self.next==0 and not self.failed)
        try:
            for epoch in range(90):
                wait_until(epoch*STEP*NS-200_000_000)
                self.renew(clock,links)
            require(self.next==90 and not self.failed)
            return self.previous
        except BaseException:
            if not self.failed:
                self.failed=True
                for link in links:
                    try:
                        link.cancel()
                    except Exception:
                        pass
            raise

    def renew(self,clock,links):
        with self.cycle:
            try:
                require(type(links) is tuple and len(links)==2 and links[0] is not links[1])
                rows=[]
                chains=set()
                for owner,link in zip(self.owners,links,strict=True):
                    h,stamp,signature=link.observe()
                    require(type(h) is Health)
                    row=h.sample(owner,self.next,stamp)
                    verify(owner,signature,signed(self.plan,'health',owner.role,asdict(row)))
                    require(row.observation not in self.used)
                    self.used.add(row.observation)
                    rows.append(row)
                    chains.add(h.chain)
                require(len(chains)==1)
                offer=self.issue(clock(),tuple(rows))
                receipts=[]
                for owner,link in zip(self.owners,links,strict=True):
                    ack,signature=link.propose(offer)
                    verify(owner,signature,signed(self.plan,'received',owner.role,ack))
                    receipts.append(ack)
                commit=self.commit(clock(),tuple(receipts))
                for owner,link in zip(self.owners,links,strict=True):
                    proof=link.install(commit)
                    verify(owner,proof,signed(self.plan,'installed',owner.role,self.previous))
                installed=clock()
                require(self.last<=installed<=self.stale and installed<(self.next-1)*STEP*NS)
                self.last=installed
                return self.previous
            except BaseException:
                self.failed=True
                for link in links:
                    try:
                        link.cancel()
                    except Exception:
                        pass  # All local authorities still expire independently.
                raise



# Boot precedes QUIC establishment. A site claim must bind the original
# process and a fixed end for setup and postflight. It cannot permit pacing.
@dataclass(frozen=True)
class Startup:
    trial:str
    release:str
    role:str
    boot:str
    pid:int
    start_ticks:int
    binary:str
    invocation:str
    holder:str
    public:str
    origin_boot_ns:int
    preflight:str
    drain_ns:int

    def __post_init__(self):
        require(self.role in ROLES and all(digest(v) for v in (self.trial,self.release,self.boot,
                self.binary,self.invocation,self.holder,self.public,self.preflight)))
        require(all(type(v) is int and v>0 for v in
                    (self.pid,self.start_ticks,self.origin_boot_ns,self.drain_ns)))
        require(self.drain_ns<=5*NS)

    def header(self):
        return bytes.fromhex(pin(DOMAIN+b'initial-owner/'+encode(asdict(self))))


def preflight_digest(rows):
    # Verified paired clock brackets. Absolute values remain in the site trace.
    require(len(rows)==128)
    last=None
    for i,(index,start,end,src,dst) in enumerate(rows):
        require(all(type(v) is int for v in (index,start,end)) and index==i)
        require(0<=start<=end<=start+BRACKET and digest(src) and digest(dst) and src!=dst)
        if last is not None:
            require(NS-BRACKET<=start-last<=NS+BRACKET)
        last=start
    require(len({p for row in rows for p in row[3:]})==256)
    return pin(encode(rows))


class Setup:
    """Only after signed initial site authority, pidfd and peer-credential checks."""
    def __init__(self,claim,site_public,signature,rows,channel):
        require(type(claim) is Startup and claim.preflight==preflight_digest(rows))
        site_public.verify(signature,DOMAIN+b'startup/'+encode(asdict(claim)))
        require(channel.recv(1)==bytes([int(claim.role=='source')]))
        self.claim,self.channel=claim,channel
        self.receipt_gate=None
        self.count=0
        self.last=-20*NS
        self.stop=None
        self.owner=os.getpid()
        self.lock=Lock()
        self.failed=False
        self.bound=False

    @checked
    def setup_pulse(self,t,verified_stop):
        require(type(t) is type(verified_stop) is int and self.last<=t<0 and not self.bound)
        stop=min(verified_stop,0,t+NS)
        require(t<stop and (self.stop is None or t<self.stop<=stop))
        require(self.receipt_gate is not None and not self.receipt_gate.failed)
        header=self.claim.header()
        base=self.claim.origin_boot_ns
        self.channel.sendall((header+bytes.fromhex(self.receipt_gate.ch) if not self.count else b'')+header+pack('>QQQ',self.count,base+t,base+stop))
        self.count+=1
        self.last,self.stop=t,stop

    @checked
    def transfer(self,plan,owner):
        c=self.claim
        require(self.count and not self.bound and (plan.trial,plan.release)==(c.trial,c.release))
        require(all(getattr(owner,k)==v for k,v in asdict(c).items()
                    if k not in ('trial','release','preflight','drain_ns')))
        self.receipt_gate.transferred(plan,owner)
        self.bound=True
        return self.channel,c.header(),self.count,self.last,self.stop,c.drain_ns

class Watch:
    """Guest monitor. A lost connection is terminal. No reconnect or grace period."""
    def __init__(self,plan,owners,role,key,clock,health,setup,cancel):
        require(plan.seconds==1800 and binding(owners)==plan.pair)
        self.owner=os.getpid()
        self.lock=Lock()
        self.failed=False
        self.subject=owners[ROLES.index(role)]
        require(key.public_key().public_bytes_raw().hex()==self.subject.public)
        self.guest=Guest(plan,role)
        self.key,self.clock,self.health,self.terminate=key,clock,health,cancel
        self.channel,self.header,self.count,self.last,self.stop,self.drain=setup.transfer(plan,self.subject)
        self.local=None

    def _now(self):
        t=self.clock()
        require(type(t) is int and self.last<=t<DURATION+self.drain)
        self.last=t
        return t

    def _sign(self,kind,data):
        return self.key.sign(signed(self.guest.plan,kind,self.subject.role,data))

    @checked
    def observe(self):
        h=self.health()
        require(type(h) is Health)
        now=self._now()
        self.local=h.sample(self.subject,self.guest.next,now)
        return h,now,self._sign('health',asdict(self.local))

    @checked
    def propose(self,offer):
        ack=self.guest.receive(self._now(),self.local,offer)
        return ack,self._sign('received',ack)

    @checked
    def install(self,decision):
        self.guest.confirm(self._now(),decision)
        return self._sign('installed',self.guest.confirmed)

    @checked
    def pulse(self):
        h=self.health()
        require(type(h) is Health)
        now=self._now()
        deadline=h.check(self.subject,now)
        g=self.guest
        boundary=g.next*STEP*NS
        if now>=DURATION:
            # Only the fixed final response drain and existing postflight remain.
            require(g.next==90 and not g.failed and g.pending is None)
            boundary=DURATION+self.drain
        elif now>=boundary:
            g.consume(now)
            boundary+=STEP*NS
        if 0<=now<DURATION:
            g.check(now)
        elif now<0:
            require(g.next==0)
        # Cross an epoch boundary only when both role receipts and the signed
        # commit for that exact boundary have already been verified.
        if g.confirmed is not None:
            boundary+=STEP*NS
        if boundary==DURATION and (g.next==90 or (g.next==89 and g.confirmed is not None)):
            boundary+=self.drain
        stop=min(deadline,boundary,DURATION+self.drain,now+NS)
        require(now<stop and (self.stop is None or now<self.stop<=stop))
        base=self.subject.origin_boot_ns
        frame=self.header+pack('>QQQ',self.count,base+now,base+stop)
        self.channel.sendall(frame)
        self.stop=stop
        self.count+=1

    def maintain(self,wait_until,finished,monitors):
        """Drive the private local socket independently from XDC proposal I/O."""
        try:
            require(tuple(m.kind for m in monitors)==('tls','service'))
            while not finished():
                self.pulse()
                for monitor in monitors:
                    monitor.pulse(self)
                target=min(self.last+100_000_000,self.stop-1)
                if self.last<0:
                    target=min(target,0)
                elif self.last<DURATION:
                    target=min(target,self.guest.next*STEP*NS)
                require(target>self.last)
                wait_until(target)
            require(self.guest.next==90 and self._now()>=DURATION and not self.failed)
        except BaseException:
            self.cancel()
            raise

    def cancel(self):
        with self.lock:
            if getattr(self,'terminated',False):
                return
            self.failed=self.terminated=True
            try:
                self.channel.close()
            finally:
                self.terminate(self.subject)


def observation(owner,health,events,holder,early,late,proof):
    """Compose verified current checks without manufacturing a longer deadline."""
    now=health["observed"]
    active,staged,expiry,receipt=events.deadline(now)
    tls,cutoff=holder.observe(owner.role,now,early,late,proof)
    require(set(health)=={"observed","clocks","holder_before","service","holder_after","resources",
                          "service_stop","clock_stop","resource_stop","tls_stop"})
    row=dict(health)
    row["tls_stop"]=min(row["tls_stop"],cutoff)
    result=Health(owner=owner,tls=tls,protocol_stop=expiry,active=active,staged=staged,
                  route_receipt=receipt,chain=holder.prior,**row)
    result.check(owner,now)
    return result
