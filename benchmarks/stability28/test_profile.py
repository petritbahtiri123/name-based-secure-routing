"""Synthetic clocks, deterministic fixture signatures and generated telemetry only."""
from dataclasses import asdict, replace
from struct import unpack
import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature

from accounting import (ALPHABET, TOTAL, PER_MINUTE, DURATION, COUNTS, Minute,
                        meets_target, progress, reconcile)
import lab28
from lab28 import BINARIES
from stability import NS, DOMAIN, Plan, Refused, encode, pin, public_keys
from supervisor import (Controller, Health, Owner, ROLES, Setup, Startup,
                        Watch, binding, preflight_digest)


def sha(x):
    return pin(str(x).encode())


def key(x):
    return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(sha(x)))


class Wire:
    def __init__(self,role):
        self.role=role
        self.frames=[]
        self.closed=False

    def recv(self,n):
        return bytes([int(self.role=='source')])

    def sendall(self,b):
        assert not self.closed
        self.frames.append(b)

    def close(self):
        self.closed=True


def pair():
    keys=[key(i) for i in range(180)]
    roles=[key(r) for r in ROLES]
    owners=tuple(Owner(r,sha(r+'boot'),7,8,sha(r+'unit'),BINARIES[r][1],sha(r+'holder'),
                       sha('session'),public_keys(roles)[i],3000*NS) for i,r in enumerate(ROLES))
    plan=Plan(sha('run'),binding(owners),sha('release'),1800,public_keys(keys),None)
    controller=Controller(plan,keys,owners)
    now=[-NS]
    clock=lambda:now[0]
    def health(owner):
        t=clock()
        return Health(owner,t,sha(t),*(sha((owner.role,t,k)) for k in range(5)),
                      t+70*NS,t+60*NS,2000*NS,t+NS,t+NS)
    rows=[(i,i*NS,i*NS+1,sha((i,1)),sha((i,2))) for i in range(128)]
    watches=[]
    for owner,secret in zip(owners,roles):
        wire=Wire(owner.role)
        attrs=asdict(owner)
        del attrs['session']
        start=Startup(plan.trial,plan.release,**attrs,preflight=preflight_digest(rows),drain_ns=3*NS)
        site=key('site')
        signature=site.sign(DOMAIN+b'startup/'+encode(asdict(start)))
        setup=Setup(start,site.public_key(),signature,rows,wire)
        setup.setup_pulse(clock(),0)
        watch=Watch(plan,owners,owner.role,secret,clock,lambda o=owner:health(o),setup,lambda _:None)
        watches.append(watch)
    return controller,tuple(watches),now


def test_continuous_pair_and_native_frames():
    ctl,links,t=pair()
    for i in range(90):
        t[0]=i*20*NS-NS//5
        receipt=ctl.renew(lambda:t[0],links)
        for link in links:
            link.pulse()
        for j in range(40):
            t[0]=i*20*NS+j*NS//2
            for watch in links:
                watch.pulse()
                assert watch.guest.previous==receipt
    for w in links:
        t[0]=DURATION
        w.pulse()
        assert w.guest.next==90
        base=w.subject.origin_boot_ns
        last=0
        for index,frame in enumerate(w.channel.frames):
            if not index:
                assert frame[:32]==w.header
                frame=frame[32:]
            header,serial,observed,stop=unpack('>32sQQQ',frame)
            assert header==w.header and serial==index
            assert (not index or observed<last<=stop) and observed<stop<=observed+NS
            last=stop
        assert base+DURATION<last<=base+DURATION+3*NS
        t[0]=DURATION+3*NS
        with pytest.raises(Refused):
            w.pulse()


@pytest.mark.parametrize('fault',['pid','session','holder','clock','tls','service','key','missing','late','wrong_role'])
def test_pair_refuses(fault):
    ctl,links,t=pair()
    t[0]=-NS//8
    w=links[0]
    h=w.health()
    if fault in ('pid','session','holder'):
        h=replace(h,owner=replace(h.owner,**{fault:99 if fault=='pid' else sha('replacement')}))
    if fault=='clock': h=replace(h,clock_stop=t[0])
    if fault=='tls': h=replace(h,tls_stop=NS)
    if fault=='service': h=replace(h,service_stop=19*NS)
    if fault=='key': w.key=key('unknown')
    if fault=='missing': w.propose=lambda _:('',bytes(64))
    if fault=='late': t[0]=0
    if fault=='wrong_role': w.subject=links[1].subject
    w.health=lambda:h
    with pytest.raises((Refused,InvalidSignature)):
        ctl.renew(lambda:t[0],links)
    assert ctl.failed and all(x.channel.closed and x.failed for x in links)


def test_pulse_cannot_restore_expired_control():
    ctl,links,t=pair()
    t[0]=-NS//8
    ctl.renew(lambda:t[0],links)
    links[0].pulse()
    t[0]=0
    links[0].pulse()
    t[0]=NS
    with pytest.raises(Refused): links[0].pulse()
    with pytest.raises(Refused): links[0].pulse()


def tick(slow=2,done=280,peak=400):
    word=((done*(done+1)//2+slow)<<14)|peak
    return ''.join(ALPHABET[(word>>i)&63] for i in (24,18,12,6,0))


def out():
    yield dict(schema='nbsr-origin-monotonic-v1',origin_lo_ns=1,origin_hi_ns=2)
    for i in range(1,1801):
        total=i*28000
        c=dict(zip(COUNTS,[total,total,total,total,0,0]))
        base=dict(**c,errors=0,timeouts=0,evidence_valid=True,group_counters=[dict(c,group_id=0)])
        yield dict(base,schema='nbsr-b5-grouped-progress-v1',event='b5_grouped_progress',
                   window_index=i,phase='steady',interval_start_ns=(i-1)*NS,interval_end_ns=i*NS,
                   elapsed_ns=i*NS,issue_deadline_ns=DURATION,sample_overflow_count=0,
                   sample_stride=64,sample_count=438,sample_capacity=881)
    yield dict(base,schema='nbsr-b5-grouped-final-v1',groups=1,payload_bytes=1024,
               streams_per_group=12,outstanding_per_stream=1,measurement_duration_ns=DURATION,
               drain_duration_ns=0,collector_overflow_count=0,all_groups_joined=True,max_outstanding_observed=12)


def err():
    for i in range(1,31):
        yield f'NBSR_MINUTE28 {i} 1680000 1680000 16800\n'
    code=tick(3)*4800+tick()*1200
    for i in range(1,31):
        yield f'NBSR_TICKS28 {i} {code}\n'


def lines(rows):
    return (json.dumps(v)+'\n' for v in rows)


def test_reconcile_all_ticks_and_equality():
    rows=reconcile(lines(out()),err())
    assert sum(r.completed for r in rows)==TOTAL and sum(r.ge400 for r in rows)==504000
    assert meets_target(rows) and lab28.panel(rows).count(b'Within target')==30
    assert not meets_target([replace(rows[0],ge400=16801),*rows[1:]])
    assert not meets_target([replace(rows[0],timeouts=1),*rows[1:]])
    assert not meets_target([replace(rows[0],errors=1),*rows[1:]])
    assert not meets_target([replace(rows[0],unissued=1),*rows[1:]])


@pytest.mark.parametrize('bad',['gap','overlap','overflow','partial','payload','summary','wrong_tick','truncated','dupe'])
def test_evidence_refuses(bad):
    records=list(out())
    ticks=list(err())
    if bad=='gap': del records[125]
    if bad=='overlap': records[1]['interval_end_ns']=2*NS
    if bad=='overflow': records[3]['sample_overflow_count']=1
    if bad=='partial': records.pop()
    if bad=='payload': records[-1]['payload_bytes']=2048
    if bad=='summary': records[-1]['errors']=1
    if bad=='wrong_tick': ticks[30]=ticks[30].replace(tick(3),tick(2),1)
    if bad=='truncated': ticks[30]=ticks[30][:-5]
    if bad=='dupe': ticks[7]=ticks[6]
    with pytest.raises(Refused): reconcile(lines(records),ticks)


def test_signed_projection_only_in_memory():
    ctl,links,t=pair()
    a=''.join(lines(out())).encode()
    b=''.join(err()).encode()
    signed=DOMAIN+b'lab-source/'+encode([ctl.plan.fingerprint(),pin(a),pin(b)])
    signature=key('source').sign(signed)
    page=lab28.project(lab28.ANCHOR+b'<section id="sphere16k-attempt"></section>')
    result=lab28.source_projection(page,ctl.plan,ctl.owners,a,b,signature)
    assert result.count(b'Within target')==30 and b'Source evidence only' in result
    with pytest.raises(InvalidSignature):
        lab28.source_projection(page,ctl.plan,ctl.owners,a,b+b'\n',signature)


def test_evidence_misses_have_their_own_minute():
    records=list(out())
    for r in records[-2:]:
        for v in (r,r['group_counters'][0]):
            v.update(reserved=TOTAL-1,issued=TOTAL-1,completed=TOTAL-1,missed=1)
        r.update(errors=1,timeouts=2)
    ticks=list(err())
    ticks[29]='NBSR_MINUTE28 30 1679999 1679999 16800\n'
    ticks[-1]=ticks[-1].replace(tick(3),tick(3,279),1)
    rows=reconcile(lines(records),ticks)
    assert rows[-1]==Minute(30,PER_MINUTE-1,1,1,2,16800)
    assert not meets_target(rows)


def test_clock_loss_and_guest_shutdown():
    ctl,links,t=pair()
    t[0]=-NS//8
    ctl.renew(lambda:t[0],links)
    def jump(target):
        t[0]=target+2*NS
    with pytest.raises(Refused):
        links[0].maintain(jump,lambda:False)
    assert links[0].terminated and links[0].channel.closed
    with pytest.raises(Refused):
        preflight_digest([(1,0,0,sha('a'),sha('b'))]*127)
