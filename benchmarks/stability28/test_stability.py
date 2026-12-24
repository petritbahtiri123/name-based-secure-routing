"""Synthetic clocks and test keys. No VM or benchmark process is started."""
from dataclasses import replace
from hashlib import sha256
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from stability import (Plan, Pair, Guest, Sample, NS, STEP, Refused,
                       Counting, pin, ROLES, public_keys)

def fixture(seconds=1800):
    keys = [Ed25519PrivateKey.from_private_bytes(sha256(f"test-{i}".encode()).digest())
            for i in range(2*seconds // STEP)]
    scope = Plan(pin(b"trial"), pin(b"pair"), pin(b"signed-runtime"), seconds,
                 public_keys(keys), pin(b"30-minute-proof") if seconds == 7200 else None)
    issuer = Pair(scope, keys)
    guests = {r: Guest(scope, r) for r in ROLES}
    return scope, issuer, guests

def receipt(role, epoch, now):
    return Sample(role, epoch, now - 1, now, pin(f"tls-{role}-{epoch}".encode()),
                  pin(f"fresh-{role}-{epoch}".encode()), pin(f"clocks-{epoch}".encode()))

def offer(issuer, guests, epoch):
    now = epoch*STEP*NS-NS
    rows = tuple(receipt(r, epoch, now) for r in ROLES)
    signed = issuer.issue(now, rows)
    acks = tuple(guests[row.role].receive(now,row,signed) for row in rows)
    decision = issuer.commit(now,acks)
    for guest in guests.values():
        guest.confirm(now,decision)
    return rows, signed

@pytest.mark.parametrize("seconds", [1800,7200])
def test_continuous_schedule_and_full_population(seconds):
    scope, signer, guests = fixture(seconds)
    counts = Counting(scope)
    for i in range(seconds//STEP):
        offer(signer, guests, i)
        for guest in guests.values():
            if i:
                guest.check(i*STEP*NS-1)
            assert guest.consume(i*STEP*NS) == i
            guest.check(i*STEP*NS+1)
        for tick in range(i*STEP*100,(i+1)*STEP*100):
            counts.observe(tick, 280,280,280,0,0,2+(tick%5!=0))
    assert counts.finish() == (seconds*28000, seconds*280)
    for guest in guests.values():
        with pytest.raises(Refused):
            guest.check(seconds*NS)

@pytest.mark.parametrize('fault', ['late','replay','clock','wrong_role','wrong_tls','tamper',
                                    'stale','wrong_trial','skip','link','expired'])
def test_guest_failure_latches(fault):
    scope, issuer, guests = fixture()
    first, initial = offer(issuer, guests, 0)
    guest = guests['source']
    guest.consume(0)
    now = (STEP-1)*NS
    rows = tuple(receipt(r,1,now) for r in ROLES)
    frame = issuer.issue(now, rows)
    local = rows[0]
    with pytest.raises(Refused):
        if fault=='late': guest.receive(STEP*NS,local,frame)
        if fault=='replay': guest.receive(now,first[0],initial)
        if fault=='clock':
            guest.check(now)
            guest.check(now-1)
        if fault=='wrong_role': guest.receive(now,rows[1],frame)
        if fault=='wrong_tls': guest.receive(now,replace(local,tls=pin(b'other')),frame)
        if fault=='tamper': guest.receive(now,local,frame[:-1]+bytes([frame[-1]^1]))
        if fault=='stale': guest.receive(now+250000001,local,frame)
        if fault=='wrong_trial': Guest(replace(scope,trial=pin(b'wrong')), 'source').receive(-NS,first[0],initial)
        if fault=='skip': guest.consume(STEP*NS)
        if fault=='link': guest.disconnect()
        if fault=='expired': guest.check(STEP*NS)
    if fault!='wrong_trial':
        with pytest.raises(Refused):
            guest.receive(now,local,frame)

def test_pair_does_not_reissue_or_accept_one_side():
    _, issuer, guests = fixture()
    now = -NS
    rows = tuple(receipt(r,0,now) for r in ROLES)
    for bad in (rows[:1], rows[::-1], (rows[0],rows[0]),
                (rows[0],replace(rows[1],clocks=pin(b'wrong'))),
                (rows[0],replace(rows[1],start=now-250000001))):
        _, other, _ = fixture()
        with pytest.raises(Refused): other.issue(now,bad)
        with pytest.raises(Refused): other.issue(now,rows)
    offer(issuer,guests,0)
    with pytest.raises(Refused): issuer.issue(now,rows)

def test_no_unsigned_scope_or_rollover():
    scope, _, _ = fixture()
    for changes in [dict(seconds=20),dict(seconds=1800.0),dict(seconds=7200),
                    dict(keys=scope.keys[:1]*90),dict(parent=pin(b'unverified'))]:
        with pytest.raises(Refused): replace(scope, **changes)
    long,_,_=fixture(7200)
    with pytest.raises(Refused): replace(long,parent=None)

@pytest.mark.parametrize("row",[(1,280,280,280,0,0,0),(0,280,279,279,0,0,0),
                                (0,280,280,280,0,1,0),(0,280,280,280,1,0,0),
                                (0,280,280,280,0,0,281),(0,280,280,280,0,0,True)])
def test_reject_gap_loss_and_invalid_bucket(row):
    scope,_,_ = fixture()
    c=Counting(scope)
    with pytest.raises(Refused): c.observe(*row)
    with pytest.raises(Refused): c.observe(0,280,280,280,0,0,0)
    with pytest.raises(Refused): Counting(scope).finish()

def test_one_extra_slow_request_fails():
    scope,_,_ = fixture()
    c=Counting(scope)
    for i in range(180000):
        c.observe(i,280,280,280,0,0,2+(i%5!=0)+(i==0))
    with pytest.raises(Refused): c.finish()


@pytest.mark.parametrize('fault',['missing','same','late','reversed','stale','foreign','disconnect'])
def test_two_receipts_before_commit(fault):
    _, issuer, guests=fixture()
    rows=tuple(receipt(r,0,-NS) for r in ROLES)
    proposal=issuer.issue(-NS,rows)
    a,b=[guests[row.role].receive(-NS,row,proposal) for row in rows]
    with pytest.raises(Refused):
        if fault=='missing': issuer.commit(-NS,(a,))
        if fault=='same': issuer.commit(-NS,(a,a))
        if fault=='late': issuer.commit(0,(a,b))
        if fault=='reversed': issuer.commit(-NS,(b,a))
        if fault=='stale': issuer.commit(-NS+250000001,(a,b))
        if fault=='foreign': issuer.commit(-NS,(a,pin(b'different')))
        if fault=='disconnect': issuer.disconnect()
    with pytest.raises(Refused): issuer.commit(-NS,(a,b))
    for g in guests.values():
        with pytest.raises(Refused): g.consume(0)

@pytest.mark.parametrize('fault',['changed','second','late','wrong_stage','gap','clock_reset'])
def test_no_replayed_or_early_commit(fault):
    _, issuer, guests=fixture()
    rows=tuple(receipt(r,0,-NS) for r in ROLES)
    proposal=issuer.issue(-NS,rows)
    acks=tuple(guests[row.role].receive(-NS,row,proposal) for row in rows)
    decision=issuer.commit(-NS,acks)
    guest=guests['source']
    with pytest.raises(Refused):
        if fault=='changed': guest.confirm(-NS,decision[:-1]+bytes([decision[-1]^1]))
        if fault=='late': guest.confirm(0,decision)
        if fault=='wrong_stage': guest.confirm(-NS,proposal)
        if fault=='second':
            guest.confirm(-NS,decision)
            guest.confirm(-NS,decision)
        if fault=='gap':
            guest.confirm(-NS,decision)
            guest.consume(250000000)
        if fault=='clock_reset': guest.confirm(-NS-1,decision)
    with pytest.raises(Refused): guest.consume(0)
