from types import SimpleNamespace
import pytest

import timing28 as guest
from stability import NS, Refused


@pytest.mark.parametrize('role,target',[('source',90_000_000),('destination',27_500_000)])
def test_stagger_frozen_phase(role,target):
    base=500*NS
    for phase in (0,1,42_000_000,124_999_999):
        sample=[0,0,7*NS,700*NS+phase,0]
        shift=guest.read_shift(role,10*NS,sample)
        sample[3]+=42_000_000
        assert 0<=shift<125_000_000
        selected=0
        for now in range(base+100_000_000,base+19*NS,7_000_003):
            for left in (1,23_000_000,100_000_000):
                due=guest.stagger(role,now,now+left,shift)
                assert now<due<=now+left
                if due<now+left:
                    selected+=1
                    assert due-now>=10_000_000
                    assert (due+phase)%125_000_000==target
        assert selected
        for now in (-1,0,99_999_999,19*NS,1800*NS):
            assert guest.stagger(role,now,now+100_000_000,shift)==now+100_000_000
    with pytest.raises(Refused):guest.read_shift('xdc',10*NS,sample)

@pytest.mark.parametrize('role,expected',[('source',250_000_000),('destination',187_500_000)])
def test_stagger_only_advances(role,expected):
    due=guest.stagger
    base=500*NS
    assert due(role,base+155_000_000,base+255_000_000)==base+expected
    for now in (-1,0,99_999_999,19*NS,base+19*NS+1,1800*NS+155_000_000):
        assert due(role,now,now+100_000_000)==now+100_000_000
    for now in range(base+100_000_000,base+19*NS,987_653):
        for left in (1,23_000_000,100_000_000):
            deadline=now+left
            selected=due(role,now,deadline)
            assert now<selected<=deadline
            if selected<deadline:
                assert selected-now>=10_000_000
                assert selected%125_000_000==(0 if role=='source' else 62_500_000)
    with pytest.raises(Refused):due('xdc',base,base+1)

@pytest.mark.parametrize('case',['immediate','lag','failed','exception','stuck','late','wrong_thread'])
def test_private_close_confirmation(case):
    import threading
    m=SimpleNamespace()
    m.thread=threading.get_ident()+int(case=='wrong_thread')
    now=[0]
    calls=[]
    def close(cancel):
        calls.append('close')
        assert cancel is None
        if case=='exception':raise OSError
        return case!='failed'
    def closed():
        calls.append('check')
        return case=='immediate' or case=='late' and now[0]>2_000_000 or case=='lag' and now[0]>=100_000
    def sleep(dt):
        now[0]+=3_000_000 if case=='late' else 50_000
    m.conn=SimpleNamespace(close_sync=close,is_closed=closed)
    if case in ('lag','immediate'):
        guest.confirm_close(m,lambda:now[0],sleep)
        assert calls.count('check')>=1 and now[0]<=2_000_000
    else:
        with pytest.raises(OSError if case=='exception' else Refused):guest.confirm_close(m,lambda:now[0],sleep)
    assert calls.count('close')==int(case!='wrong_thread')
    if case=='failed':assert calls==['close']


@pytest.mark.parametrize("role", ["source", "destination"])
def test_final_refresh(role):
    origin = 100 * NS
    edge = origin + 1800 * NS + 650_000_000
    for t in (edge - 1, edge, edge + 1):
        delta = 125_000_000 if t >= edge and role == "destination" else 500_000_000
        assert guest.next_sample(role, t, origin) == t + delta
