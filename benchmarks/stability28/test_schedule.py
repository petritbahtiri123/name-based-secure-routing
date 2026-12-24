import pytest
import schedule as w


def test_server_epoch_windows():
    n=w.NS
    for phase in range(600):
        timers=w.windows(0,0,phase*n)
        events=w.schedule(0,0,phase*n,'destination')
        assert events==sorted(events)
        assert [x[2] for x in events if x[1]==0]==timers
        assert w.schedule(0,0,phase*n,'source')==events
        assert 86<=sum(bool(x[1]) for x in events)<=89
        for stamp,epoch,wall in events:
            if epoch:
                assert stamp==epoch*20*n-600_000_000 and 1<=epoch<=89 and wall is None
                assert all(not -9*n<=stamp-(u-phase)*n<=3*n for u in timers)
    assert all(s>=100*n+3*n for s,i,_ in w.schedule(0,100*n,100*n,'destination') if i)
    with pytest.raises(RuntimeError):w.schedule(0,0,0,'xdc')


def test_refresh_schedule():
    n=w.NS
    ordinary=w.schedule(0,0,0,'destination')
    for time in (0,2**64-1,17*n,1785*n,600*n,598*n,20*n,19*n,18*n):
        assert w.with_refresh(ordinary,0,0,0,time)==ordinary
    when=31*n+345_678_000
    expected=sorted(ordinary+[(when,-1,when)])
    assert w.with_refresh(ordinary,0,0,0,when)==expected
    assert w.with_refresh([],0,0,0,when)==[(when,-1,when)]
    assert w.with_refresh(ordinary,0,0,0,when)==expected
    assert w.with_refresh(ordinary,0,0,60*n,when)==ordinary
    assert w.with_refresh(ordinary,0,0,0,599*n)==ordinary
    assert w.with_refresh(ordinary,0,0,0,610*n)==ordinary
    assert w.with_refresh(ordinary,0,0,0,594*n)==ordinary
    assert all(i!=-1 for _,i,t in ordinary)


def test_refresh_after_renewal():
    n=w.NS
    t=80*20*n-600_000_000
    jobs=w.schedule(0,0,0,'destination')
    for delta in (0,899_999_999,-932_000_000):
        assert w.with_refresh(jobs,0,0,0,t+delta)==jobs
    for delta in (900_000_000,932_127_444,4*n):
        result=w.with_refresh(jobs,0,0,0,t+delta)
        assert len(result)==len(jobs)+1
        assert w.refresh_lead(result,t+delta)==650_000_000
        assert w.separate(t+delta,t+100_971_380)
        assert not w.separate(t+delta,t+delta-525_000_000)
    assert w.refresh_lead([],t)==1_500_000_000
    assert w.with_refresh([(t,0,1)],0,0,0,t+n)==[(t,0,1)]
