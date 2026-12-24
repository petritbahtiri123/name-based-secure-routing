import pytest
from stability import Refused
from worker_wait_q7 import frames, estimate, adjacent

def test_match_by_sequence_not_row_number():
    a=frames([[1,300,500],[2,500,800]])
    b=frames([[2,10,3800],[1,10,3600]])
    # Intersect [3100,3400] with [3000,3500].
    assert estimate(a,b,600)==(3100,3400,2)
    with pytest.raises(Refused):estimate(a,{1:b[1]},600)
    with pytest.raises(Refused):frames([[1,300,500],[1,300,500]])
    with pytest.raises(Refused):frames([[True,300,500]])
    with pytest.raises(Refused):estimate(a,frames([[1,10,3700],[2,10,4800]]),600)
    with pytest.raises(Refused):estimate(a,b,10**11)

def test_no_filling_or_double_counting():
    samples=[500,10000900,20000200,30001000]
    waits=[None,0,1520,400]
    assert adjacent(samples,waits,10000000,0,200)==[(1,0),(2,1520)]
    assert adjacent(samples,[None,0,None,400],10000000,0,200)==[(1,0),(2,None)]
    with pytest.raises(Refused):adjacent([500,None,20000200,30001000],waits,10000000,0,200)
    with pytest.raises(Refused):adjacent(samples,waits,30000000,0,200)
