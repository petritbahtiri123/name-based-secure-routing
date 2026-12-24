import pytest
from stability import Refused
from gap_q7 import join

def fixture():
    # Tick 0 gives streams 0..3 one extra slot. Two missed on one stream.
    gaps=[[[9500000,10100000,2]]]+[[] for _ in range(11)]
    service=[[1,278,500,600,40,210,130,90,12,0]]
    edges=[[1,260,18,350,150,100,45,205,100,45]]
    return [(0,278,2,1,30,500)],gaps,service,edges

def test_one_bucket():
    result=join(*fixture())[0]
    assert result['streams']==1 and result['unissued']==2
    assert result['before_wake_max_ns']==100 and result['unclassified']==18
    assert result['gap_max_ns']==600000

@pytest.mark.parametrize('fault',['wrong-tick','cross-two','incomplete','wrong-total','duplicate',
                                  'bool','partition','coverage','mixed','bad-edge','bad-count'])
def test_reject_unreconciled(fault):
    ticks,gaps,service,edges=fixture()
    if fault=='wrong-tick':gaps[0][0][1]=9999999
    if fault=='cross-two':gaps[0][0][1]=20000001
    if fault=='incomplete':gaps[0]=[]
    if fault=='wrong-total':service[0][1]-=1
    if fault=='duplicate':gaps[0]*=2
    if fault=='bool':edges[0][0]=True
    if fault=='partition':gaps[0][0][2]=25
    if fault=='coverage':edges[0][2]=0
    if fault=='mixed':edges[0][0]=2
    if fault=='bad-edge':edges[0][9]=107
    if fault=='bad-count':gaps.append([])
    with pytest.raises(Refused):join(ticks,gaps,service,edges)
