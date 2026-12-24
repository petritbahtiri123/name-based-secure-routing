import pytest
from stability import Refused
from accounting import ALPHABET
from pair_window_q7 import decode, offset, locate, offered


def sample(p=2,k=1988,rx=17,age=20):
    header=(p<<67)|(k<<55)|(505<<39)|(18<<26)|(rx<<13)|11
    extra=((age<<20)|(2<<10)|15)<<36 | 4095<<24 | 9<<12 | 4094
    packed=(header<<68)|extra
    return ''.join(ALPHABET[(packed>>n)&63] for n in range(138,-1,-6))


def test_fields():
    key=(2,1988*2048+73+2*157)
    assert decode(sample())[key]==[505,18,17,11,20,2,15,None,9,None,False]
    assert decode(sample(age=2048+19))[key][4::6]==[19,True]
    assert decode(sample(age=4093,rx=8191))[key][2:5]==[None,11,None]


@pytest.mark.parametrize('value',['',sample()[:-1],sample()+sample(),sample(12),'!'+sample()[1:]])
def test_reject(value):
    with pytest.raises(Refused):decode(value)


def test_exact_tick():
    lost=[[9_990_000,10_003_000,2]]
    def count(i):return offered(0,i,lost)
    assert (count(0),count(1),count(2))==(0,22,45)
    # Both measurements fit in the first 10 ms, from first to last issued.
    assert offset([(31,100,110),(52,100,9_900_000)],count)==30
    assert locate(22,count)==0 and locate(23,count)==1
    with pytest.raises(Refused):offset([(31,100,110)],count)
    with pytest.raises(Refused):offset([(31,100,110),(53,100,9_900_000)],count)
    with pytest.raises(Refused):locate(0,count)
