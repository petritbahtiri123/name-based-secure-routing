import pytest
from accounting import ALPHABET
from stability import Refused
from peak_q7 import decode, candidates


def code(n):
    return ''.join(ALPHABET[(n >> b) & 63] for b in range(30,-1,-6))


def sample(n=1, missing=0, peak=100):
    return code((n<<26)|(missing<<16)|peak)


def test_decode_multiblock_and_unknown():
    rows=list(decode([sample()*6000,sample(1,1,0)],'Pg'*6000+'__',6001))
    assert len(rows)==6001 and rows[0][0]==rows[5999][0]==100
    assert rows[0][1]['dominant']=='receive_to_wake'
    assert rows[-1]==(0,None,1)
    assert list(decode([sample(2,1)],'Pg',2))[0][1]['dominant']=='incomplete'


@pytest.mark.parametrize('chunks,parts,count',[
    ([], '',0),([sample()],'P',1),([sample()],'__',1),
    ([sample()],'Pg',2),([sample(1,2)],'Pg',1),([sample(1,1)],'Pg',1),
    ([sample(),sample()],'PgPg',2),([sample()],'zz',1),(['$$$$$$'],'Pg',1),
])
def test_reject_invalid(chunks,parts,count):
    with pytest.raises((Refused,ValueError)):
        list(decode(chunks,parts,count))


def test_intervals_cover_carry_and_offset_uncertainty():
    gap=dict(index=20,write_max_ns=300_000,response_max_ns=2_000_000)
    assert list(candidates(gap,9_000_000,9_200_000,30))==[20,21,22]
    with pytest.raises(Refused):
        candidates(gap,9_000_000,9_200_000,22)
    with pytest.raises(Refused):
        candidates(gap,9_200_000,9_000_000,30)
