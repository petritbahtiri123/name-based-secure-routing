// CBOR definite header MODEL: majors 0..5, arguments 0..65535 only.
// Base @BASE_SHA@; source LF SHA-256 @SOURCE_SHA256@
use vstd::prelude::*;
verus! {
pub open spec fn head(m: int, a: int) -> Seq<int> {
    if a < 24 { seq![32*m+a] }
    else if a <= 255 { seq![32*m+24, a] }
    else { seq![32*m+25, a/256, a%256] }
}
pub open spec fn major(s: Seq<int>) -> int { s[0]/32 }
pub open spec fn argument(s: Seq<int>) -> int {
    if s[0]%32 < 24 { s[0]%32 }
    else if s[0]%32 == 24 { s[1] }
    else { 256*s[1]+s[2] }
}
pub proof fn header_round_trip(m: int, a: int)
    requires 0 <= m <= 5, 0 <= a <= 65535,
    ensures major(head(m,a)) == m, argument(head(m,a)) == a,
        // @NEGATIVE_POSTCONDITION@
{
    assert(a == 256*(a/256)+a%256);
}
pub proof fn canonical_width(m: int, a: int)
    requires 0 <= m <= 5, 0 <= a <= 65535,
    ensures head(m,a).len() == (if a < 24 { (1 as nat) } else if a <= 255 { (2 as nat) } else { (3 as nat) }),
        forall|i:int| 0 <= i < head(m,a).len() ==> 0 <= (#[trigger] head(m,a)[i]) <= 255,
{
    assert(0 <= a/256 <= 255);
    assert(0 <= a%256 < 256);
}
pub proof fn header_injective(m: int, a: int, n: int, b: int)
    requires 0 <= m <= 5, 0 <= a <= 65535, 0 <= n <= 5, 0 <= b <= 65535,
        head(m,a) == head(n,b),
    ensures m == n, a == b,
{
    header_round_trip(m,a);
    header_round_trip(n,b);
}
}
