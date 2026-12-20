// ASCII SYNTACTIC MODEL ONLY. Not a proof of Go strings or idna.Lookup.
// Reviewed base: @BASE_SHA@
// canonical.go normalized SHA-256: @SOURCE_SHA256@
use vstd::prelude::*;

verus! {
pub open spec fn lower_byte(b: u8) -> u8 {
    if 65 <= b <= 90 { ((b as int) + 32) as u8 } else { b }
}
pub open spec fn lower_ascii(s: Seq<u8>) -> Seq<u8> {
    Seq::new(s.len(), |i: int| lower_byte(s[i]))
}
pub open spec fn strip_one_dot(s: Seq<u8>) -> Seq<u8> {
    if s.len() > 0 && s.last() == 46 { s.drop_last() } else { s }
}
pub open spec fn normalize(s: Seq<u8>) -> Seq<u8> { lower_ascii(strip_one_dot(s)) }
// A superset of accepted ordinary ASCII names, not a DNS/IDNA validator.
pub open spec fn admissible(s: Seq<u8>) -> bool {
    strip_one_dot(s).len() > 0 && strip_one_dot(s).last() != 46
        && forall|i: int| 0 <= i < s.len() ==> s[i] < 128
}

pub proof fn lower_byte_properties(b: u8)
    ensures lower_byte(lower_byte(b)) == lower_byte(b),
        (lower_byte(b) == 46) == (b == 46),
        b < 128 ==> lower_byte(b) < 128,
        !(65 <= lower_byte(b) <= 90),
{}

pub proof fn lower_sequence_idempotent(s: Seq<u8>)
    ensures lower_ascii(s).len() == s.len(),
        lower_ascii(lower_ascii(s)) == lower_ascii(s),
{
    assert forall|i: int| 0 <= i < s.len()
        implies lower_byte(lower_byte(s[i])) == lower_byte(s[i]) by {
        lower_byte_properties(s[i]);
    }
    assert(lower_ascii(lower_ascii(s)) =~= lower_ascii(s));
}

pub proof fn normalized_suffix_stable(s: Seq<u8>)
    requires admissible(s),
    ensures normalize(s).len() > 0, normalize(s).last() != 46,
        strip_one_dot(normalize(s)) == normalize(s),
{
    let t = strip_one_dot(s);
    lower_byte_properties(t.last());
    assert(lower_ascii(t).last() == lower_byte(t.last()));
}

pub proof fn normalization_idempotent(s: Seq<u8>)
    requires admissible(s),
    ensures normalize(normalize(s)) == normalize(s),
        // @NEGATIVE_POSTCONDITION@
{
    normalized_suffix_stable(s);
    lower_sequence_idempotent(strip_one_dot(s));
}
}
