// Serialized retained-record MODEL, not a Go or storage proof.
// Base @BASE_SHA@; source LF SHA-256 @SOURCE_SHA256@
use vstd::prelude::*;
verus! {
// terminal=false is pending. Digests are opaque values compared for equality.
pub open spec fn complete(terminal: bool, old: Seq<u8>, proposed: Seq<u8>,
    same_digest: bool, fits: bool) -> (bool, Seq<u8>, bool) {
    if !same_digest || !fits || proposed.len() == 0 { (terminal, old, false) }
    else if terminal { (terminal, old, old == proposed) }
    else { (true, proposed, true) }
}
// Existing-record Begin branch only: 0=conflict, 1=pending, 2=replay.
// No owner result exists in this retained-record branch.
pub open spec fn retry(terminal: bool, same_digest: bool) -> int {
    if !same_digest { 0 } else if terminal { 2 } else { 1 }
}
pub proof fn retained_retry(terminal: bool, same_digest: bool)
    ensures 0 <= retry(terminal, same_digest) <= 2,
        (retry(terminal, same_digest) == 0) == !same_digest,
        (retry(terminal, same_digest) == 2) == (same_digest && terminal),
{}
pub proof fn terminal_preserved(old: Seq<u8>, proposed: Seq<u8>, same_digest: bool, fits: bool)
    ensures complete(true, old, proposed, same_digest, fits).0,
        complete(true, old, proposed, same_digest, fits).1 == old,
        complete(true, old, proposed, same_digest, fits).2 ==
            (same_digest && fits && proposed.len() > 0 && old == proposed),
{}
pub proof fn rejected_unchanged(terminal: bool, old: Seq<u8>, proposed: Seq<u8>,
    same_digest: bool, fits: bool)
    requires !complete(terminal, old, proposed, same_digest, fits).2,
    ensures complete(terminal, old, proposed, same_digest, fits).0 == terminal,
        complete(terminal, old, proposed, same_digest, fits).1 == old,
{}
pub proof fn completion_idempotent(terminal: bool, old: Seq<u8>, proposed: Seq<u8>)
    requires proposed.len() > 0,
        !terminal || old == proposed,
    ensures complete(terminal, old, proposed, true, true).2,
        complete(complete(terminal, old, proposed, true, true).0,
            complete(terminal, old, proposed, true, true).1, proposed, true, true)
            == complete(terminal, old, proposed, true, true),
        // @NEGATIVE_POSTCONDITION@
{}
}
