// ABSTRACT SERIALIZED FIXTURE STATE ONLY; not a proof of Mutex or production cleanup.
// Reviewed base: @BASE_SHA@
// connector_cleanup.rs normalized SHA-256: @SOURCE_SHA256@
use vstd::prelude::*;

verus! {
// T is an opaque completion outcome, preserving the exact value, not just success/failure.
pub open spec fn first_result<T>(old: Option<T>, incoming: T) -> Option<T> {
    if old.is_some() { old } else { Some(incoming) }
}

pub proof fn first_completion_records<T>(incoming: T)
    ensures first_result(None, incoming) == Some(incoming),
{}

pub proof fn existing_completion_preserved<T>(old: Option<T>, incoming: T)
    ensures
        first_result(old, incoming).is_some(),
        old.is_some() ==> first_result(old, incoming) == old,
        old.is_none() ==> first_result(old, incoming) == Some(incoming),
        // @NEGATIVE_POSTCONDITION@
{}

pub proof fn repeated_completion_is_idempotent<T>(old: Option<T>, first: T, later: T)
    ensures first_result(first_result(old, first), later) == first_result(old, first),
{}
}
