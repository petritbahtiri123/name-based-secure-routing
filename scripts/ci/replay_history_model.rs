// ABSTRACT FINITE-SET MODEL ONLY; not a verified Rust HashSet implementation.
// Reviewed base: @BASE_SHA@
// channel_streams.rs normalized SHA-256: @SOURCE_SHA256@
use vstd::prelude::*;

verus! {
broadcast use vstd::set::group_set_lemmas;

// u64 IDs are opaque equality keys: no arithmetic or cryptographic meaning.
// live is the projection of all channel entries; channel selection is external.
pub open spec fn valid(history: Set<u64>, live: Set<u64>, limit: u32) -> bool {
    limit > 0 && history.len() <= limit as nat && live.subset_of(history)
}

pub open spec fn commit_allowed(history: Set<u64>, limit: u32, id: u64) -> bool {
    !history.contains(id) && history.len() < limit as nat
}

// Combined fresh preflight + immediate commit, NOT the runtime commit alone.
// other_checks abstracts earlier rejection only, never establishes authority.
pub open spec fn open_next(history: Set<u64>, live: Set<u64>, limit: u32,
    id: u64, other_checks: bool) -> (Set<u64>, Set<u64>) {
    if other_checks && commit_allowed(history, limit, id) {
        (history.insert(id), live.insert(id))
    } else { (history, live) }
}

pub proof fn empty_valid(limit: u32)
    requires limit > 0,
    ensures valid(Set::<u64>::empty(), Set::<u64>::empty(), limit),
{}

pub proof fn fresh_commit_preserves(history: Set<u64>, live: Set<u64>, limit: u32, id: u64)
    requires valid(history, live, limit), commit_allowed(history, limit, id),
    ensures
        valid(open_next(history, live, limit, id, true).0,
            open_next(history, live, limit, id, true).1, limit),
        history.subset_of(open_next(history, live, limit, id, true).0),
        open_next(history, live, limit, id, true).0.contains(id),
        open_next(history, live, limit, id, true).0.len() == history.len() + 1,
        // @NEGATIVE_POSTCONDITION@
{
    assert forall|x: u64| live.insert(id).contains(x)
        implies history.insert(id).contains(x) by {
        if x != id { assert(live.contains(x)); assert(history.contains(x)); }
    }
    assert forall|x: u64| history.contains(x)
        implies history.insert(id).contains(x) by {}
}

pub proof fn rejection_unchanged(history: Set<u64>, live: Set<u64>, limit: u32,
    id: u64, other_checks: bool)
    requires valid(history, live, limit),
        !other_checks || !commit_allowed(history, limit, id),
    ensures open_next(history, live, limit, id, other_checks) == (history, live),
        valid(open_next(history, live, limit, id, other_checks).0,
            open_next(history, live, limit, id, other_checks).1, limit),
{}

// Successful live removal projection; absent/error paths leave history unchanged too.
pub open spec fn release_next(history: Set<u64>, live: Set<u64>, id: u64)
    -> (Set<u64>, Set<u64>) { (history, live.remove(id)) }

pub proof fn release_preserves_history(history: Set<u64>, live: Set<u64>, limit: u32, id: u64)
    requires valid(history, live, limit),
    ensures release_next(history, live, id).0 == history,
        valid(release_next(history, live, id).0, release_next(history, live, id).1, limit),
        !live.contains(id) ==> release_next(history, live, id) == (history, live),
        release_next(history, release_next(history, live, id).1, id)
            == release_next(history, live, id),
{
    assert forall|x: u64| live.remove(id).contains(x) implies history.contains(x) by {
        assert(live.contains(x));
    }
    if !live.contains(id) { assert(live.remove(id) =~= live); }
    assert(live.remove(id).remove(id) =~= live.remove(id));
}

// retired may select one channel or all live IDs. Correct scope selection is unproved.
pub open spec fn revoke_next(history: Set<u64>, live: Set<u64>, retired: Set<u64>)
    -> (Set<u64>, Set<u64>) { (history, live.difference(retired)) }

pub proof fn revoke_preserves_history(history: Set<u64>, live: Set<u64>, limit: u32,
    retired: Set<u64>)
    requires valid(history, live, limit),
    ensures revoke_next(history, live, retired).0 == history,
        valid(revoke_next(history, live, retired).0, revoke_next(history, live, retired).1, limit),
        revoke_next(history, live, live).1 == Set::<u64>::empty(),
{
    assert forall|x: u64| live.difference(retired).contains(x) implies history.contains(x) by {
        assert(live.contains(x));
    }
    assert(live.difference(live) =~= Set::<u64>::empty());
}

pub proof fn retained_ids_stay_ineligible(history: Set<u64>, live: Set<u64>, limit: u32,
    id: u64, retired: Set<u64>)
    requires valid(history, live, limit), history.contains(id),
    ensures !commit_allowed(release_next(history, live, id).0, limit, id),
        !commit_allowed(revoke_next(history, live, retired).0, limit, id),
{}
}
