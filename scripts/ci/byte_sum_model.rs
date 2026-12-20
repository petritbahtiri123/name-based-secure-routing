// ABSTRACT COLLECTION MODEL ONLY. Not a verified HashMap implementation.
// Reviewed base: @BASE_SHA@
// channel_streams.rs normalized SHA-256: @SOURCE_SHA256@
use vstd::prelude::*;

verus! {
// Stable positions stand for distinct stream IDs. None is absent, Some(0) live.
pub open spec fn value(entry: Option<nat>) -> nat {
    match entry { Some(n) => n, None => 0 }
}

pub open spec fn sum(entries: Seq<Option<nat>>) -> nat
    decreases entries.len(),
{
    if entries.len() == 0 { 0 }
    else { sum(entries.drop_last()) + value(entries.last()) }
}

pub open spec fn valid(entries: Seq<Option<nat>>, total: u64) -> bool {
    total as int == sum(entries) as int
        && total <= 8_388_608
        && forall|j: int| 0 <= j < entries.len() ==> value(entries[j]) <= 1_048_576
}

pub open spec fn present(entries: Seq<Option<nat>>, i: int) -> bool {
    0 <= i < entries.len() && entries[i].is_some()
}

pub open spec fn at(entries: Seq<Option<nat>>, i: int) -> nat {
    if 0 <= i < entries.len() { value(entries[i]) } else { 0 }
}

// Addition form avoids presuming that subtraction is nonnegative.
proof fn sum_replace(entries: Seq<Option<nat>>, i: int, replacement: Option<nat>)
    requires 0 <= i < entries.len(),
    ensures
        sum(entries.update(i, replacement)) + value(entries[i])
            == sum(entries) + value(replacement),
    decreases entries.len(),
{
    reveal_with_fuel(sum, 2);
    if i == entries.len() - 1 {
        assert(entries.update(i, replacement).drop_last() =~= entries.drop_last());
    } else {
        assert(entries.update(i, replacement).drop_last()
            =~= entries.drop_last().update(i, replacement));
        sum_replace(entries.drop_last(), i, replacement);
    }
}

// Derive the removed-value bound from the sum lemma, rather than require it.
proof fn replace_preserves(
    entries: Seq<Option<nat>>, total: u64, i: int, replacement: Option<nat>,
)
    requires
        valid(entries, total),
        0 <= i < entries.len(),
        value(replacement) <= 1_048_576,
        (total as int) - (value(entries[i]) as int) + (value(replacement) as int) <= 8_388_608,
    ensures
        value(entries[i]) <= total,
        valid(entries.update(i, replacement),
            ((total as int) - (value(entries[i]) as int) + (value(replacement) as int)) as u64),
{
    sum_replace(entries, i, None);
    assert(value(entries[i]) <= total);
    sum_replace(entries, i, replacement);
    assert forall|j: int| 0 <= j < entries.update(i, replacement).len()
        implies value(entries.update(i, replacement)[j]) <= 1_048_576 by {
        if j != i { assert(value(entries[j]) <= 1_048_576); }
    }
}

proof fn empty_valid()
    ensures valid(Seq::<Option<nat>>::empty(), 0),
{
    reveal(sum);
}

proof fn append_zero_preserves(entries: Seq<Option<nat>>, total: u64)
    requires valid(entries, total),
    ensures valid(entries.push(Some(0)), total),
{
    let next = entries.push(Some(0));
    reveal_with_fuel(sum, 2);
    assert(next.drop_last() =~= entries);
    assert forall|j: int| 0 <= j < next.len()
        implies value(next[j]) <= 1_048_576 by {
        if j < entries.len() { assert(value(entries[j]) <= 1_048_576); }
    }
}

pub open spec fn remove_next(entries: Seq<Option<nat>>, total: u64, i: int)
    -> (Seq<Option<nat>>, u64)
{
    if present(entries, i) {
        (entries.update(i, None), ((total as int) - (at(entries, i) as int)) as u64)
    } else { (entries, total) }
}

proof fn remove_preserves(entries: Seq<Option<nat>>, total: u64, i: int)
    requires valid(entries, total),
    ensures
        valid(remove_next(entries, total, i).0, remove_next(entries, total, i).1),
        at(entries, i) <= total,
        total.checked_sub(at(entries, i) as u64)
            == Some(((total as int) - (at(entries, i) as int)) as u64),
        !present(entries, i) ==> remove_next(entries, total, i) == (entries, total),
        remove_next(remove_next(entries, total, i).0, remove_next(entries, total, i).1, i)
            == remove_next(entries, total, i),
        // @NEGATIVE_POSTCONDITION@
{
    if present(entries, i) {
        replace_preserves(entries, total, i, None);
    } else {
        assert(at(entries, i) == 0);
    }
}

pub open spec fn reserve_ok(entries: Seq<Option<nat>>, total: u64, i: int, amount: u64) -> bool {
    present(entries, i)
        && (at(entries, i) as int) + (amount as int) <= 1_048_576
        && (total as int) + (amount as int) <= 8_388_608
}

pub open spec fn reserve_next(entries: Seq<Option<nat>>, total: u64, i: int, amount: u64)
    -> (Seq<Option<nat>>, u64)
{
    if reserve_ok(entries, total, i, amount) {
        (entries.update(i, Some(((at(entries, i) as int) + (amount as int)) as nat)),
            ((total as int) + (amount as int)) as u64)
    } else { (entries, total) }
}

proof fn reserve_preserves(entries: Seq<Option<nat>>, total: u64, i: int, amount: u64)
    requires valid(entries, total),
    ensures
        valid(reserve_next(entries, total, i, amount).0, reserve_next(entries, total, i, amount).1),
        !reserve_ok(entries, total, i, amount)
            ==> reserve_next(entries, total, i, amount) == (entries, total),
        reserve_ok(entries, total, i, amount) ==>
            (at(entries, i) as u64).checked_add(amount)
                == Some(((at(entries, i) as int) + (amount as int)) as u64),
        reserve_ok(entries, total, i, amount) ==>
            total.checked_add(amount) == Some(((total as int) + (amount as int)) as u64),
{
    if reserve_ok(entries, total, i, amount) {
        replace_preserves(entries, total, i, Some(((at(entries, i) as int) + (amount as int)) as nat));
    }
}

pub open spec fn release_ok(entries: Seq<Option<nat>>, i: int, amount: u64) -> bool {
    present(entries, i) && amount <= at(entries, i)
}

pub open spec fn release_next(entries: Seq<Option<nat>>, total: u64, i: int, amount: u64)
    -> (Seq<Option<nat>>, u64)
{
    if release_ok(entries, i, amount) {
        (entries.update(i, Some(((at(entries, i) as int) - (amount as int)) as nat)),
            ((total as int) - (amount as int)) as u64)
    } else { (entries, total) }
}

proof fn release_preserves(entries: Seq<Option<nat>>, total: u64, i: int, amount: u64)
    requires valid(entries, total),
    ensures
        valid(release_next(entries, total, i, amount).0, release_next(entries, total, i, amount).1),
        !release_ok(entries, i, amount)
            ==> release_next(entries, total, i, amount) == (entries, total),
        release_ok(entries, i, amount) ==> amount <= total,
        release_ok(entries, i, amount) ==>
            total.checked_sub(amount) == Some(((total as int) - (amount as int)) as u64),
        release_ok(entries, i, amount) ==>
            (at(entries, i) as u64).checked_sub(amount)
                == Some(((at(entries, i) as int) - (amount as int)) as u64),
{
    if release_ok(entries, i, amount) {
        replace_preserves(entries, total, i,
            Some(((at(entries, i) as int) - (amount as int)) as nat));
        assert(at(entries, i) <= total);
    }
}
}
