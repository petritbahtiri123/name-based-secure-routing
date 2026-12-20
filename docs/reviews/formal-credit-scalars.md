# Item 4: checked epoch and assignment arithmetic

Base source remains fa65cfb38a0775909fb06180439c74d91c37710e.
This follow-up applies after the first integration patch. It extends the
existing scalar generator and independent CI matrix, without runtime changes.

`stream_credit.rs::request_refill` computes `current.number.checked_add(1)`
before storing a pending refill. The extracted expression returns None exactly
at u64::MAX; every Some result is the exact strictly larger epoch. The field
projection becomes the scalar `epoch`. This does not prove refill eligibility,
activate_refill correspondence, two-epoch ownership, or arbitrary caller traces.

`stream_credit.rs::release_assignment` uses `assigned.checked_sub(1)` before
assignment. The extracted scalar u8 expression returns None at zero, otherwise
Some(old-1), strictly less than old. This does not prove that the number equals
live assignments, that each release has an owner, or the earlier channel/epoch
lookup. Under Rust RHS-before-assignment semantics the checked-sub error returns
before assignment, but that source observation is not a whole-method proof.

Both inputs preserve unrestricted typed preconditions and positive contracts.
The negative adds `out == Some(old)` with the same body; it is false at zero and
at every successor/predecessor case. Positive verification must pass first;
negative must exit nonzero for `postcondition not satisfied`, never a parser
failure. Source hashes and extraction shapes remain checked. Whitespace-only
normalization of extracted tokens is now explicit; old deadline/due/sequence
contracts and controls are unchanged.

Reuse existing unit tests (not executed here):
`same_slot_race_commits_once_and_epoch_never_wraps`,
`draining_and_current_accept_old_new_reordering_but_never_a_third_epoch`,
and `exact_sixty_four_slots_exhaust_without_wrapping_or_allocation` in the same
source file. No duplicate runtime tests or alternative implementation added.

Commands:

```sh
python3 -B tests/ci/test_formal_functional_slices.py
python3 -B scripts/ci/formal_functional_slices.py epoch /tmp/epoch.rs
python3 -B scripts/ci/formal_functional_slices.py epoch /tmp/epoch-wrong.rs --negative-control
verus --crate-type=lib /tmp/epoch.rs
verus --crate-type=lib /tmp/epoch-wrong.rs
```

Repeat with `assignment`. The CI matrix reports five independent slices;
new epoch/assignment each require 1 verified, 0 errors plus the expected false
postcondition rejection. Local positive/negative Verus outcome: NOT RUN, no
exit code or proof count available (Rust/Verus absent). Generator tests are not
formal evidence. Item 4 remains open. Signing/pushing is delegated to the
existing authorized checkout because this cloud has no configured signing route.
