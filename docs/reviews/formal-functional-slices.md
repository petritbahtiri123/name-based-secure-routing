# Extracted scalar follow-ups for backlog items 9 and 11

Base: `fa65cfb38a0775909fb06180439c74d91c37710e`. This independent patch
adds no runtime implementation. `formal_functional_slices.py` pins the complete
LF-normalized source files and extracts exactly one reviewed expression per
slice. Only field names become scalar arguments. The source hash and base are
embedded in generated inputs. Extraction is tested; refinement of surrounding
methods, callers and collections is not proved.

| Slice | Actual source | Positive contract | Mathematical negative control |
| --- | --- | --- | --- |
| deadline (item 9) | `channel_lifecycle.rs::DrainDeadline::no_later_than` | Result is one input and <= both inputs. | Result > old deadline. |
| due (item 9) | `channel_lifecycle.rs::DrainDeadline::is_due` | Due iff `now >= deadline`, including equality. | Negates that equivalence. |
| sequence (item 11) | `datagram_gate.rs::DatagramGate::send`, assignment to `next_outbound` | `checked_add(1)` yields None exactly at u64::MAX; otherwise strictly increases by one. | Result equals Some(old sequence). |

The deadline argument follows the two cases in minimum's definition: whichever
input is smaller is <= both. The due expression is the stated predicate itself.
For sequence, checked addition succeeds for old < u64::MAX and returns old+1;
at the maximum it returns None, so there is no integer wrap. These are ordinary
arithmetic arguments. There are no restrictions on scalar inputs and no custom
proof assumptions. Counterexamples to the false contracts are equal deadlines,
any now/deadline pair, and old sequence zero respectively. The negative files
append only a false postcondition, preserving the original positive contract
and function body; they must fail in postcondition checking.

These narrow slices do not establish terminal lifecycle transitions, bounded
drain construction, session cleanup, fairness, audit behavior, datagram frame
limits, token bounds, queue bounds, caller mutation ordering, or a compiled Rust
proof. In particular, the sequence slice starts after all earlier send checks;
it does not prove that all failed send paths preserve the complete state.
`DatagramGate::send` commits its prepared bucket before the observed sequence
assignment. Its transaction and queue obligations remain open.

Reuse the existing tests, without adding runtime duplicates:
`crates/nbsr-transport/tests/drain.rs::fake_clock_deadlines_cover_every_required_bound_and_saturate`
(non-async scalar test), and
`crates/nbsr-transport/src/datagram_gate.rs::tests::outbound_u64_max_is_emitted_once_and_never_wraps`.
The neighboring `grant_deadlines_can_only_shorten_drain` is asynchronous and is
not executed here; no live/network trial is authorized or needed for extraction.

Commands from the repository root:

```sh
python3 -B tests/ci/test_formal_functional_slices.py
python3 -B scripts/ci/check.py validate
python3 -B scripts/ci/formal_functional_slices.py deadline /tmp/deadline.rs
python3 -B scripts/ci/formal_functional_slices.py deadline /tmp/deadline-wrong.rs --negative-control
verus --crate-type=lib /tmp/deadline.rs
verus --crate-type=lib /tmp/deadline-wrong.rs
```

Repeat generation/verification for `due` and `sequence`. Proposed CI is a
separate reporting-only workflow, with one independently reported matrix job
per slice, fail-fast disabled, and positive verification required before
checking a negative failure. It retains the existing Verus release/hash and
read-only permissions; no branch settings or development-branch file is changed.

Local result: 3 extraction/CLI/selection tests passed. Initial workflow validation
caught missing superseded-run cancellation; concurrency was added and the check
was rerun. All three Verus positives and all three negatives are **not run**:
Verus, rustc, rustup and Cargo are absent. Rust regressions are **not run**.
Python tests and shell/schema validation cannot establish theorem validity;
these are source-linked proof inputs awaiting verification, not completed source
proofs. No dependency/toolchain was downloaded to work around the blocker.
