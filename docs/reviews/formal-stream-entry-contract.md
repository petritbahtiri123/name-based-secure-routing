# Item 1a: concrete legacy stream-entry contract

Review base: `0baaec3558df1cb13952e9b13cf3053454a961bf` (PR #6).
This is a manually reviewed source contract with real Rust regression tests,
**not a new machine-checked proof of the Rust implementation**. The Rust tests
are prepared but cannot be compiled or executed in this cloud: Cargo, rustc,
Rustup and the dependency cache are absent. Item 1 remains open.

## Preserve the completed model proof

[Run 50627196954](https://github.com/petritbahtiri123/name-based-secure-routing/actions/runs/50627196954)
for this base completed successfully. The supplied log evidence reports 3/3
stream-model functions verified and the false postcondition rejected. The
GitHub run API was independently checked for the matching SHA and success.
The `as int` fixes in the model's arithmetic postconditions are retained.
No model function, postcondition or negative control is changed here.

Adding Rust tests changes the full-file fingerprint, so the **only** edit in
`scripts/ci/formal_stream_bound.py` is `SOURCE_SHA256`. The source pin still
covers the entire file. The old base marker describes the original model
review, not this test patch. Comparison of generated programs after their
provenance comments shows identical positive and negative Verus bodies.
This reuses historical proof evidence for those bodies; it is not a new
verifier execution or proof of the new tests.

## Observation and chosen execution boundary

Concrete observation, with no independent mutable count:

- `D(c) = keys(channels[c].streams)`, or the empty set if the channel is absent.
- `N(c) = channels[c].streams.len()`, or zero when absent.
- `H = used_stream_ids`.

`count_contract::snapshot` copies the **actual** map keys and replay set after
calling production methods. `live_count` reads the actual map length. Expected
sets are derived from the observed pre-state plus the requested operation;
they are test assertions, not inputs to the implementation or verifier oracles.

The narrow entry point is `ChannelStreams::prepare_open` immediately followed
by `ChannelStreams::commit_open`, with no intervening registry mutation. The
existing real envelope decoder and `StreamGate::authorize_open` are exercised
through the existing `open` fixture. There is no mock map, replacement gate,
new arithmetic state machine, `assume`, proof admission or vacuous contract.

This is not the public session admission transaction. Its caller is
`ControlSession::authorize_stream_open` in `crates/nbsr-transport/src/session.rs`:
it checks session/version/replay/control/channel state, prepares, audits, then
commits the stream before `commit_source_control`. An error at the public
boundary is therefore not defined here as proof of an unchanged registry.

## Reviewed source contract for prepare and commit

Let c and fresh stream ID s be supplied by a valid legacy envelope. Begin with
`N(c) < 64`, `s` absent from both `D(c)` and `H`, sufficient replay capacity,
and a channel/envelope accepted by the real gate. Assume normal completion,
standard Rust collection/ownership semantics, and no mutation between prepare
and commit. These are explicit premises, not proof of caller compliance.

1. `prepare_open(&self, ...)` returns a prepared value and leaves every `D`,
   `N` and `H` unchanged. If the capacity check sees 64, it rejects unchanged.
   Dropping a prepared value also changes none of these structures.
2. On `commit_open(prepared)`, `used_stream_ids.insert(s)` gives `H' = H ∪ {s}`.
3. `channels.entry(c).or_insert_with(...)` either selects the existing channel
   or creates one with an empty stream map and zero buffered count.
4. `.streams.insert(s, StreamEntry { buffered: 0, credit_epoch: None, ... })`
   on this chosen legacy path gives `D'(c) = D(c) ∪ {s}`. Since s is fresh,
   `N'(c) = N(c)+1 <= 64`. Other channels retain their domains. The inserted
   entry has zero buffered bytes; an existing channel's buffer is unchanged.
5. Diagnostics follow insertion and do not insert another registry entry.

The cardinality step uses the ordinary set/HashMap insertion law. That law and
its application to the compiled Rust collection are **not** discharged by
Verus here. The source trace establishes where the abstract count is read and
changed; it does not turn the prior count model into a whole-code theorem.
Private prepared values are moved at commit, but a move alone does not prove
freshness of previously prepared values. The selected immediate path excludes
intervening mutation; arbitrary prepare/commit schedules remain an open proof
obligation, not a claim derived from the tests.

## Release without the global byte-sum invariant

For `ChannelStreams::release_stream(c,s)`, the count-only source contract can
be stated independently of the success/error return value. On normal return:

- If c or s was absent, no stream entry is removed.
- If s was present, `.streams.remove(&s)` removes exactly that entry, so
  `D'(c)=D(c)\{s}` and `N'(c)=N(c)-1`. Other domains and H are unchanged.

The later `checked_sub(entry.buffered)` has no insertion or restoration branch.
Consequently this cardinality statement does not require a byte-sum invariant
and does not claim that every `Err` is nonmutating. It relies on standard
collection semantics and is a manual source argument, not a machine proof.

For a **successful** bounded release path, narrow the premise to the removed
entry having `buffered == 0`. This is established concretely by legacy commit
and checked in the regression. For any representable channel value b,
`b.checked_sub(0) == Some(b)`, so byte subtraction cannot fail. An uncredited
entry returns `Ok(None)`, removes one key and retains replay history. The
second release is the absent-ID case and changes nothing. This proof step
uses no assertion that b equals the sum of all stream bytes. The tests use
ordinary zero-byte states reached by real opens; they do not fabricate
inconsistent state or reproduce error-state behavior.

For nonzero-byte success, the needed local inequality is
`channel.buffered >= entry.buffered`; proving it for all reachable states
requires the still-open byte-accounting work. Session-level credit release
and post-removal errors remain separate obligations.

## Tests and negative control

All three new tests live under `channel_streams::tests::count_contract` in
`crates/nbsr-transport/src/channel_streams.rs` and call its actual methods:

| Test | Executed operations and assertions when run |
| --- | --- |
| `legacy_prepare_commit_adds_exactly_one_fresh_entry_at_each_count` | For representative states with every initial count 0..64, actual immutable prepare, dropped prepare, immediate commit or capacity rejection; exact map-domain/replay extension, sibling preservation, fresh-entry zero bytes/legacy epoch, duplicate rejection. |
| `zero_byte_release_removes_exactly_one_entry_and_retains_replay` | For initial counts 1..64 reached through actual opens, inspect zero-byte entry, actual removal, exact domain difference, unchanged replay/sibling, then duplicate release and absent channel. |
| `wrong_no_increment_contract_is_rejected_by_real_commit` | Build 63 actual entries, prepare and commit the 64th, then deliberately assert the false unchanged-count contract. `#[should_panic(expected = "negative control: fresh commit leaves count unchanged")]` accepts only that panic message. Setup/decoder failures have different messages and fail the test. |

The negative control is an ordinary Rust expected-panic test, **not** a Verus
counterexample. It must actually execute before its result can be called a pass.
These finite tests do not quantify over all possible IDs, maps or schedules.
No successful Rust test result is claimed for this patch yet.

## Callers and remaining obligations

| Path | Current relation to item 1a | Still open |
| --- | --- | --- |
| `session.rs::authorize_stream_open` | Synchronous `&mut self` prepare/audit/commit ordering inspected; no await between prepare and commit. New tests exercise its underlying registry pair, not the full caller. | Prove caller invariants, all audit/control failures, public-result semantics and the borrow/collection refinement. |
| `session.rs::authorize_credited_stream`, `allocate_credited_stream`, `prepare_credited_stream_open` | Reach `commit_credited_open`, which delegates to insertion. | Credit reservation/consume/allocation atomicity, authority recheck, epoch assignment and every intervening failure. Existing credited tests are finite evidence only. |
| `channel_streams.rs::preflight_credited_refill`; `session.rs` refill handling | Read-only capacity check is not an entry insertion. | Relate refill state to live-entry capacity under the whole caller transaction. |
| `channel_streams.rs::revoke_channel`, `revoke_all` | Source removes channel maps. | Full domain/frame and diagnostics correspondence, credit state, concurrent revocation/commit serialization. Not covered by the new contract tests. |
| `session.rs::release_stream`, `release_credited_stream_terminal` | Call real removal then perform separate credit operations. | Error/terminal ownership semantics across both structures and nonzero-byte accounting. |
| `quinn_adapter.rs` credited opener/acceptor and terminal owner cleanup | Adapter reaches credited allocation/admission and terminal release. | Locks, guard lifetime, dropped futures, cancellation, close/revoke races and one cleanup owner. No async/concurrency proof here. |

## Reproduction and observed checks

With an already provisioned cache, set `CARGO_TARGET_DIR` to that verified
platform cache and use the existing `AGENTS.md` two-job, disk and 120-second
cleanup-inclusive supervision rules. No sockets or benchmark run are needed.
Run the exact positive first, the release positive, then the wrong-contract test:

```sh
cargo test --locked --offline --manifest-path crates/nbsr-transport/Cargo.toml --lib --jobs 2 channel_streams::tests::count_contract::legacy_prepare_commit_adds_exactly_one_fresh_entry_at_each_count -- --exact --test-threads=1
cargo test --locked --offline --manifest-path crates/nbsr-transport/Cargo.toml --lib --jobs 2 channel_streams::tests::count_contract::zero_byte_release_removes_exactly_one_entry_and_retains_replay -- --exact --test-threads=1
cargo test --locked --offline --manifest-path crates/nbsr-transport/Cargo.toml --lib --jobs 2 channel_streams::tests::count_contract::wrong_no_increment_contract_is_rejected_by_real_commit -- --exact --test-threads=1
```

Each command must collect **one** test. Then run the `channel_streams::tests::`
neighbors, including the existing byte-limit regressions, without ignored soak.
Actual collection/execution is blocked here by the missing Rust tools/cache;
source enumeration of three tests is not compiled collection.

`python3 -B scripts/ci/check.py rust --list` confirms the existing `rust-library`
profile runs `--lib` without a test-name filter; it will include these normal
unit tests. That profile enables its existing `benchmark-harness` feature but
does not run a benchmark. No CI workflow, privilege or required-check change
is needed. Existing Python source-pin/CLI tests and workflow validation are
run separately; their results are recorded in the delivery manifest.

Status closed in this tranche: concrete observation and reviewed operation
contract are written; real-code positive and negative tests are prepared.
Status **not closed**: Rust execution/formatting, direct verifier proof of
HashMap operations, all-caller refinement, and backlog item 1 as a whole.
