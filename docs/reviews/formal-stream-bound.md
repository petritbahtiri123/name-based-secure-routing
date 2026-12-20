# Conditional stream-count proof and verifier draft

Status: mathematical induction below; generated Verus obligations **not run** on
this cloud. Generator/CLI tests are separate evidence. No proof of the compiled
Rust crate or refinement from the model to the runtime is claimed.

Reviewed base: `8b21f819e3efb08d73fb4fa155ec4c06bb9e2659` (PR #6).
The PR head was unchanged on 2026-12-20; base branch
`codex/nbsr-v3-wp0-wp1` was `252e7b07c6c970e4395e8bf3c8dc512e6c52fca2`,
an ancestor two commits behind that head. There were no newer changes on these
refs at inspection. Other private/unpublished work was not inspected or modified.

`crates/nbsr-transport/src/channel_streams.rs` SHA-256, UTF-8 with CRLF normalized
to LF: `fb90286068e4ddde905aeb6494d239d51f91857a6916b8a6663470585d00584b`.
The generator refuses *any* change to this file, including its tests, until the
correspondence is reviewed. This pin is a review guard, not a refinement proof.

## Statement and assumptions

For a live `ChannelStreams` object and channel ID c, let S(c) be the domain of
`channels[c].streams`, or the empty set if c is absent. Let n(c) = |S(c)|.
"Active" here means a live registry entry, including an open entry awaiting
acceptance, not merely a stream currently carrying payload. The property is
`0 <= n(c) <= 64` for every c after each completed modeled transition.

Assumptions needed to connect the statement to the inspected source:

1. Start from `ChannelStreams::new`; only the reviewed methods mutate its private
   maps. Rust safe ownership and standard HashMap/HashSet semantics hold.
2. A successful prepare and its commit form one serialized operation. The same
   state is used for both; no other insertion, duplicate-ID commit or channel
   replacement intervenes. A prepared value is committed at most once. Private
   `commit_open` does not independently check the cap. The type alone does not
   prove freshness of a previously prepared value.
3. An admitted stream ID is fresh in session-wide `used_stream_ids`. Abandoned
   prepares and failures before commit do not commit a stream. `eligible` in the
   model represents all other admission conditions and pre-commit outcomes; it
   does not prove that the runtime checks those conditions correctly.
4. For successful release accounting, channel buffered bytes equal the sum of
   its stream buffered bytes, with each value representable as `usize`. No
   allocation failure, panic, unsafe memory corruption or process crash is
   modeled. Byte consistency is backlog item 2, not proved by this harness.
5. The model uses u64 for counts bounded by 64; this embeds the reachable count
   values on Rust platforms supporting this crate. It does not model allocation,
   table capacity, diagnostics, thread scheduling, credit epoch accounting or
   asynchronous cleanup.

## Inductive argument

Base: `new` has no channel entries, so every n(c) = 0.

Open: `prepare_open` and `prepare_credited` reject if n(c) >= 64. They borrow
`&self`; neither mutates the registry or replay set. With n(c) <= 64, passing
that guard means n(c) <= 63. Under assumptions 2 and 3, `commit_open` inserts
exactly one fresh key into S(c), giving n'(c) = n(c) + 1 <= 64. It inserts that
key into `used_stream_ids` too. `commit_credited_open` sets an epoch and delegates
to the same insertion. Every distinct channel d retains S'(d) = S(d).

Rejection before commit or abandonment: no map insertion/removal occurs, so
n'(c) = n(c), S'(d) = S(d), and replay history is unchanged. This statement is
about the stream registry, not all session side effects or every error returned
by the public session API after a commit.

Release: if the channel or stream ID is absent, `release_stream` returns before
removal and n'(c) = n(c). If present, standard map removal removes exactly one
key, so n(c) >= 1 and n'(c) = n(c) - 1. Under assumption 4, the subsequent
`checked_sub(entry.buffered)` succeeds and leaves the remaining byte sum.
Other channels and `used_stream_ids` are unchanged. Thus release frees one
active slot but never makes an old stream ID reusable. A repeated release of
the same ID is an absent-ID case. Do **not** infer that every failed release is
atomic without assumption 4: the source removes the stream before checking the
byte subtraction. This harness does not prove that byte invariant or session
credit-release success.

Revocation: `revoke_channel(c)` removes S(c), giving n'(c) = 0 and leaving each
distinct sibling untouched. `revoke_all` empties the map, giving zero everywhere.
Both retain replay history. Prepare-transition, validation, byte operations and
diagnostics do not add stream keys; committing a transition changes only the
gate. Drop ends the object's lifetime. These cases cover the methods of the
reviewed `ChannelStreams` implementation under assumption 1. Induction over
finite serialized sequences establishes the stated bound under the assumptions.

Exact boundary: for a fresh eligible ID at 63 entries, insertion reaches 64;
at 64 the prepare is rejected unchanged; releasing one present ID yields 63;
a fresh eligible ID can then reach 64 again. A different channel is unchanged
by each of these operations. This is a conditional, manually reviewed argument
about the source operations plus standard collection semantics, not a
machine-checked source proof.

## Model-to-source correspondence and remaining gap

| Model element | Inspected source | Evidence boundary |
| --- | --- | --- |
| `active >= 64` | `channel_streams.rs`: `prepare_open`, `prepare_credited`, `preflight_credited_refill` | Numeric constant and three matching guards are extracted from the pinned source. Refill itself does not insert. |
| `admit` increment / rejection | `commit_open`, `commit_credited_open`, immutable prepare methods | Count transition is manually modeled; HashMap code is not translated or verified. |
| `release` decrement / missing ID | `release_stream` | `found` implies nonzero cardinality; buffer consistency and membership correspondence are assumptions. |
| `empty_or_revoke` | `new`, `revoke_channel`, `revoke_all` | Zero projection is modeled. For revoke-all, apply the zero case to every channel; the sibling-preserving function represents single-channel removal. |
| Unchanged sibling | Map key scoping in the methods above | A distinct-channel projection is carried through the model, not a verified implementation of a map. |
| Serialized open | `session.rs`: `authorize_stream_open`, `authorize_credited_stream`, `allocate_credited_stream` | Inspected synchronous `&mut self` paths prepare and commit without an intervening await or stream insertion. No whole-program ownership/linearizability proof. |
| Terminal release | `session.rs`: `release_stream`, `release_credited_stream_terminal` | Stream removal precedes separate credit accounting; this harness does not establish a transaction over both structures. |

A direct proof requires verified collection operations, the ownership/freshness
contract for `PreparedStreamOpen`, all callers, and the adapter's lock/cancellation
boundary. An unchanged source hash cannot discharge those obligations.

## Existing runtime tests read

All following functions are in `crates/nbsr-transport/src/channel_streams.rs`:

- `sixty_four_streams_are_allowed_but_the_sixty_fifth_is_scoped`: 64/65,
  release, replacement with a fresh ID, and sibling admission.
- `credited_capacity_and_sibling_isolation_match_legacy_streams`: credited
  boundary, sibling survival, and retained replay count.
- `rejected_and_uncommitted_opens_do_not_consume_shared_session_capacity` and
  `duplicate_stream_ids_fail_across_channels_and_after_release`.
- `byte_limits_are_exact_and_failed_reservations_do_not_mutate_counts`: exact
  1 MiB per stream and 8 MiB per channel, failed reservation and integer overflow.
- `releasing_a_stream_frees_all_bytes_without_mutating_a_sibling` and
  `revoking_one_channel_removes_only_its_stream_and_byte_state`.

These tests were inspected in current source, not recovered from archives.
They have **not** been executed in this cloud: Cargo/Rustup and a Cargo cache
are absent. Existing tests establish examples when run, not universal proofs.

## Reproduction and evidence

Use the existing reporting-only `.github/workflows/formal-grant-time.yml` Rust
job. The patch reuses its pinned Verus download, checksum and Rust toolchain;
it adds no job, required status or publication. The Gobra job remains unchanged.
The workflow generates and runs both the positive count model and the same model
with the extra false postcondition `next.0 == active` on admission. For example,
`active=63, eligible=true` refutes that added contract. A parser or tool startup
failure does not count as the negative control: the job requires a postcondition
failure diagnostic. Positive output must report three verified functions and
zero errors. These are expected outcomes, **not observed results for this patch**.

Run from the repository root in a provisioned environment:

```sh
python3 -B tests/ci/test_formal_stream_bound.py
python3 -B tests/ci/test_formal_grant_time.py
python3 -B scripts/ci/check.py validate
python3 -B scripts/ci/formal_stream_bound.py /tmp/streams.rs
python3 -B scripts/ci/formal_stream_bound.py /tmp/streams-wrong.rs --negative-control
verus --crate-type=lib /tmp/streams.rs
verus --crate-type=lib /tmp/streams-wrong.rs
```

The final command must fail for the postcondition. Use task-owned paths and the
pinned verifier from the workflow. Do not silently install local dependencies.
After checking the existing platform Cargo cache and setting `CARGO_TARGET_DIR`,
under the `AGENTS.md` disk/job/time supervisor:

```sh
cargo test --locked --offline --manifest-path crates/nbsr-transport/Cargo.toml --lib --jobs 2 channel_streams::tests::sixty_four_streams_are_allowed_but_the_sixty_fifth_is_scoped -- --exact --test-threads=1
cargo test --locked --offline --manifest-path crates/nbsr-transport/Cargo.toml --lib --jobs 2 channel_streams::tests:: -- --test-threads=1
```

Do not select the ignored soak. The first command must collect exactly one test;
the second must include the credited and byte-accounting neighbors above.
No runtime files are changed by this patch.

Observed locally on 2026-12-20, Python 3.12.16:

| Check | Result |
| --- | --- |
| New source pin / drift / CLI / workflow selection tests | 4 passed with task-local writes allowed |
| Existing PR #6 source-extraction tests | 4 passed |
| `scripts/ci/check.py validate` | passed; remote schema/execution still required |
| New positive Verus count obligations | blocked: `verus`, `rustup` unavailable |
| New negative Verus contract control | blocked by the same missing tools; generated only |
| Real Rust boundary and byte-limit tests | blocked at preflight: Cargo and its cache absent |
| Ruff | unavailable (`No module named ruff`) |

A later read-only sandbox test invocation collected all eight formal harness
tests but could not create the CLI test temporary directory (7 passed, 1 error).
This was a filesystem restriction, not a Verus result. The same tests were
rerun with authorized temporary-file writes; retain both outcomes in the handoff.

The old [Formal Grant Time run](https://github.com/petritbahtiri123/name-based-secure-routing/actions/runs/50624445713)
was independently reported `completed/success` by GitHub for the base SHA above.
That supports only its existing grant-time harnesses and controls, not this
unpublished stream model. No push, merge, PR mutation, workflow dispatch,
production edit, benchmark, VM operation or crypto change was performed.

The ordered [functional proof backlog](formal-proof-backlog.md) keeps subsequent
work separate. No milestone or production-readiness status changes here.


## Successor evidence at 0baaec3

The historical unrun status above describes the original local draft. At
`0baaec3558df1cb13952e9b13cf3053454a961bf`, [run 50627196954](https://github.com/petritbahtiri123/name-based-secure-routing/actions/runs/50627196954)
passed the three stream-model functions and rejected the wrong contract after
explicit integer casts corrected the arithmetic postconditions. This remains
model evidence, not runtime refinement. The [concrete entry contract](formal-stream-entry-contract.md)
adds real-code tests and a reviewed source trace without altering those proven
model bodies. Its full-source pin changes solely to include the new test code;
the earlier hash and evidence above remain historical.
