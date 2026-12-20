# Item 2a: reservation caps and failure preservation

Base: `9933c1d319a9065f3332f8ae8457a209b458e051`, verified as draft PR #6's
head before editing. Scope: `ChannelStreams::reserve_bytes` in
`crates/nbsr-transport/src/channel_streams.rs`. Runtime code and existing Rust
tests remain byte-for-byte unchanged. This is a source-linked **scalar model**
and manual source argument, not a direct proof of the compiled Rust map code.
New Verus obligations have not run in this cloud; the verifier/toolchain/cache
are absent. No pass is inferred from generation or Python tests.

The prior [run 50628432025](https://github.com/petritbahtiri123/name-based-secure-routing/actions/runs/50628432025)
is successful for this base. It covers the existing grant-time and stream-count
proofs, not this new byte-reservation obligation. The prior three real registry
regressions passed on Linux and Windows according to the supplied handoff.
Historical 28K and Windows crash-recovery CI issues are outside this tranche;
they were neither investigated nor changed.

## Property, execution boundary and types

After the target channel/stream lookups and existing gate check succeed, let
`s` and `c` be their stored buffered byte counts and `b` the reservation request.
For 64-bit Rust `usize`, all three are in `0..=2^64-1`. Define mathematical
integer sums `S=s+b`, `C=c+b`, with stream cap 1,048,576 and channel cap 8,388,608.

The generated function has no preconditions about initial counts, eligibility
or sum consistency. For its arithmetic slice it specifies:

- Acceptance iff `S <= 1,048,576 && C <= 8,388,608`.
- Acceptance returns exactly `(S,C)` and each total is within its own cap.
- Every rejection returns exactly the old pair `(s,c)`.

The contract uses explicit `as int` casts for mathematical sums; executable
checked additions retain finite-width u64 semantics. No unchecked addition is
used to decide overflow. The u64 mapping is only for 64-bit `usize` (the existing
Linux/Windows x86-64 targets); this harness does not verify 32-bit targets.
The scalar slice excludes membership/authorization checks and collapses the
runtime error enum to `false`; it does not model an eligibility oracle. No
precondition asserts the desired caps or that the additions succeed.

## Source extraction and review guard

`scripts/ci/formal_byte_reservation.py` binds the entire normalized source file
to SHA-256 `f7880a27e6ddfc58d2d1e5be464bba19a0a34362654ecf1089ace166872c5311`.
UTF-8 CRLF is normalized to LF. Any source drift requires a new correspondence
review, including changes to assignment order. The generator also checks the
reviewed method shape, two checked additions in order, cap declarations, exact
rejection guard and final assignments. The hash is a drift guard, not a proof.

| Actual source expression/operation | Generated counterpart | Remaining correspondence obligation |
| --- | --- | --- |
| `entry.buffered.checked_add(bytes)` | `stream.checked_add(bytes)` on u64 | Identify the actual map entry; equate usize and u64 on the target. |
| `channel.buffered.checked_add(bytes)` | `channel.checked_add(bytes)` on u64 | Identify the channel total and preserve exclusive access. |
| Each `.ok_or(StreamReject::OverCapacity)?` | `match` with `None => (false,stream,channel)` | Manual translation of early error propagation, not extraction of the whole Rust function. |
| `stream_buffered > MAX_BUFFERED_PER_STREAM || channel_buffered > MAX_BUFFERED_PER_CHANNEL` | Same extracted guard with extracted numeric constants | Numeric source guard is checked against independently fixed contract caps. |
| The two assignments followed by `Ok(())` | `(true,stream_buffered,channel_buffered)` | Tuple values represent the two writes; maps and mutation are not verified by this scalar harness. |

The generated input introduces no custom trusted/external-body helper,
`assume`, proof admission or vacuous theorem. It uses the pinned
[vstd checked-add specification](https://github.com/verus-lang/verus/blob/release/0.2026.12.13.c2ee748/source/vstd/std_specs/num.rs)
(source blob `f38959a6446030b2ccbe1b93e73b5a449b3d75ff`), inspected during this
review. Upstream expresses the standard-library contract with
`assume_specification`: overflow returns None, otherwise it returns the exact
sum. That standard library contract is part of the trusted base; this patch
does not re-prove Rust's implementation of checked_add or introduce a custom
assumption of the reservation property. The generated program is an adapted arithmetic
fragment, never labelled as proof of the entire original implementation.

## Manual source argument

Both target lookups can fail, and the existing credited/opened gate can reject,
before a buffered field is assigned. Merely obtaining mutable references does
not change their stored totals. These early failures are outside the generated
slice; their no-write property is a source observation.

In the arithmetic slice, let M be the machine maximum. If S > M, the first
checked addition returns None before either assignment. If S <= M but C > M,
the second addition returns None, again before either assignment. If both sums
are representable but either cap fails, the cap branch returns before either
assignment. Every rejection therefore preserves both totals on normal return.

Otherwise both additions produced exact sums and both cap comparisons passed.
The final assignments store those exact values; neither is followed by another
fallible operation before `Ok(())`. Acceptance is within both caps. Conversely,
when both mathematical sums are within their caps, they are below M on a 64-bit
target, so neither addition overflows and the cap guard is false. This proves
the stated arithmetic equivalence under ordinary integer semantics.

No byte-sum invariant is used in that argument: s and c are independent inputs.
An already over-cap initial total can be rejected and remain over-cap; the
contract promises caps on **acceptance**, not a repair of arbitrary initial
state. The source's `&mut self` provides an exclusive synchronous method call;
whole-program aliasing, caller enforcement and runtime refinement are not
proved here. The public caller in `session.rs::reserve_stream_bytes` adds its
own session/channel checks and audit handling; those are outside the slice.

## Existing real tests reused

`channel_streams::tests::byte_limits_are_exact_and_failed_reservations_do_not_mutate_counts`
already exercises the real implementation: eight exact 1 MiB reservations,
stream-cap rejection, channel-cap rejection, a one-byte release followed by
successful reservation, and a `usize::MAX` overflow attempt followed by a
successful one-byte release. This existing test remains unchanged.

The neighboring `releasing_a_stream_frees_all_bytes_without_mutating_a_sibling`
and `revoking_one_channel_removes_only_its_stream_and_byte_state` remain useful
regressions but do not discharge the release or sum-invariant proof. No duplicate
Rust boundary tests were added. The existing runtime overflow test does not by
itself exercise every arithmetic branch; the model obligation quantifies over
all u64 inputs, including independent overflow of either sum.

Run the exact existing reservation test first from a full, provisioned checkout,
using the verified `CARGO_TARGET_DIR`, offline cache and `AGENTS.md` supervisor:

```sh
cargo test --locked --offline --manifest-path crates/nbsr-transport/Cargo.toml --lib --jobs 2 channel_streams::tests::byte_limits_are_exact_and_failed_reservations_do_not_mutate_counts -- --exact --test-threads=1
```

Require one collected test. If appropriate after that, run the existing
`channel_streams::tests::` neighbors without the ignored soak. This cloud has
no Cargo/rustc/Rustup/cache, so actual collection/execution is blocked here.
This task used an isolated sparse checkout; missing unrelated files are not
repository defects. No dependency installation, live network test or benchmark
is authorized by these commands or by the proof-input workflow.

## Positive and negative verifier entry points

The existing reporting-only `.github/workflows/formal-grant-time.yml` Rust job
now generates `bytes.rs` and `bytes-wrong.rs` using the same pinned Verus and
Rust toolchain as the completed earlier obligations. It requires positive
output `verification results:: 1 verified, 0 errors`. The negative input adds
only the deliberately false postcondition `outcome.0 ==> outcome.1 == stream`.
For example, s=0, c=0, b=1 satisfies admission and contradicts that contract.
This is an algebraic witness, not an observed verifier run.

The positive is run first under `set -euo pipefail`. The negative must exit
nonzero **and** report `postcondition not satisfied`. A parser/type/tool error
alone cannot pass the control, and unexpected success fails the job. Existing
Verus/Gobra obligations, downloads/checksums, permissions and job timeouts are
unchanged. Nothing was pushed or dispatched.

```sh
python3 -B tests/ci/test_formal_byte_reservation.py
python3 -B scripts/ci/formal_byte_reservation.py /tmp/bytes.rs
python3 -B scripts/ci/formal_byte_reservation.py /tmp/bytes-wrong.rs --negative-control
verus --crate-type=lib /tmp/bytes.rs
verus --crate-type=lib /tmp/bytes-wrong.rs
```

Use task-owned paths and the provisioned pinned tool. Generation and extraction
checks are ordinary tests, not verifier successes. Exact local checks, generated
input hashes and patch identity are retained in the delivery manifest.

## Local result at 2026-12-20

| Check | Observed outcome |
| --- | --- |
| New generator/source/CLI/workflow tests | 4 passed |
| Combined existing and new formal harness tests | 13 passed |
| Workflow security validation and shell syntax | passed; hosted execution still required |
| New Verus positive / negative obligation | not run: Verus/Rustup absent |
| Existing Rust byte-boundary test | not run: Cargo/rustc/cache absent |
| Runtime source and earlier proof generators | byte-identical to base |

## Still open in backlog item 2

- Execute the new positive/negative Verus obligations and the existing real
  Rust boundary test on this patch; no new formal pass is claimed yet.
- Prove the correspondence of actual lookups, gate checks, field writes and
  caller synchronization to the arithmetic slice.
- Prove `channel.buffered == sum(entry.buffered)` inductively over all mutators.
- Prove `release_bytes`, nonzero `release_stream`, revocation and cancellation
  accounting, including each return/error boundary, separately.
- Cover additional pointer widths if they become supported targets.

Only the reservation arithmetic/failure-preservation obligation is prepared
here. Neither release correctness nor the global sum invariant is closed.
