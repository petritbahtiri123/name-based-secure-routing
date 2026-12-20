# Item 6: exact channel admission capacity guard

Reviewed source/base: `c92526078e9b242f7a2a3e99f4fb96d82f1fc566`.
`scripts/ci/formal_channel_capacity.py` pins LF-normalized
`crates/nbsr-transport/src/channel_registry.rs` and extracts the entire
session/service capacity condition in `ChannelRegistry::preflight_pending`.
It translates six field/count projections to scalar arguments; comparison,
addition and disjunction are retained from the source expression.

## Contract and arithmetic premises

Let p/a be pending/active session counts, sp/sa the same service's counts, and
C/S the configured caps. On a 64-bit usize target the extracted u64 guard
returns rejection exactly when `p+a >= C || sp+sa >= S`.
Requires: each of the two sums is representable in u64. These premises are
explicit because the source uses ordinary addition, not checked addition.
They are NOT proved here from map cardinalities, replay-store bounds or callers.
For another pointer width a corresponding usize bound/refinement is required.
Caps need not be positive for this scalar theorem: zero rejects automatically.

If the guard does not reject, integer discreteness gives `p+a+1 <= C` and
`sp+sa+1 <= S`. Since the caps fit in u64, p and sp can each be incremented
without overflow. This is arithmetic headroom for one fresh pending entry;
it does not prove that actual insertion creates exactly one fresh map entry.
The guard has no side effects. `preflight_pending` has an immutable receiver,
but no claim is made that a complete rejected admission transaction leaves
all diagnostics, audit or caller state unchanged.

The negative control adds the false strict conclusion `p+a+1 < C` on accepted
inputs. For p=a=sp=sa=0 and C=S=1, both premises and the real guard accept, yet
1<1 is false. It is a mathematical postcondition control only; no runtime
traffic or exploit test is added. All positive pre/postconditions and the
extracted body remain identical in the negative file. CI requires positive
success before nonzero negative failure with `postcondition not satisfied`.

## Source correspondence and remaining proof

`preflight_pending` checks replay preflight before the capacity guard.
`admit_pending_with_resume` then inserts replay/pending entries without
repeating these capacity checks. `confirm_active` removes one pending entry
and inserts an active entry. To lift this scalar result to the whole row,
prove valid/disjoint map membership, exact per-service counts, fresh serialized
prepare/commit, count representability, and all insertion/removal/cancellation
callers. The sum-preserving pending-to-active transition and replay/generation
semantics are not included. No HashMap implementation or compiled Rust proof
is claimed by an expression pin.

The existing real unit test is reused:
`channel_registry::tests::enforces_lab_session_and_per_service_bounds` in the
same source file. It exercises the exact default 8-service and 32-session
boundaries through preflight, insertion and activation. No duplicate runtime
test is added and the source file is unchanged.

```sh
python3 -B tests/ci/test_formal_channel_capacity.py
python3 -B scripts/ci/formal_channel_capacity.py /tmp/capacity.rs
python3 -B scripts/ci/formal_channel_capacity.py /tmp/capacity-wrong.rs --negative-control
verus --crate-type=lib /tmp/capacity.rs
verus --crate-type=lib /tmp/capacity-wrong.rs
```

With an existing authorized Rust cache the reused entry point is
`cargo test --locked --offline --manifest-path crates/nbsr-transport/Cargo.toml --lib --jobs 2 channel_registry::tests::enforces_lab_session_and_per_service_bounds -- --exact`.
The separate reporting-only `formal-channel-capacity.yml` uses the existing
Verus release/hash and toolchain pin, and prints its exact scope in the job
summary. It does not change existing proof jobs or development-branch policy.

Local status: generator/CLI/selection tests passed; new Verus positive and
negative are NOT RUN (no verifier or Rust toolchain); real Rust test NOT RUN.
No exit code or verified-obligation count is available for the new contract.
Python tests do not establish formal validity. Signing remains unavailable
in this cloud, so this is a local patch for the established signed integration.

## Observed previous CI (separate from this draft)

At the reviewed head, run 50635716995 job 156244373520 records history
`6 verified, 0 errors`; its false contract records `5 verified, 1 errors`
with `postcondition not satisfied`. Run 50635717011 jobs 156244373535 (deadline),
156244373576 (due), and 156244373529 (sequence) each record positive
`1 verified, 0 errors` and negative `0 verified, 1 errors` with that same
postcondition diagnostic. These are abstract-model/extracted-scalar results,
not closure of rows 3, 9 or 11.

The formerly pending item-4 jobs also completed during this review:
156244373311 (epoch) and 156244373408 (assignment) in run 50635717011 each
record `1 verified, 0 errors` and `0 verified, 1 errors` at the negative
postcondition. This new observed evidence updates only those two scalar
subcontracts; slot/popcount, epoch ownership and runtime refinement remain open.
