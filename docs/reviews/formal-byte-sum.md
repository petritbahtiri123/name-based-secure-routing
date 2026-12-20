# Item 2b: abstract collection byte-sum invariant

Base: `3870680afd8ea889e7e90a8d373707ab522f81c5`, confirmed as draft PR #6's
head before this work. Status: **Verus model draft, not executed in this cloud**.
The generator's Python tests are not evidence that the proof obligations pass.
No runtime implementation or AGENTS.md change is part of this patch.

The existing scalar reservation proof and wrong-contract control passed at
[this base's Rust job](https://github.com/petritbahtiri123/name-based-secure-routing/actions/runs/50630522405/job/156228033615).
The matching workflow run was independently confirmed completed/success.
Those results are retained without changing the scalar proof; they do not prove
the collection invariant or the new model-to-runtime correspondence.

## Model and invariant

One channel is a finite `Seq<Option<nat>>`. Each index represents a distinct,
stable stream ID. `None` means absent; `Some(0)` means a present zero-byte stream.
Deleting an entry sets its slot to None; it never shifts another ID into that
slot. New fresh entries append `Some(0)`. This is a mathematical representation,
not a replacement runtime implementation or a verified representation of HashMap.

Let v(None)=0 and v(Some(b))=b. The recursive function sum(E) adds all v(E[i]).
At operation boundaries the invariant is:

`valid(E,T) := T = sum(E) && T <= 8,388,608 && every v(E[i]) <= 1,048,576`.

T is u64; values and sums are mathematical naturals. This corresponds only to
64-bit usize targets. Entry absence and zero bytes are distinguished even though
both contribute zero. No premise asserts that a removal's subtraction succeeds.
The invariant is an induction hypothesis **inside the model**, not an assumption
that actual runtime states satisfy it.

## Proof structure and why subtraction is safe

`scripts/ci/byte_sum_model.rs` contains seven named proof functions, all pending
actual Verus execution. The arithmetic/collection library contracts are part
of Verus/vstd's trusted base; no custom assume/admit/external-body escape is added.
In particular, upstream checked-add/sub specifications describe the standard
library; this patch does not verify their machine implementation.

1. **sum_replace** proves by induction on sequence length that replacing index i
   with r gives `sum(E[i:=r]) + v(E[i]) = sum(E) + v(r)`. The proof recurses on
   `drop_last`; the last-index case leaves that prefix unchanged. No subtraction
   or total-field assumption is needed for this lemma.
2. **replace_preserves** first invokes that lemma with r=None. Since the sum of
   the remaining natural values is nonnegative, `v(E[i]) <= sum(E) = T` follows.
   It then uses the replacement lemma for the actual r, proves per-slot bounds,
   and proves the new total is exactly `T-v(E[i])+v(r)`. The admission premises
   bound the replacement value and new total; they do not assume the new sum
   equality. Nonnegativity and the cap justify the u64 cast.
3. **empty_valid** establishes the initial empty channel with total zero.
4. **append_zero_preserves** extends a valid channel with a fresh zero-byte entry
   without changing its total. Fresh ID mapping to append remains a runtime
   refinement obligation.
5. **remove_preserves** replaces a present entry with None and subtracts its
   complete value. The bound in step 2 proves the subtraction cannot underflow;
   the postcondition states the exact `checked_sub == Some(...)` result. An absent
   or out-of-range ID is a no-op. Removing the same ID twice yields the exact same
   state as removing it once, including for an initially nonzero entry.
6. **reserve_preserves** accepts only a present entry whose old value plus amount
   is within the stream cap and whose total plus amount is within the channel
   cap. Replacement changes the sum by exactly that amount. Successful checked
   additions are established by the caps; rejected reservations are unchanged.
7. **release_preserves** accepts only a present entry with amount <= its value.
   Step 2 derives entry value <= T, so amount <= T and **both** checked subtractions
   succeed. Replacing by old-value-minus-amount preserves the sum and caps.
   Missing IDs or over-release reject unchanged. Releasing zero retains the entry;
   releasing its entire byte balance produces `Some(0)`, not None.

The reservation acceptance bounds deliberately match the earlier scalar proof.
Their composition with the actual runtime is not assumed or mechanically linked
here. Releasing the same byte amount twice is not intrinsically invalid: it is
allowed while enough bytes remain. Idempotence is asserted for *entry removal*,
not for an arbitrary repeated byte-release request.

The model may have arbitrarily many finite slots; it does not re-prove the
64-stream limit, replay history, authorization, epoch accounting or scheduling.

## Actual mutation inventory and remaining correspondence

Source: `crates/nbsr-transport/src/channel_streams.rs`, normalized SHA-256
`f7880a27e6ddfc58d2d1e5be464bba19a0a34362654ecf1089ace166872c5311`.
The generator refuses source drift so this inventory must be reviewed again.
That fingerprint is not a translation or refinement proof.

| Actual path | Byte/domain mutation | Model coverage and open obligation |
| --- | --- | --- |
| `new` | Empty channels and replay set. | Empty per-channel state is modeled; outer registry not modeled. |
| `prepare_open`, `prepare_credited`, `preflight_credited_refill` | Read-only preparation; no buffered field write. | No-op observation only. Freshness/serialization of a prepared value is not proved. |
| `commit_open` | Creates an absent channel with total zero; inserts an entry with bytes zero. | Append-zero lemma for a fresh ID. Prove the actual insertion does not replace a live buffered entry and that stable ID mapping is preserved. |
| `commit_credited_open` | Sets credit epoch then delegates to `commit_open`. | Same byte operation; credit ownership/epoch effects excluded. |
| `commit_transition` and validation methods | Gate change or checks, no bytes/domain insertion/removal. | Byte-state stuttering; no gate or authorization theorem. |
| `reserve_bytes` | Two checked additions, cap rejection, then two field writes. | Reservation model uses the same scalar cap conditions already verified separately. Actual map binding, gate errors, write ordering and caller refinement remain open. |
| `release_bytes` | Looks up entry; checks entry subtraction then channel subtraction; writes both only after success. | Model derives channel subtraction safety from the invariant and amount<=entry, not a new assumption. Map/caller refinement remains open. |
| `release_stream` | Removes exactly one entry before checking `channel.buffered - entry.buffered`. | Removal theorem establishes safety **for valid model states**. It does not establish that every actual pre-state is valid. Intermediate state after remove is not a model boundary. |
| `revoke_channel` | Removes the whole channel, including all its stream/byte state; replay remains. | Outer-channel deletion and sibling framing are explicitly deferred. Do not substitute one-entry removal proof. |
| `revoke_all` | Clears all channels; replay remains. | Global cleanup/outer registry theorem deferred. |
| `Drop` and `observe_diagnostics` | Observe/report owner and collection counts; destruction ends lifetime. | No byte-field mutation theorem about destruction, accounting counters, asynchronous owners or cleanup. |

`session.rs` routes `reserve_stream_bytes`, `release_stream_bytes`, `release_stream`
and `release_credited_stream_terminal` to these operations. Its admission/audit,
active-channel checks and separate credit-release calls are not part of the
collection model. Revocation/close/cancellation may reach registry cleanup;
all ownership and interleaving arguments remain separate.

To apply the model result to code, establish an ID-to-slot bijection for live
entries, equality of each slot value to its actual buffered field, equality of
T to the actual channel field, fresh insertion, exactly-one-entry removal and
exclusive serialized mutations at method boundaries. Also account for all
error paths, integer width, panics, allocation failure and process interruption.
No proof here licenses observing the invariant halfway through two field writes
or between runtime entry removal and total subtraction.

## Existing tests reused unchanged

All names below are in `channel_streams::tests` in the real Rust source:

- `byte_limits_are_exact_and_failed_reservations_do_not_mutate_counts`: reserve
  boundaries/overflow, byte release followed by another reserve, no duplicated test.
- `releasing_a_stream_frees_all_bytes_without_mutating_a_sibling`: removal of
  a nonzero-byte entry and sibling accounting.
- `count_contract::zero_byte_release_removes_exactly_one_entry_and_retains_replay`:
  zero-byte removal, double removal and missing channel.
- `duplicate_stream_ids_fail_across_channels_and_after_release`: entry removal
  does not erase replay state; replay is intentionally outside the new model.
- `revoking_one_channel_removes_only_its_stream_and_byte_state`: retained runtime
  evidence for the explicitly deferred outer-channel effect.

These are finite tests, not proof of the collection invariant. They were inspected
and reused, not modified or rerun here: Cargo/rustc/Rustup/cache are unavailable.
Run the named exact tests in a full provisioned checkout under existing
`AGENTS.md` offline/cache/resource guards; do not select the ignored soak.

## Entry point, control and evidence boundary

```sh
python3 -B tests/ci/test_formal_byte_sum.py
python3 -B scripts/ci/formal_byte_sum.py /tmp/sum.rs
python3 -B scripts/ci/formal_byte_sum.py /tmp/sum-wrong.rs --negative-control
verus --crate-type=lib /tmp/sum.rs
verus --crate-type=lib /tmp/sum-wrong.rs
```

Use task-owned paths. The existing reporting-only workflow invokes both generated
inputs with its unchanged pinned Verus/toolchain. Positive verification must
report a nonzero verified count and zero errors; all seven proof functions are
included, plus any spec well-formedness/termination obligations. No filtering or
trusted proof escape is used. The negative input changes only the removal
postcondition, falsely requiring `new_total == old_total`. The valid one-entry
state `Some(1), total=1` refutes that claim after removal. This is a mathematical
witness, not an observed verifier counterexample in this cloud.

The negative invocation must exit nonzero and report `postcondition not satisfied`;
parser/type/tool failures alone cannot pass. The positive must pass first. No new
workflow job, permission, verifier download or timeout policy is introduced.

Current status: proof text and generator/control tests prepared; new Verus positive
and negative **not run** because the tools are absent. The abstract proofs,
refinement and runtime byte-sum invariant must not be marked closed from Python
or previous scalar proof success. Local check results and patch hashes are in
the delivery manifest. AGENTS.md, runtime, protocol, benchmark, crash recovery,
VMs and PR #6 are unchanged; nothing was pushed or merged.
