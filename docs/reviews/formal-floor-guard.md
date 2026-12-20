# Item 19: non-regression and exact-retry generation guard

Reviewed base: `26e185ab631c439f49b04df30f99648295a49ce7`.
`formal_floor_guard.py` pins and extracts the exact comparison/disjunction in
`singleScopeFloorFile.StoreHigher` from
`client/nbsr-go-client/internal/authority/single_scope_floor_file.go`.
Go uint64 fields become u64 arguments; the result of the existing
`sameSignedGenerationFloor` comparison becomes an arbitrary boolean `same`.
No property of signatures, digests or authenticated evidence is inferred.

The scalar guard rejects a smaller generation, or an equal generation with
nonmatching data. Passing this guard implies candidate>=current; equality
requires matching data; an equal matching retry passes; a larger generation
passes this particular guard. These statements do not assert that the complete
operation succeeds: scope checks, copy validation, context cancellation,
serialization, file locks and persistence can still reject or fail.

The source subsequently returns nil on an exact equal retry and delegates
higher generations to writeIdempotencySnapshot. The proof input does not
implement a store or prove that durable state changes, survives crashes, or
remains monotone through every writer. It is a source-linked expression
contract, not compiled Go or filesystem refinement. Platform crash-recovery
work and prior Windows blockers remain outside this patch.

The negative adds the false strict conclusion `!rejected ==> candidate>current`.
Equal generations with same=true refute it, without weakening any positive
contract or precondition. There are no preconditions other than the parameter
types; all booleans are considered. Positive verification must pass first and
negative must fail specifically at the postcondition, not parsing or typing.

Reuse `TestSingleScopeFloorFile` unchanged. It already covers higher update,
reopen, exact retry, older generation, equal-generation conflict, wrong scope,
lock-busy and corrupt-file handling with temporary local files. No duplicate
runtime tests or alternative persistence implementation are introduced.
Separate CI jobs report scalar verification and this exact real Go regression:

```sh
python3 -B tests/ci/test_formal_floor_guard.py
python3 -B scripts/ci/formal_floor_guard.py /tmp/floor.rs
python3 -B scripts/ci/formal_floor_guard.py /tmp/floor-wrong.rs --negative-control
verus --crate-type=lib /tmp/floor.rs
verus --crate-type=lib /tmp/floor-wrong.rs
# From client/nbsr-go-client with the established toolchain/dependencies:
go test -v -count=1 ./internal/authority -run '^TestSingleScopeFloorFile$'
```

New local Verus positive/negative and Go execution: NOT RUN, no usable toolchain.
Generator tests run; they are not formal or native execution evidence. Expected
CI outcome is one verified obligation and a false-postcondition failure; no
actual new verifier exit code or count is claimed. The workflow reuses existing
pinned Verus and setup-go versions. Full item 19 remains open. No runtime,
cleanup, cryptography, main/development branch, push/merge or benchmark changes.
