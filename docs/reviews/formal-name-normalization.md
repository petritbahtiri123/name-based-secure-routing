# Item 13: normalization idempotence, with the IDNA boundary explicit

Reviewed PR head: `26e185ab631c439f49b04df30f99648295a49ce7` (already includes
cleanup #21). Production source `client/nbsr-go-client/internal/resolution/canonical.go`
is unchanged and LF-hash-pinned by `formal_name_normalization.py`.

The model uses ASCII byte sequences, ASCII A-Z lowercasing, and removal of one
terminal dot. Its domain requires ASCII bytes and a nonempty result without a
remaining trailing dot after that one removal. It is a superset of syntactically
acceptable ASCII names, not a DNS validator: label rules, IP exclusion, length
limits and IDNA acceptance are outside the theorem. Domain restriction matters:
removing one dot twice from a name with two trailing dots is not idempotent;
those inputs do not satisfy this model's premise or the runtime's final checks.

Four obligations cover byte lowercase idempotence/dot preservation, sequence
lowercase idempotence, stable normalized suffix, and normalization idempotence.
The negative adds the false `normalize(s) == s` while preserving all original
pre/postconditions and body. A single uppercase ASCII A is a mathematical
counterexample. It is a false functional contract, not a runtime attack test.
No assume/admit or oracle grants the desired conclusion.

## What is and is not linked to Go

The source trims one trailing dot, invokes `idna.Lookup.ToASCII`, lowercases the
result, then validates names. The model mirrors only the ASCII strip/lower
operations. It DOES NOT prove that these operations commute with IDNA, that
ToASCII is identity on uppercase ASCII, that every Unicode mapping is stable,
or that the complete Go function is idempotent. In particular, A-label and
Unicode validity/fixed-point behavior must be established from the exact
x/net/idna profile/library version and then linked to callers. The model has
no IDNA axiom and does not count a presumed fixed point as a proof.

Concrete regression closes a test gap without duplicating cases: the existing
`TestCanonicalizePresentationNameUsesFrozenRules` already has ASCII mixed-case/
terminal-dot and Unicode fixtures. Each now invokes the real function again on
its actual first output and requires unchanged output with no error. This is
finite real-library evidence once executed, distinct from the ASCII model.
Only the test file changed; its inventory hash is intentionally reviewed and
updated with old/new hashes retained. Existing runtime source pins stay fixed.

The independent workflow has separately labelled model and real Go jobs.
It reuses existing Verus and setup-go/toolchain pins. The Go command is:

```sh
cd client/nbsr-go-client
go test -v -count=1 ./internal/resolution -run '^TestCanonicalizePresentationNameUsesFrozenRules$'
```

The model commands from repository root are:

```sh
python3 -B tests/ci/test_formal_name_normalization.py
python3 -B scripts/ci/formal_name_normalization.py /tmp/name.rs
python3 -B scripts/ci/formal_name_normalization.py /tmp/name-wrong.rs --negative-control
verus --crate-type=lib /tmp/name.rs
verus --crate-type=lib /tmp/name-wrong.rs
```

New Verus positive/negative and Go regression are NOT RUN locally: no usable
Verus/Rust/Go toolchain. Harness tests are run and do not substitute for either
result. CI must accept four positive obligations, then reject the negative at
its postcondition; parser/type failures are not successful negative controls.
No proof status for previous clock/cleanup jobs is inferred from this patch.
No runtime code, cryptographic primitive, development/main branch or deployment
is changed. Full item 13 remains open. No commit, push, merge or benchmark.
