# Revoked dependencies: bounded rejection model

Reviewed base: `41ff260f287d17ff02eadc2f4ef62b61c0766856`. Item 17 remains open.
Status: **unverified source-linked set MODEL**, not Python or bilateral protocol proof.

## Real decision boundary

`nbsr/federation/authorization.py::BilateralAuthorizer._authorize` computes an
OR of invalid conditions including
`bool(context.dependencies & evidence.revoked_dependencies)`. It returns REJECT
for invalid before consulting `_decisions`, so cached acceptance does not skip
this check in the reviewed source. The renderer checks that actual AST term,
the immediate rejection and the following cache lookup, plus the whole source
hash. It does not replace or bypass proof/context verification earlier in the method.

The model represents dependency and revoked identities as sets of opaque labels.
Nonempty intersection is represented by existence of a common element. `other`
is the OR of every other invalid clause, an unconstrained boolean, not an oracle
that asserts acceptance. Neither cryptographic primitives nor their mathematical
security is modeled. Labels represent equality of existing identity values.

Two obligations:
1. If a dependency occurs in the supplied revoked set, the modeled predicate
   rejects, regardless of `other`.
2. With the same dependencies and `other`, enlarging the revoked set preserves
   an already true rejection predicate. The inclusion and old-state rejection
   are transition premises; the new-state rejection is derived with a witness.

The negative appends the opposite new-state postcondition to obligation 2,
keeping its positive contract, premises and body. Witness: dependencies={1},
revoked={1}, enlarged={1,2}, other=false. It must fail at a postcondition, not a
parser/type error. No assume/admit or conclusion oracle is introduced.

## Exact assumptions and remaining refinement

The real call must evaluate a coherent snapshot, Python byte equality/set
intersection must correspond to the label sets, and `other` must match the
remaining clauses. These source-to-model facts are reviewed, not machine-proved.
The monotonic theorem fixes the dependency set and other conditions; it says
nothing about changing contexts, expired data, removal of revocations or outage
recovery. It does not prove authenticated delivery, full dependency completeness,
DependencyIndex transitive closure, revocation modes or stored state latching.
Earlier proof.verify/context.verify calls remain existing opaque interfaces.
The model takes no successful verification result as evidence of its conclusion.

## Existing tests and execution

Reuse `tests/federation/test_authorization.py`:
`test_cached_accept_cannot_issue_attestations_after_revocation` (two sides) and
`test_source_and_destination_authorize_independently`. No duplicate cases or
runtime changes. The separate Python CI job runs those exact nodes and reports
finite functional results; it is independent of the Verus model job.

```
python3 -B tests/ci/test_formal_dependency_revocation.py
python3 -B scripts/ci/formal_dependency_revocation.py positive.rs
python3 -B scripts/ci/formal_dependency_revocation.py negative.rs --negative-control
verus --crate-type=lib positive.rs
verus --crate-type=lib negative.rs
```

Local renderer/AST/selection checks run. New Verus positive/negative and native
pytest fixtures are **NOT RUN** locally: Verus and pytest/cbor2 are unavailable.
Two expected positive obligations are a CI gate, not observed verification.
