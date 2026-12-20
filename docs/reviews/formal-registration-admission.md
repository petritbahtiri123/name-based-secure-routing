# Development registration admission: extracted scalar predicate

Reviewed base: `61613a86004496108c45ed931aec37d31a5a869e`. Item 18 stays open.
Status: **unverified source-linked scalar draft**, not a Go state-machine proof.

## Extraction and evaluation semantics

`client/nbsr-go-client/internal/session/registration_work_development.go`,
`DevelopmentRegistrationWork.admit`, rejects on:

```
!b.currentLocked() || b.observe(now) != nil || b.denied || b.terminated || b.closing || now >= b.deadline
```

The renderer extracts this actual expression from the pinned complete source,
renaming field/scalar accesses. `current` is the currentLocked result;
`observation_failed` is the error result of observe. The remaining flags and
deadline are their values WHEN EVALUATED AFTER observe, not entry-state values.
Go short-circuits: when current is false, observe need not run. Unread scalar
inputs are arbitrary and cannot affect rejection in that branch. This mapping
assumes values are held consistently by Manager.mu; lock correctness is unproved.
There is no oracle that asserts eligibility or cryptographic authenticity.

The executable Verus function's contract states the exact predicate, every
necessary accepted condition, rejection at and beyond the deadline, and rejection
for any failing gate. It uses all u64 inputs with no extra preconditions, including
zero and maximum endpoints. The negative adds `now == deadline ==> !rejected`;
all gates otherwise allowing and equal endpoints falsify it. Positive contracts
and function body remain unchanged; CI requires a postcondition failure.

## Scope and remaining obligations

`observe` may latch failure on rollback and call `denyAt`, changing both denied
and deadline at registration expiry. Those effects are NOT extracted/proved by
this scalar function. In particular, registration expiry rejection follows only
after establishing those effect contracts separately. No monotonic time,
revocation delivery, application authority composition, timer execution, queue
ownership, cleanup or concurrency theorem is claimed.

The source is tagged `connector_development`; supplied registration/permission
fixtures are not production authority. `registration_admission.go` returns nil
when a channel has no fixture, so this predicate cannot establish a universal
production registration gate. Cryptographic interfaces remain opaque and untouched.

## Existing real tests and execution

Reuse unchanged `TestDevelopmentRegistrationExpiryPreservesIndependentWork`
and `TestDevelopmentRegistrationRejectsStaleOwnerAndRollback` in
`internal/session/registration_work_development_test.go`. Their fake wire/clock
fixtures are finite functional evidence, not the scalar proof or production
readiness. The separate Go CI job selects the explicit development build tag.

```
python3 -B tests/ci/test_formal_registration_admission.py
python3 -B scripts/ci/formal_registration_admission.py positive.rs
python3 -B scripts/ci/formal_registration_admission.py negative.rs --negative-control
verus --crate-type=lib positive.rs
verus --crate-type=lib negative.rs
# From client/nbsr-go-client:
go test -v -count=1 -tags connector_development ./internal/session -run '^TestDevelopmentRegistration(ExpiryPreservesIndependentWork|RejectsStaleOwnerAndRollback)$'
```

Local extraction/selection checks run. Verus positive/negative and Go regressions
are **NOT RUN** locally; no usable Verus/Go toolchain is installed. One positive
obligation is the CI expectation, not a verifier result. Source linkage is limited
to the scalar expression; compiled Go and its effectful calls remain unproved.
