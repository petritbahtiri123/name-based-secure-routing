# Mapping to route to acquire request: value boundary composition

Reviewed base: `41ff260f287d17ff02eadc2f4ef62b61c0766856`. Item 22 remains open.
Status: **unverified source-linked composition MODEL**, not end-to-end security.

## Documented boundary and source mapping

The boundary is only the successful return projections of `routeContext` and
`buildAcquireRequest` in
`client/nbsr-go-client/internal/resolution/router.go`. Nine selected values are:
service identity, service digest, intent digest, source operator, source edge,
target operator, transport, port and policy hash. The first stage sources these
from mapping.ServiceIdentity/ServiceDigest and the mapping's RouteIntent. The
second copies route.Intent and assigns the corresponding request.Key fields.

The renderer checks each actual Go field assignment, request := template, and
request.Intent = route.Intent against this explicit supported schema, with a
full source pin. The model has two value projections and their composition;
opaque sequence components represent identity/digest/text values, and port is
u16. The theorem derives that every selected final value equals the mapping's
value for arbitrary mapping AND arbitrary template. It does not require its
conclusion as a premise. The template cannot override those modeled fields.

The negative appends a changed-port postcondition to the unchanged projections
and positive contract. It is false, for example, for mapping port 443. CI must
reject it for a postcondition error; parser/type failure does not count.

## Premises and precise exclusions

This describes success-path value projections. The real functions' validation,
mapping ownership/expiry, flow consumption and concurrency are not proved.
The Go typed array/digest conversions and byte/text values are represented by
value-preserving abstractions; this is not direct Go verification. TargetEdgeSetDigest,
validRouteIntent and standard digest calls remain opaque interfaces outside the
modeled output. No mathematical property of a cryptographic mechanism is analyzed.

Copying Intent, Canonical, TargetEdges and Workload has heap/alias consequences
not captured by a tuple model. Profile/device/generation/request deadline and
other template fields are not covered. No proof of their preservation, mutation
isolation, network delivery, source/destination authorization, caller lifetime
or complete runtime refinement is claimed. This is one local boundary of item 22.

## Reused tests and execution

Unchanged `router_test.go` tests:
`TestBuildAcquireRequestPinsEveryMappingOwnedAuthorityField` and
`TestRouterRestoresMappingOwnedRouteContext`. The first directly checks only a
subset of copied fields; its name does not prove complete coverage or aliasing.
The independent Go job checks both exact test names are collected before running
the anchored selection. No new runtime fixture or network test is added.

```
python3 -B tests/ci/test_formal_mapping_identity.py
python3 -B scripts/ci/formal_mapping_identity.py positive.rs
python3 -B scripts/ci/formal_mapping_identity.py negative.rs --negative-control
verus --crate-type=lib positive.rs
verus --crate-type=lib negative.rs
# From client/nbsr-go-client:
go test -v -count=1 ./internal/resolution -run '^(TestBuildAcquireRequestPinsEveryMappingOwnedAuthorityField|TestRouterRestoresMappingOwnedRouteContext)$'
```

Local renderer/selection checks run. Verus positive/negative and Go runtime
regressions are **NOT RUN** locally; usable toolchains are absent. One expected
positive obligation is proposed CI validation, not observed proof evidence.
