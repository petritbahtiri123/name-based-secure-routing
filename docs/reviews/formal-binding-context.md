# Binding context field projection

Reviewed base: `d2b98df1b58cd59cc9405eb6bf26ede5f2dd7d40`. Item 14 remains open.
Status: **unverified source-derived projection MODEL**, not a proof of binding security.

`ChannelBindingRequest::context` in `crates/nbsr-transport/src/channel_binding.rs`
projects 12 fields into `ServiceChannelContext`: session, source edge, destination
edge, channel, route, grant digest, service, transport, port, policy hash, client
nonce and edge nonce. The renderer extracts the actual field-to-field assignments
from that method and checks the complete ordered inventory. It does not inspect
or model cryptographic derivation code.

The Verus projection uses a tuple of opaque byte sequences, with a u16 port.
Arrays and borrowed text are abstracted by their values; sequence lengths, UTF-8,
borrowing and pointer lifetime are not modeled. No equality of digests is inferred
from an equality of identities, and no cryptographic property is asserted.
The theorem states that the projected tuple and each of its twelve components
retain the original value. This is a model driven by the real assignment map,
not direct verification of compiled Rust or String/array/reference semantics.

The negative adds a changed-port postcondition to the unchanged mapping and
positive contracts. It is false for any request, including port 443. It must
fail for a postcondition error; parser/type failure does not count.

Premises for runtime correspondence: a coherent immutable input request, the
specified value abstraction, and ordinary Rust field/borrow semantics. The
premise that the request is already authenticated/authorized belongs to its
callers, not this theorem. This function does not validate that premise. The
adapter calls `session.channel_binding_request` and passes `request.context()`
to its exporter interface; all validation, exporter/library contracts, route
admission, mutation exclusion and callback correspondence stay open.

## Existing evidence and execution

`tests/channel_binding.rs::every_verified_context_input_separates_the_live_binding`
and `both_authenticated_peers_derive_the_same_live_binding` are existing broader
integration fixtures. They are not a direct universal field-projection proof.
They use live loopback connections and are NOT run or newly scheduled by this
patch. No duplicate runtime fixture is added. This workflow runs only the model
and generator/selection tests, with separate positive and negative outcomes.

```
python3 -B tests/ci/test_formal_binding_context.py
python3 -B scripts/ci/formal_binding_context.py positive.rs
python3 -B scripts/ci/formal_binding_context.py negative.rs --negative-control
verus --crate-type=lib positive.rs
verus --crate-type=lib negative.rs
```

Local harness checks execute. Verus positive/negative are **NOT RUN** locally;
Rust/Verus toolchains are absent. One positive obligation is a CI expectation,
not observed proof evidence. Full item 14 and runtime refinement remain open.
