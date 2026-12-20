# Bounded CBOR header round-trip model

Reviewed base: `cbc68b7682c186c1c41b13f55f4c544a5fff3bf6`. Item 12 remains open.
Status: **unverified model draft**, plus a bounded exhaustive source-helper test.

## Exact subset and source relationship

`nbsr/protocol/cbor.py::_encode_head` emits a definite header: initial byte
`major << 5`, immediate argument below 24, one payload byte through 255, and
big-endian two payload bytes through 65535. `_StructuralScanner._argument`
selects widths from additional information 24/25 and checks minimal values.
This model covers only major values 0..5 and integer arguments 0..65535. For
major 2..5 it describes only the length/count HEADER, not a complete item.

The handwritten mathematical sequence uses addition in place of the source's
bitwise OR and quotient/remainder in place of `to_bytes`. The model decoder uses
quotient/remainder and positional base-256 reconstruction. Three obligations:
1. Decoding a modeled header returns its exact major and argument.
2. The canonical width is 1/2/3 at boundaries 24 and 256; all elements are bytes.
3. Equal encoded headers imply equal modeled fields.

The source hash is pinned, but this is NOT a mechanically extracted source
proof. The harness separately compiles the unchanged `_encode_head` AST from
that pinned source and checks ALL 393216 covered pairs (6 majors * 65536
arguments), including width and additional-information bytes. It uses Python
integer/byte decoding as a test oracle. This executes the actual pure helper
body, but does not import or exercise the full decoder, scanner, or cbor2. Its
out-of-domain error branch is not invoked. There is no alternate runtime codec.

The negative adds `argument(head(m,a)) == a + 1` to the round-trip postconditions;
its premises and body are unchanged. `(m,a)=(0,0)` falsifies it. CI requires an
actual postcondition error. A syntax/type error is not accepted as evidence.

## Unproved scope and existing tests

No map sorting/permutation theorem, recursive schema round-trip, UTF-8 handling,
resource-budget proof, depth bound, incomplete/trailing-input theorem, 32/64-bit
header proof or cross-language Rust/Go/Python refinement is claimed. The finite
existing suite covers more cases than this theorem; that does not enlarge it.
Crypto and authority interfaces are untouched and opaque.

Reuse all of `tests/protocol/test_cbor.py`, particularly
`test_supported_core_values_round_trip`, `test_map_encoding_is_stable`, and
`test_map_keys_use_rfc8949_bytewise_not_legacy_length_first_order`, unchanged.
No duplicate runtime vectors are added.

Entry points:

```
python3 -B tests/ci/test_formal_cbor_header.py
python3 -B scripts/ci/formal_cbor_header.py positive.rs
python3 -B scripts/ci/formal_cbor_header.py negative.rs --negative-control
verus --crate-type=lib positive.rs
verus --crate-type=lib negative.rs
python3 -B -m pytest -q -p no:cacheprovider tests/protocol/test_cbor.py
```

Local harness including exhaustive pure-helper checks executes. Verus and the
full existing pytest suite are **NOT RUN** locally (Verus, pytest, cbor2 absent).
Three positive obligations are a CI expectation, not an observed verifier count.
CI separates the Verus model and existing Python suite; evidence logs retain
what actually ran. Tool/dependency installation is CI-only.
