# Item 8: conditional integer clock enclosure

Base: `1cb335110e2b75dfe45c2f2dcab3874b97e9eb08`.
`scripts/ci/clock_enclosure_model.rs` is a source-pinned mathematical model,
not extracted Rust execution. Its generator records the exact LF-normalized
hash of `crates/nbsr-transport/src/connector_clock.rs` and rejects any drift.
No runtime or protocol file changes. The source's development/qualified-input
scope is retained; no NTS, time-source authentication or synchronization claim.

## Six positive obligations

1. Euclidean division: for n>=0,d>0, ceil=(n+d-1)/d is nonnegative and
   `n <= d*ceil < n+d`. Uses the pinned vstd division/remainder lemmas.
2. Scaled-error cancellation with positive denominator derives an unscaled
   bound from supplied inequalities; it does not presume rounded enclosure.
3. Observation containment: age A in [0,10^6], rate r in [1,10^9), latency L>=0,
   initial UTC inside supplied [earliest,latest], and independently qualified
   physical elapsed-error premises
   `abs(elapsed-A)*(10^9-r) <= A*r + L*(10^9-r)`.
   Then initial+elapsed lies within earliest+A-D and latest+A+D, where
   `D=ceil(A*r/(10^9-r))+L`. The premise is a physical input contract, not a
   theorem that real clocks satisfy it. UTC and elapsed values are integers
   in this model; continuous-time qualification is an additional obligation.
4. Age/rate numerator fits u64 under the source guards; checked multiplication
   succeeds. This does not prove latency addition or every endpoint operation.
5. Flooring lo/10^6 and ceiling hi/10^6 encloses [lo,hi] and preserves ordering.
6. Under the source's successful-output guards (UTC maximum, 2,000,000-us width
   and rounded width <=2), output is ordered, bounded by UTC seconds maximum,
   and has width <=2 seconds. Acceptance is a premise here, not a proof that
   every runtime error path implements exactly the model predicate.

Source correspondence: `Observation::bounds` uses checked rollback subtraction,
A*r, division ceiling with denominator RATE_SCALE-r, checked latency addition,
checked endpoint arithmetic, UTC and microsecond-width guards. `interval` floors
the lower and ceilings the upper endpoint before the separate second-width guard.
The model represents those formulas over unbounded integers. It does not claim
a verified correspondence for `div_ceil`, all checked failures, u64 casts,
original-sample retention, Rust code generation, or the authority caller latch.
The existing source tests cover those ordinary boundary cases without duplication.

Negative control adds only `ceil(hi/10^6)*10^6 <= hi` to rounding_outward;
lo=0,hi=1 refutes it while satisfying the unchanged preconditions. Positive
contracts and proof bodies remain intact. CI must accept all six functions,
then reject the negative for `postcondition not satisfied`, not a parser error.
No custom assume/admit/oracle is used. The false integer contract is not a PoC.

## Execution and status

```sh
python3 -B tests/ci/test_formal_clock_enclosure.py
python3 -B scripts/ci/formal_clock_enclosure.py /tmp/clock.rs
python3 -B scripts/ci/formal_clock_enclosure.py /tmp/clock-wrong.rs --negative-control
verus --crate-type=lib /tmp/clock.rs
verus --crate-type=lib /tmp/clock-wrong.rs
```

The independent reporting-only workflow retains the existing Verus/toolchain
pins and read-only permissions. Reuse the five tests in connector_clock.rs:
slow_clock_uses_rate_error_denominator, age_boundary_and_monotonic_rollback,
outward_rounding_cannot_hide_a_three_second_window, rejects_invalid_rate_bounds_and_utc,
read_latency_and_age_expand_instead_of_resetting. They are compiled through
`tests/connector_authority.rs` as `authority::clock::tests::<name>`; with an
existing verified cache use `cargo test --locked --offline --manifest-path crates/nbsr-transport/Cargo.toml --test connector_authority --jobs 2 authority::clock::tests::`.
No socket/benchmark trial is required for those unit tests.

Local generator tests run; new positive and negative Verus NOT RUN (missing
Verus/rustc/rustup/Cargo). No verifier exit codes or verified-function counts
exist locally. Real Rust tests NOT RUN. This is an unverified proof draft,
not closure of item 8. Item 6 remains pending in this patch; its CI is not
promoted to proof without observed verifier outcomes. No push or merge.
