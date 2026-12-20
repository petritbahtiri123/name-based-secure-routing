// ABSTRACT INTEGER MODEL; not verified Rust execution or clock qualification.
// Reviewed base: @BASE_SHA@
// connector_clock.rs normalized SHA-256: @SOURCE_SHA256@
use vstd::prelude::*;
use vstd::arithmetic::div_mod::{lemma_fundamental_div_mod, lemma_mod_bound, lemma_div_pos_is_pos};

verus! {
pub open spec fn ceil_div(n: int, d: int) -> int { (n + d - 1) / d }
pub open spec fn drift(age: int, rate: int, latency: int) -> int {
    ceil_div(age * rate, 1_000_000_000 - rate) + latency
}

pub proof fn ceil_bounds(n: int, d: int)
    requires 0 <= n, 0 < d,
    ensures 0 <= ceil_div(n, d), n <= d * ceil_div(n, d) < n + d,
{
    lemma_fundamental_div_mod(n + d - 1, d);
    lemma_mod_bound(n + d - 1, d);
    lemma_div_pos_is_pos(n + d - 1, d);
}

pub proof fn scaled_error_bound(error: int, n: int, d: int, q: int, latency: int)
    requires 0 < d, 0 <= q, 0 <= latency, n <= d * q,
        error * d <= n + latency * d, -error * d <= n + latency * d,
    ensures -q - latency <= error <= q + latency,
{
    assert(-q - latency <= error <= q + latency) by (nonlinear_arith)
        requires 0 < d, n <= d * q,
            error * d <= n + latency * d, -error * d <= n + latency * d,
    {}
}

// The scaled elapsed-error inequalities are supplied physical-clock premises.
// They do not mention the rounded interval or assume its containment result.
pub proof fn observation_encloses(
    earliest: int, latest: int, age: int, rate: int, latency: int,
    initial: int, elapsed: int,
)
    requires 0 <= age <= 1_000_000, 1 <= rate < 1_000_000_000, 0 <= latency,
        earliest <= initial <= latest,
        (elapsed - age) * (1_000_000_000 - rate)
            <= age * rate + latency * (1_000_000_000 - rate),
        -(elapsed - age) * (1_000_000_000 - rate)
            <= age * rate + latency * (1_000_000_000 - rate),
    ensures
        earliest + age - drift(age, rate, latency) <= initial + elapsed,
        initial + elapsed <= latest + age + drift(age, rate, latency),
        latency <= drift(age, rate, latency),
{
    assert(0 <= age * rate) by (nonlinear_arith)
        requires 0 <= age, 0 <= rate,
    {}
    ceil_bounds(age * rate, 1_000_000_000 - rate);
    scaled_error_bound(elapsed - age, age * rate, 1_000_000_000 - rate,
        ceil_div(age * rate, 1_000_000_000 - rate), latency);
}

pub proof fn numerator_fits(age: u64, rate: u64)
    requires age <= 1_000_000, 1 <= rate < 1_000_000_000,
    ensures
        (age as int) * (rate as int) <= 1_000_000_000_000_000,
        age.checked_mul(rate) == Some(((age as int) * (rate as int)) as u64),
{
    let a = age as int;
    let r = rate as int;
    assert(0 <= a <= 1_000_000);
    assert(0 <= r <= 1_000_000_000);
    assert(0 <= a * r <= 1_000_000_000_000_000)
        by (nonlinear_arith)
        requires 0 <= a <= 1_000_000, 0 <= r <= 1_000_000_000,
    {}
}

pub proof fn rounding_outward(lo: int, hi: int)
    requires 0 <= lo <= hi,
    ensures
        (lo / 1_000_000) * 1_000_000 <= lo,
        hi <= ceil_div(hi, 1_000_000) * 1_000_000,
        0 <= lo / 1_000_000 <= ceil_div(hi, 1_000_000),
        // @NEGATIVE_POSTCONDITION@
{
    lemma_fundamental_div_mod(lo, 1_000_000);
    lemma_mod_bound(lo, 1_000_000);
    lemma_div_pos_is_pos(lo, 1_000_000);
    ceil_bounds(hi, 1_000_000);
}

// These are successful-output guards, not an equivalence to every runtime error.
pub open spec fn accepted(lo: int, hi: int) -> bool {
    0 <= lo <= hi <= 253_402_300_799_000_000
        && hi - lo <= 2_000_000
        && ceil_div(hi, 1_000_000) - lo / 1_000_000 <= 2
}

pub proof fn accepted_window_bounds(lo: int, hi: int)
    requires accepted(lo, hi),
    ensures
        (lo / 1_000_000) * 1_000_000 <= lo,
        hi <= ceil_div(hi, 1_000_000) * 1_000_000,
        0 <= lo / 1_000_000 <= ceil_div(hi, 1_000_000) <= 253_402_300_799,
        0 <= ceil_div(hi, 1_000_000) - lo / 1_000_000 <= 2,
{
    rounding_outward(lo, hi);
    ceil_bounds(hi, 1_000_000);
}
}
