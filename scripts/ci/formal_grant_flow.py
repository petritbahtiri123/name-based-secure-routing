"""Bounded grant/open/revoke composition MODEL; no automatic runtime refinement."""
import argparse
import hashlib
from pathlib import Path
from formal_grant_time import rust_harness
ROOT = Path(__file__).resolve().parents[2]
BASE_SHA = "f524d8577358bb9a1df856b8c5922fec936e5e85"
PINS = {'crates/nbsr-transport/src/channel_registry.rs': '37625a5199091e73e7c3ce88eea1a694bf6bd2cd7772d1c02f74c8a2211da6a8', 'crates/nbsr-transport/src/admission.rs': '161664bf2cb7ba512cb28bea0acd5a394bf6eb82ebd2fbf80b3546ccf157802c', 'crates/nbsr-transport/src/session.rs': 'fb1d44e226cd208ef9a37879f4da7174e4be8c21d0d999071f2b7e2cd56d7248', 'crates/nbsr-transport/src/quinn_adapter.rs': 'e2abaa2858a6fb454ffcb3ab362cf7289338e6d8cc429d11b4092f32a1775a3e'}
WRONG = "result.1 == true,"

def render(root=ROOT, negative=False):
    for path, expected in PINS.items():
        if hashlib.sha256((root/path).read_text().encode()).hexdigest() != expected:
            raise ValueError("source drift: " + path)
    # Reuse the existing extracted predicate and its complete positive contract.
    grant = rust_harness((root/"crates/nbsr-transport/src/channel_registry.rs").read_text())
    return grant + MODEL.replace("// Positive composition contract.", WRONG if negative else "// Positive composition contract.")

MODEL = r"""
verus! {
pub open spec fn live(expiry: Option<u64>, now: u64) -> bool {
    match expiry { None => false, Some(t) => now <= t }
}
// count is a bounded abstract admission count, not the runtime live-map size.
fn attempt_open(expiry: Option<u64>, now: u64, count: u64) -> (result: (u64, bool))
    requires count <= 64,
    ensures
        result.0 <= 64,
        result.1 == (live(expiry, now) && count < 64),
        result.1 ==> result.0 as int == count as int + 1,
        !result.1 ==> result.0 == count,
{
    if credit_grant_live(expiry, now) && count < 64 {
        (count + 1, true)
    } else { (count, false) }
}
// A local successful removal is represented by None; no reinstall transition.
// Start with an admitted attempt, then remove and attempt twice at arbitrary times.
fn open_revoke_open(expiry: u64, before: u64, after: u64, later: u64, count: u64)
    -> (result: (u64, bool))
    requires before <= expiry, count < 64,
    ensures
        result.0 as int == count as int + 1,
        !result.1,
        // Positive composition contract.
{
    let first = attempt_open(Some(expiry), before, count);
    let revoked = None::<u64>;
    let second = attempt_open(revoked, after, first.0);
    attempt_open(revoked, later, second.0)
}
fn expired_open(expiry: u64, now: u64, count: u64) -> (result: (u64, bool))
    requires now > expiry, count <= 64,
    ensures result.0 == count, !result.1,
{
    attempt_open(Some(expiry), now, count)
}
}
"""

if __name__ == "__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("output",type=Path)
    p.add_argument("--negative-control",action="store_true")
    a=p.parse_args()
    a.output.write_text(render(negative=a.negative_control))
