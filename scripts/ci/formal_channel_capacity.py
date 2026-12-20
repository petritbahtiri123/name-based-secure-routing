"""Extract the channel-capacity guard; no HashMap refinement is implied."""
import argparse
import hashlib
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]
SOURCE = Path("crates/nbsr-transport/src/channel_registry.rs")
BASE_SHA = "c92526078e9b242f7a2a3e99f4fb96d82f1fc566"
SOURCE_SHA256 = "37625a5199091e73e7c3ce88eea1a694bf6bd2cd7772d1c02f74c8a2211da6a8"
PATTERN = (r"if (self\.pending\.len\(\) \+ self\.active\.len\(\) >= self\.limits\.max_channels_per_session"
           r"\s*\|\| self\.pending_for_service\(&channel\.service_id\)\s*"
           r"\+ self\.active_for_service\(&channel\.service_id\)\s*"
           r">= self\.limits\.max_channels_per_service)\s*"
           r"\{\s*return Err\(PendingAdmissionError::ChannelCapacity\);\s*\}")
WRONG = "!rejected ==> (pending as int) + (active as int) + 1 < session_cap as int,"


def render(source: str, *, negative: bool = False) -> str:
    source = source.replace("\r\n", "\n")
    if hashlib.sha256(source.encode()).hexdigest() != SOURCE_SHA256:
        raise ValueError("source drift: review capacity guard and caller assumptions")
    matches = re.findall(PATTERN, source)
    if len(matches) != 1:
        raise ValueError("expected one capacity guard")
    expression = matches[0]
    for old, new in (
        ("self.pending.len()", "pending"), ("self.active.len()", "active"),
        ("self.pending_for_service(&channel.service_id)", "service_pending"),
        ("self.active_for_service(&channel.service_id)", "service_active"),
        ("self.limits.max_channels_per_session", "session_cap"),
        ("self.limits.max_channels_per_service", "service_cap"),
    ):
        expression = expression.replace(old, new)
    expression = " ".join(expression.split())
    header = f"// Source-linked 64-bit scalar guard only; base {BASE_SHA}\n// {SOURCE.as_posix()} normalized SHA-256 {SOURCE_SHA256}\n"
    contract = """use vstd::prelude::*;
verus! {
fn channel_capacity_rejected(
    pending: u64, active: u64, service_pending: u64, service_active: u64,
    session_cap: u64, service_cap: u64,
) -> (rejected: bool)
    requires
        (pending as int) + (active as int) <= u64::MAX as int,
        (service_pending as int) + (service_active as int) <= u64::MAX as int,
    ensures
        rejected == ((pending as int) + (active as int) >= session_cap as int
            || (service_pending as int) + (service_active as int) >= service_cap as int),
        !rejected ==> (pending as int) + (active as int) + 1 <= session_cap as int,
        !rejected ==> (service_pending as int) + (service_active as int) + 1 <= service_cap as int,
        !rejected ==> pending.checked_add(1) == Some(((pending as int) + 1) as u64),
        !rejected ==> service_pending.checked_add(1) == Some(((service_pending as int) + 1) as u64),
        @CONTROL@
{
    @EXPRESSION@
}
}
"""
    return header + contract.replace("@CONTROL@", WRONG if negative else "// Positive capacity contract.").replace("@EXPRESSION@", expression)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--negative-control", action="store_true")
    args = parser.parse_args()
    args.output.write_text(render((ROOT / SOURCE).read_text(encoding="utf-8"),
                                 negative=args.negative_control), encoding="utf-8")


if __name__ == "__main__":
    main()
