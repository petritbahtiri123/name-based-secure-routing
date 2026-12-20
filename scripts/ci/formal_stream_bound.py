"""Render a source-pinned count model; this is not verification of the Rust crate."""
import argparse
import hashlib
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]
SOURCE = Path("crates/nbsr-transport/src/channel_streams.rs")
# Hash of UTF-8 source after CRLF normalization, including the existing tests.
SOURCE_SHA256 = "fb90286068e4ddde905aeb6494d239d51f91857a6916b8a6663470585d00584b"
BASE_SHA = "8b21f819e3efb08d73fb4fa155ec4c06bb9e2659"


def render(source: str, *, negative: bool = False) -> str:
    source = source.replace("\r\n", "\n")
    if hashlib.sha256(source.encode("utf-8")).hexdigest() != SOURCE_SHA256:
        raise ValueError("channel_streams.rs changed: review the model correspondence before updating its pin")
    limits = re.findall(r"^const MAX_STREAMS_PER_CHANNEL: usize = ([0-9]+);$", source, re.MULTILINE)
    guards = re.findall(
        r"\.map_or\(0, \|state\| state\.streams\.len\(\)\)\s*"
        r"(>=) MAX_STREAMS_PER_CHANNEL", source,
    )
    if len(limits) != 1 or len(guards) != 3:
        raise ValueError("expected one limit and the three reviewed capacity guards")
    guard = f"active {guards[0]} {limits[0]}"
    wrong = "\n        next.0 == active," if negative else ""
    return f"""// COUNT MODEL ONLY; not the compiled ChannelStreams implementation.
// Reviewed base: {BASE_SHA}
// Normalized {SOURCE}: {SOURCE_SHA256}
// See docs/reviews/formal-stream-bound.md for assumptions and correspondence.
use vstd::prelude::*;

verus! {{
// Initialization or removal of the target channel. A distinct sibling survives.
fn empty_or_revoke(sibling: u64) -> (next: (u64, u64))
    requires sibling <= 64,
    ensures next.0 == 0, next.1 == sibling,
{{
    (0, sibling)
}}

// One serialized prepare/commit with a fresh ID; eligible abstracts ALL other
// checks and failures before commit. The capacity expression is source-extracted.
fn admit(active: u64, sibling: u64, eligible: bool) -> (next: (u64, u64))
    requires active <= 64, sibling <= 64,
    ensures
        next.0 <= 64,
        next.1 == sibling,
        next.0 as int == (if eligible && active < 64 {{ (active as int) + 1 }} else {{ active as int }}),{wrong}
{{
    if !eligible || {guard} {{
        (active, sibling)
    }} else {{
        (active + 1, sibling)
    }}
}}

// found means the exact target ID is present. Byte-accounting consistency is
// required for successful runtime release; it is not proved by this count model.
fn release(active: u64, sibling: u64, found: bool) -> (next: (u64, u64))
    requires active <= 64, sibling <= 64, found ==> active > 0,
    ensures
        next.0 <= 64,
        next.1 == sibling,
        next.0 as int == (if found {{ (active as int) - 1 }} else {{ active as int }}),
{{
    if found {{ (active - 1, sibling) }} else {{ (active, sibling) }}
}}
}}
"""


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--negative-control", action="store_true")
    args = parser.parse_args()
    args.output.write_text(
        render((ROOT / SOURCE).read_text(encoding="utf-8"), negative=args.negative_control),
        encoding="utf-8",
    )


if __name__ == "__main__":
    main()
