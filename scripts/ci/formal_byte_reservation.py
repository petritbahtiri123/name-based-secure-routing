"""Render a source-pinned scalar reservation model for 64-bit usize targets."""
import argparse
import hashlib
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]
SOURCE = Path("crates/nbsr-transport/src/channel_streams.rs")
SOURCE_SHA256 = "f7880a27e6ddfc58d2d1e5be464bba19a0a34362654ecf1089ace166872c5311"
BASE_SHA = "9933c1d319a9065f3332f8ae8457a209b458e051"


def one(pattern: str, source: str) -> str:
    matches = re.findall(pattern, source, re.MULTILINE)
    if len(matches) != 1:
        raise ValueError("expected exactly one reviewed reservation source shape")
    return matches[0]


def render(source: str, *, negative: bool = False) -> str:
    source = source.replace("\r\n", "\n")
    if hashlib.sha256(source.encode("utf-8")).hexdigest() != SOURCE_SHA256:
        raise ValueError("channel_streams.rs changed: review reservation correspondence before updating its pin")
    body = one(r"^    pub\(crate\) fn reserve_bytes\([\s\S]*?\n(    \) -> Result<\(\), StreamReject> \{[\s\S]*?^    \})", source)
    caps = {
        name: one(rf"^const {name}: usize = ([0-9_]+);$", source)
        for name in ("MAX_BUFFERED_PER_STREAM", "MAX_BUFFERED_PER_CHANNEL")
    }
    sums = re.findall(
        r"let (stream_buffered|channel_buffered) = (entry|channel)\s*\.buffered\s*"
        r"\.(checked_add)\(bytes\)\s*\.ok_or\(StreamReject::OverCapacity\)\?;", body,
    )
    if sums != [("stream_buffered", "entry", "checked_add"), ("channel_buffered", "channel", "checked_add")]:
        raise ValueError("expected the two reviewed checked additions in source order")
    guard = one(
        r"if (stream_buffered > MAX_BUFFERED_PER_STREAM \|\| channel_buffered > MAX_BUFFERED_PER_CHANNEL)"
        r"\s*\{\s*return Err\(StreamReject::OverCapacity\);\s*\}", body,
    )
    one(
        r"(entry\.buffered = stream_buffered;\s*channel\.buffered = channel_buffered;\s*Ok\(\(\)\))\s*\}$",
        body,
    )
    for name, value in caps.items():
        guard = guard.replace(name, value)
    receivers = {"entry": "stream", "channel": "channel"}
    expressions = [f"{receivers[receiver]}.{operation}(bytes)" for _, receiver, operation in sums]
    wrong = "\n        outcome.0 ==> outcome.1 == stream," if negative else ""
    return f"""// SCALAR MODEL, not the compiled HashMap implementation.
// Reviewed base: {BASE_SHA}
// Normalized {SOURCE}: {SOURCE_SHA256}
// u64 represents usize only on the reviewed 64-bit targets.
// Mapping: checked_add expressions and cap guard extracted; ? becomes early
// false, and the two final writes become the successful output tuple.
use vstd::prelude::*;

verus! {{
fn reserve_bytes(stream: u64, channel: u64, bytes: u64) -> (outcome: (bool, u64, u64))
    ensures
        outcome.0 == ((stream as int) + (bytes as int) <= 1_048_576
            && (channel as int) + (bytes as int) <= 8_388_608),
        outcome.0 ==> outcome.1 <= 1_048_576 && outcome.2 <= 8_388_608,
        outcome.0 ==> outcome.1 as int == (stream as int) + (bytes as int),
        outcome.0 ==> outcome.2 as int == (channel as int) + (bytes as int),
        !outcome.0 ==> outcome.1 == stream && outcome.2 == channel,{wrong}
{{
    let stream_buffered = match {expressions[0]} {{
        Some(value) => value,
        None => return (false, stream, channel),
    }};
    let channel_buffered = match {expressions[1]} {{
        Some(value) => value,
        None => return (false, stream, channel),
    }};
    if {guard} {{
        return (false, stream, channel);
    }}
    (true, stream_buffered, channel_buffered)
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
