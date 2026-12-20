"""Extract reviewed scalar expressions; not whole-method refinement."""
import argparse
import hashlib
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]
BASE_SHA = "fa65cfb38a0775909fb06180439c74d91c37710e"
PINS = {'crates/nbsr-transport/src/channel_lifecycle.rs': '84dc334d22e24f22f7cc4a34ac80dc7b98554df1952ad4eb1c9637304ba43bdd', 'crates/nbsr-transport/src/datagram_gate.rs': '5fc7cbba53755b79ce2ffadb945f8d1424a224ebdb06aa719f3c6a7a31567b4e'}
PINS['crates/nbsr-transport/src/stream_credit.rs'] = 'de0be39b995919dd4f3a7ebe9a5f1741c4d704835d375e66e0765d3dbc8f43a8'
SLICES = {
    "deadline": ("crates/nbsr-transport/src/channel_lifecycle.rs",
        r"pub\(crate\) fn no_later_than\(self, other: Self\) -> Self \{\s*Self \{\s*monotonic_seconds: (self\.monotonic_seconds\.min\(other\.monotonic_seconds\)),\s*\}\s*\}",
        "current: u64, other: u64", "out: u64",
        "out <= current && out <= other && (out == current || out == other)", "out > current"),
    "due": ("crates/nbsr-transport/src/channel_lifecycle.rs",
        r"pub fn is_due\(self, monotonic_now: u64\) -> bool \{\s*(monotonic_now >= self\.monotonic_seconds)\s*\}",
        "now: u64, current: u64", "out: bool",
        "out == (now >= current)", "out != (now >= current)"),
    "sequence": ("crates/nbsr-transport/src/datagram_gate.rs",
        r"self\.next_outbound = (sequence\.checked_add\(1\));",
        "sequence: u64", "out: Option<u64>",
        "out == (if sequence == u64::MAX { None } else { Some((sequence as int + 1) as u64) }) && (out.is_some() ==> out.unwrap() > sequence)",
        "out == Some(sequence)"),
    "epoch": ("crates/nbsr-transport/src/stream_credit.rs",
        r"let next =\s*(entry\s*\.state\s*\.current\s*\.number\s*\.checked_add\(1\))\s*\.ok_or\(StreamCreditReject::EpochExhausted\)\?;",
        "epoch: u64", "out: Option<u64>",
        "out == (if epoch == u64::MAX { None } else { Some((epoch as int + 1) as u64) }) && (out.is_some() ==> out.unwrap() > epoch)",
        "out == Some(epoch)"),
    "assignment": ("crates/nbsr-transport/src/stream_credit.rs",
        r"\*assigned = (assigned\s*\.checked_sub\(1\))\s*\.ok_or\(StreamCreditReject::InvalidState\)\?;",
        "assigned: u8", "out: Option<u8>",
        "out == (if assigned == 0 { None } else { Some((assigned as int - 1) as u8) }) && (out.is_some() ==> out.unwrap() < assigned)",
        "out == Some(assigned)"),
}


def render(kind: str, source: str, *, negative: bool = False) -> str:
    path, pattern, args, result, contract, wrong = SLICES[kind]
    source = source.replace("\r\n", "\n")
    if hashlib.sha256(source.encode()).hexdigest() != PINS[path]:
        raise ValueError("source drift: review scalar correspondence before changing the pin")
    matches = re.findall(pattern, source)
    if len(matches) != 1:
        raise ValueError("expected exactly one reviewed expression")
    expression = re.sub(r"\s+", "", matches[0]).replace("entry.state.current.number", "epoch").replace("self.monotonic_seconds", "current").replace("other.monotonic_seconds", "other").replace("monotonic_now", "now")
    return (f"// Extracted scalar expression only; base {BASE_SHA}\n"
            f"// {path} LF-normalized SHA-256 {PINS[path]}\n"
            "use vstd::prelude::*;\nverus! {\n"
            f"fn scalar_{kind}({args}) -> ({result})\n    ensures {contract},\n"
            + (f"        {wrong},\n" if negative else "        // Positive contract.\n")
            + f"{{ {expression} }}\n}}\n")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kind", choices=SLICES)
    parser.add_argument("output", type=Path)
    parser.add_argument("--negative-control", action="store_true")
    args = parser.parse_args()
    args.output.write_text(render(args.kind, (ROOT / SLICES[args.kind][0]).read_text(encoding="utf-8"),
                                 negative=args.negative_control), encoding="utf-8")


if __name__ == "__main__":
    main()
