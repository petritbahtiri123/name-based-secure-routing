"""Render the conditional clock enclosure model; no runtime refinement is implied."""
import argparse
import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SOURCE = Path("crates/nbsr-transport/src/connector_clock.rs")
MODEL = Path("scripts/ci/clock_enclosure_model.rs")
SOURCE_SHA256 = "fab22441ee17cfecc87073d35d84acd9e05aba1b14261c10c6a697f78a571ce2"
BASE_SHA = "1cb335110e2b75dfe45c2f2dcab3874b97e9eb08"
MARKER = "// @NEGATIVE_POSTCONDITION@"
WRONG = "ceil_div(hi, 1_000_000) * 1_000_000 <= hi,"


def render(source: str, model: str, *, negative: bool = False) -> str:
    source = source.replace("\r\n", "\n")
    if hashlib.sha256(source.encode()).hexdigest() != SOURCE_SHA256:
        raise ValueError("connector_clock.rs changed: review the mutation inventory before updating its pin")
    if model.count(MARKER) != 1:
        raise ValueError("expected one negative-contract insertion point")
    return (model.replace("@BASE_SHA@", BASE_SHA)
            .replace("@SOURCE_SHA256@", SOURCE_SHA256)
            .replace(MARKER, WRONG if negative else "// Positive enclosure contract."))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--negative-control", action="store_true")
    args = parser.parse_args()
    args.output.write_text(render((ROOT / SOURCE).read_text(encoding="utf-8"),
                                 (ROOT / MODEL).read_text(encoding="utf-8"),
                                 negative=args.negative_control), encoding="utf-8")


if __name__ == "__main__":
    main()
