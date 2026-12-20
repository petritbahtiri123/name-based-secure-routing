"""Render the bounded functional model; no runtime refinement is implied."""
import argparse
import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SOURCE = Path("nbsr/protocol/cbor.py")
MODEL = Path("scripts/ci/cbor_header_model.rs")
SOURCE_SHA256 = "1690e14243bbb43bb3aa310d2d3141d2ea89fa3f3dd73f2d392a9c9010e70e17"
BASE_SHA = "cbc68b7682c186c1c41b13f55f4c544a5fff3bf6"
MARKER = "// @NEGATIVE_POSTCONDITION@"
WRONG = "argument(head(m,a)) == a + 1,"


def render(source: str, model: str, *, negative: bool = False) -> str:
    source = source.replace("\r\n", "\n")
    if hashlib.sha256(source.encode()).hexdigest() != SOURCE_SHA256:
        raise ValueError("source drift: review model correspondence before updating its pin")
    if model.count(MARKER) != 1:
        raise ValueError("expected one negative-contract insertion point")
    return (model.replace("@BASE_SHA@", BASE_SHA)
            .replace("@SOURCE_SHA256@", SOURCE_SHA256)
            .replace(MARKER, WRONG if negative else "// Positive model contract."))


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
