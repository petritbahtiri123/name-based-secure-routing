"""Render the one cleanup guard lifetime model; no runtime refinement is implied."""
import argparse
import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SOURCE = Path("crates/nbsr-transport/src/quinn_adapter.rs")
MODEL = Path("scripts/ci/admission_guard_model.rs")
SOURCE_SHA256 = "e2abaa2858a6fb454ffcb3ab362cf7289338e6d8cc429d11b4092f32a1775a3e"
BASE_SHA = "61613a86004496108c45ed931aec37d31a5a869e"
MARKER = "// @NEGATIVE_POSTCONDITION@"
WRONG = "s.0 && s.1 ==> drop_guard(s).2 == 0,"


def render(source: str, model: str, *, negative: bool = False) -> str:
    source = source.replace("\r\n", "\n")
    if hashlib.sha256(source.encode()).hexdigest() != SOURCE_SHA256:
        raise ValueError("source drift: review guard lifetime correspondence")
    if model.count(MARKER) != 1:
        raise ValueError("expected one negative-contract insertion point")
    return (model.replace("@BASE_SHA@", BASE_SHA)
            .replace("@SOURCE_SHA256@", SOURCE_SHA256)
            .replace(MARKER, WRONG if negative else "// Positive guard contract."))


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
