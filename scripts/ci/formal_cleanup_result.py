"""Render the serialized cleanup outcome model; no runtime refinement is implied."""
import argparse
import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SOURCE = Path("crates/nbsr-transport/src/connector_cleanup.rs")
MODEL = Path("scripts/ci/cleanup_result_model.rs")
SOURCE_SHA256 = "1f302317e53a74e74569479fedba3b3638d7252235ccb387e4fd00603142d192"
BASE_SHA = "1cb335110e2b75dfe45c2f2dcab3874b97e9eb08"
MARKER = "// @NEGATIVE_POSTCONDITION@"
WRONG = "Some(incoming) == first_result(old, incoming),"


def render(source: str, model: str, *, negative: bool = False) -> str:
    source = source.replace("\r\n", "\n")
    if hashlib.sha256(source.encode()).hexdigest() != SOURCE_SHA256:
        raise ValueError("connector_cleanup.rs changed: review the mutation inventory before updating its pin")
    if model.count(MARKER) != 1:
        raise ValueError("expected one negative-contract insertion point")
    return (model.replace("@BASE_SHA@", BASE_SHA)
            .replace("@SOURCE_SHA256@", SOURCE_SHA256)
            .replace(MARKER, WRONG if negative else "// Positive first-result contract."))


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
