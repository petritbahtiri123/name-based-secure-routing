"""Render the ASCII syntactic normalization model; no runtime refinement is implied."""
import argparse
import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SOURCE = Path("client/nbsr-go-client/internal/resolution/canonical.go")
MODEL = Path("scripts/ci/name_normalization_model.rs")
SOURCE_SHA256 = "f74507ad97e8e679767b6b9dee8efd624858cfb866d40d00c2c82af74b5e5cb7"
BASE_SHA = "26e185ab631c439f49b04df30f99648295a49ce7"
MARKER = "// @NEGATIVE_POSTCONDITION@"
WRONG = "normalize(s) == s,"


def render(source: str, model: str, *, negative: bool = False) -> str:
    source = source.replace("\r\n", "\n")
    if hashlib.sha256(source.encode()).hexdigest() != SOURCE_SHA256:
        raise ValueError("canonical.go changed: review the mutation inventory before updating its pin")
    if model.count(MARKER) != 1:
        raise ValueError("expected one negative-contract insertion point")
    return (model.replace("@BASE_SHA@", BASE_SHA)
            .replace("@SOURCE_SHA256@", SOURCE_SHA256)
            .replace(MARKER, WRONG if negative else "// Positive normalization contract."))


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
