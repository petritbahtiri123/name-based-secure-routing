"""Render the abstract ID-history proof; no runtime refinement is implied."""
import argparse
import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SOURCE = Path("crates/nbsr-transport/src/channel_streams.rs")
MODEL = Path("scripts/ci/replay_history_model.rs")
SOURCE_SHA256 = "f7880a27e6ddfc58d2d1e5be464bba19a0a34362654ecf1089ace166872c5311"
BASE_SHA = "fa65cfb38a0775909fb06180439c74d91c37710e"
MARKER = "// @NEGATIVE_POSTCONDITION@"
WRONG = "open_next(history, live, limit, id, true).0.len() == history.len(),"


def render(source: str, model: str, *, negative: bool = False) -> str:
    source = source.replace("\r\n", "\n")
    if hashlib.sha256(source.encode()).hexdigest() != SOURCE_SHA256:
        raise ValueError("channel_streams.rs changed: review the mutation inventory before updating its pin")
    if model.count(MARKER) != 1:
        raise ValueError("expected one negative-contract insertion point")
    return (model.replace("@BASE_SHA@", BASE_SHA)
            .replace("@SOURCE_SHA256@", SOURCE_SHA256)
            .replace(MARKER, WRONG if negative else "// Positive fresh-commit contract."))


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
