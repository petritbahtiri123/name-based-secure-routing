"""Extract a generation guard; no storage, identity or durability proof."""
import argparse
import hashlib
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]
SOURCE = Path("client/nbsr-go-client/internal/authority/single_scope_floor_file.go")
BASE_SHA = "26e185ab631c439f49b04df30f99648295a49ce7"
SOURCE_SHA256 = "6cce6158259fcbac8040e3ff7dcd64244dc20ede38c490bda093869f35725647"
PATTERN = (r"if (candidate\.Generation < current\.Generation \|\|\s*"
           r"\(candidate\.Generation == current\.Generation && !sameSignedGenerationFloor\(candidate, current\)\))"
           r" \{\s*return ErrFloorInvalid\s*\}")
WRONG = "!rejected ==> candidate > current,"


def render(source: str, *, negative: bool = False) -> str:
    source = source.replace("\r\n", "\n")
    if hashlib.sha256(source.encode()).hexdigest() != SOURCE_SHA256:
        raise ValueError("source drift: review generation guard correspondence")
    matches = re.findall(PATTERN, source)
    if len(matches) != 1:
        raise ValueError("expected one generation guard")
    expression = matches[0].replace("sameSignedGenerationFloor(candidate, current)", "same")
    expression = expression.replace("candidate.Generation", "candidate").replace("current.Generation", "current")
    expression = " ".join(expression.split())
    return (f"// Source-linked scalar guard only; base {BASE_SHA}\n"
            f"// {SOURCE.as_posix()} normalized SHA-256 {SOURCE_SHA256}\n"
            "use vstd::prelude::*;\nverus! {\n"
            "fn floor_generation_rejected(candidate: u64, current: u64, same: bool) -> (rejected: bool)\n"
            "    ensures\n"
            "        rejected == (candidate < current || (candidate == current && !same)),\n"
            "        !rejected ==> candidate >= current,\n"
            "        (!rejected && candidate == current) ==> same,\n"
            "        (candidate == current && same) ==> !rejected,\n"
            "        candidate > current ==> !rejected,\n"
            + (f"        {WRONG}\n" if negative else "        // Positive floor guard contract.\n")
            + f"{{ {expression} }}\n}}\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--negative-control", action="store_true")
    args = parser.parse_args()
    args.output.write_text(render((ROOT / SOURCE).read_text(encoding="utf-8"),
                                 negative=args.negative_control), encoding="utf-8")


if __name__ == "__main__":
    main()
