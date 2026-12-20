"""Generate small proof inputs from the in-tree grant-time gates."""
import argparse
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]
RUST_SOURCE = Path("crates/nbsr-transport/src/channel_registry.rs")
GO_SOURCE = Path("interop/nbsr-go-peer/internal/authority/authority.go")


def one(pattern: str, source: str, label: str) -> str:
    matches = re.findall(pattern, source, re.MULTILINE)
    if len(matches) != 1:
        raise ValueError(f"{label} changed: expected exactly one supported source shape")
    return matches[0]


def rust_harness(source: str, *, negative: bool = False) -> str:
    predicate = one(
        r"^    pub\(crate\) fn credit_grant_is_live\(&self, channel_id: &\[u8; 16\], unix_now: u64\) -> bool \{\s*"
        r"self\.active\s*\.get\(channel_id\)\s*"
        r"\.is_some_and\(\|entry\| (unix_now (?:<=|<|>=|>|==|!=) entry\.grant_expires_at)\)\s*\}",
        source, "Rust credit grant",
    ).replace("entry.grant_expires_at", "expires_at")
    spec = "!live" if negative else (
        "live == (match expiry { None => false, Some(t) => unix_now <= t })"
    )
    return f"""use vstd::prelude::*;

verus! {{
fn credit_grant_live(expiry: Option<u64>, unix_now: u64) -> (live: bool)
    ensures {spec},
{{
    match expiry {{
        None => false,
        Some(expires_at) => {predicate},
    }}
}}
}}
"""


def go_harness(source: str, *, negative: bool = False) -> str:
    body = one(
        r"^func VerifyRouteGrant\([^\n]+\{\n([\s\S]*?)^\}",
        source, "Go VerifyRouteGrant",
    )
    reject = one(
        r"^\tnotBefore, ok1 := grant\[11\]\.\(uint64\)\n"
        r"\texpiresAt, ok2 := grant\[12\]\.\(uint64\)\n"
        r"\tif ([^\n{}]+) \{\n"
        r'\t\treturn VerifiedRouteGrant\{\}, errors\.New\("RouteGrant outside validity interval"\)\n'
        r"\t\}",
        body, "Go grant validity",
    )
    if not re.fullmatch(r"(?:\b(?:ok1|ok2|expiresAt|notBefore|openedAt)\b|[0-9!\s()<>=&|+-])+", reject):
        raise ValueError("unsupported token in Go grant validity guard")
    spec = "!valid" if negative else (
        "valid == (ok1 && ok2 && notBefore < expiresAt && "
        "expiresAt-notBefore <= 600 && notBefore <= openedAt && openedAt <= expiresAt)"
    )
    return f"""package granttime

ensures {spec}
func grantTimeValid(ok1 bool, ok2 bool, notBefore uint64, expiresAt uint64, openedAt uint64) (valid bool) {{
    return !({reject})
}}
"""


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("language", choices=("rust", "go"))
    parser.add_argument("output", type=Path)
    parser.add_argument("--negative-control", action="store_true")
    args = parser.parse_args()
    source, render = (
        (RUST_SOURCE, rust_harness) if args.language == "rust" else (GO_SOURCE, go_harness)
    )
    args.output.write_text(
        render((ROOT / source).read_text(encoding="utf-8"), negative=args.negative_control),
        encoding="utf-8",
    )


if __name__ == "__main__":
    main()
