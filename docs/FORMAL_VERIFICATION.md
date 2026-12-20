# Formal grant-time check (experimental)

This Ubuntu GitHub Actions workflow is reporting-only. It is not a required
status check or a substitute for native tests. It neither changes Go/Rust
production code nor starts SPHERE, a benchmark, or a real authority.

| Job | Source-linked property | Not claimed |
| --- | --- | --- |
| Verus | Inside the Rust stream-credit time gate, missing registry entry means false; for an existing entry the checked bound is inclusive. | A proof of the map, channel/credit generations, revocation delivery, or stream dispatch. |
| Gobra | In `VerifyRouteGrant`, the extracted window guard admits well-typed, valid windows of at most 600 seconds with opening time between the inclusive endpoints. | A proof of CBOR, signatures, time sourcing or final admission. Other ingress gates can apply their own boundary; these proofs do not change either. |

The generator fails if a supported source shape changes and uses the operators
from the actual predicate. The spec is separate from the extracted expression.
Each job must both verify the real contract and reject a deliberately wrong
contract for a postcondition error. Infrastructure failures do not establish
either outcome.

Local structural checks (no dependency downloads):

```sh
python3 -B scripts/ci/check.py validate
python3 -B tests/ci/test_formal_grant_time.py
```

The formal executables are pinned to the [Verus release asset checksum](https://github.com/verus-lang/verus/releases/expanded_assets/release/0.2026.12.13.c2ee748)
and [Gobra package digest](https://github.com/viperproject/gobra/pkgs/container/gobra).
Verus uses its own 1.100.1 toolchain rather than replacing the repository's
regular CI toolchain. Neither tool receives project credentials.

Before enabling any branch requirement, run both jobs on an approved branch,
confirm positive and negative proof diagnostics, and record wall time. Review
any changes to these contracts as carefully as the production control.

All formal workflows run on pushes to `codex/nbsr-v3-wp0-wp1`,
including benchmark-only pushes. Pull request filters remain unchanged.
See `reviews/formal-proof-backlog.md` for recorded runs and open obligations.
