"""Issue one RouteGrant for the public offline development fixture only.

The issuer uses the public test vectors, not operational credentials.
An issued file neither registers a route nor enables access on any gateway.
"""

import argparse
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import re
from secrets import token_bytes
import time

from nbsr.protocol.schemas import encode_model
from scripts.core_v02_vectors.crypto import encode_cose_sign1, verify_cose_sign1
from scripts.core_v02_vectors.fixtures import FIXTURES
from scripts.core_v02_vectors.generate import _route_grant


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixture-only", action="store_true", required=True)
    parser.add_argument("--stage11-profile", action="store_true", help="Opt in to the fixed Stage 11 lab profile")
    parser.add_argument("--service", choices=[FIXTURES.service_id], required=True)
    parser.add_argument("--client-key-hex", required=True, help="Raw Ed25519 public key, 64 hex characters")
    parser.add_argument("--ttl-seconds", type=int, required=True)
    parser.add_argument("--output", type=Path, required=True, help="New local COSE file; never overwritten")
    args = parser.parse_args()
    key = args.client_key_hex
    if re.fullmatch(r"[0-9a-fA-F]{64}", key) is None or key == "0" * 64:
        parser.error("client public key must be 32 nonzero bytes encoded as hex")
    if not 1 <= args.ttl_seconds <= 60:
        parser.error("fixture lifetime must be 1 to 60 seconds")

    now = int(time.time())
    grant = replace(
        _route_grant(),
        name_digest=sha256(args.service.encode("ascii")).digest(),
        client_session_key_thumbprint=sha256(bytes.fromhex(key)).digest(),
        not_before=now,
        expires_at=now + args.ttl_seconds,
        unique_nonce=token_bytes(16),
    )
    kid = FIXTURES.kid
    if args.stage11_profile:
        kid = b"stage11-fixture"
        grant = replace(
            grant,
            source_operator_id="workload.operator",
            source_edge_id="workload.edge",
            destination_operator_id="source.operator",
            destination_edge_set=("source.edge",),
        )
    payload = encode_model(grant)
    wire = encode_cose_sign1(payload, FIXTURES.route_grant_seed, kid)
    if verify_cose_sign1(wire, FIXTURES.route_grant_public_key, kid) != payload:
        raise RuntimeError("fixture signature verification failed")
    try:
        with args.output.open("xb") as out:
            out.write(wire)
    except OSError:
        parser.error("cannot create a new output file")
    print(json.dumps({
        "status": "ISSUED_TEST_GRANT",
        "runtime_authority": False,
        "service": grant.service_id,
        "not_before": grant.not_before,
        "expires_at": grant.expires_at,
        "grant_sha256": sha256(wire).hexdigest(),
    }, sort_keys=True))


if __name__ == "__main__":
    main()
