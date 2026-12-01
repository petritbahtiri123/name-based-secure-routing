"""Named Stage 4 test grant; reuses Core public test keys and transcript codec.
Never rewrites Core vectors or signs deployment authority.
"""

from dataclasses import replace
from hashlib import sha256
from pathlib import Path
import argparse
import json
from nbsr.protocol.schemas import encode_model
from nbsr.protocol.registry import MessageType
from scripts.core_v02_vectors.generate import _route_grant, _envelope, _request_id
from scripts.core_v02_vectors.crypto import encode_cose_sign1, encode_route_open_transcript, sign_route_open, verify_cose_sign1
from scripts.core_v02_vectors.fixtures import FIXTURES as F

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "crates/nbsr-transport/tests/fixtures/connector_gateway_route_development.json"


def build(wrong_name=False):
    now = 1750000100
    grant = replace(
        _route_grant(),
        not_before=now - 60,
        expires_at=now + 60,
        name_digest=sha256(("other.example" if wrong_name else F.service_id).encode("ascii")).digest(),
    )
    payload = encode_model(grant)
    wire = encode_cose_sign1(payload, F.route_grant_seed, F.kid)
    assert verify_cose_sign1(wire, F.route_grant_public_key, F.kid) == payload
    transcript = encode_route_open_transcript(
        protocol_version=2,
        session_id=F.session_id,
        request_id=_request_id(1),
        channel_id=F.channel_id,
        route_id=F.route_id,
        service_id=F.service_id,
        destination_edge_id=F.destination_edge_id,
        edge_nonce=F.edge_nonce,
        transport="tcp",
        port=F.port,
        route_grant_digest=sha256(wire).digest(),
        opened_at=now,
    )
    body = {0: 1, 1: F.channel_id, 2: wire, 3: F.edge_nonce, 4: "tcp", 5: F.port, 6: now, 7: sign_route_open(transcript, F.session_seed)}
    return {
        "profile": "connector-gateway-route-development-v1",
        "authority": "public Core test keys; not deployment authority",
        "now": now,
        "client_hello": _envelope(
            MessageType.CLIENT_HELLO,
            _request_id(0),
            1,
            {
                0: 1,
                1: F.source_operator_id,
                2: F.source_edge_id,
                3: F.destination_operator_id,
                4: F.destination_edge_id,
                5: F.client_nonce,
                6: F.session_public_key,
                7: now,
            },
        ).hex(),
        "edge_hello": _envelope(
            MessageType.EDGE_HELLO,
            _request_id(0),
            1,
            {
                0: 1,
                1: F.source_edge_id,
                2: F.destination_edge_id,
                3: F.client_nonce,
                4: F.edge_nonce,
                5: F.client_session_key_thumbprint,
                6: now,
            },
        ).hex(),
        "route_accept": _envelope(
            MessageType.ROUTE_ACCEPT, _request_id(1), 2, {0: 1, 1: F.channel_id, 2: F.route_id, 3: sha256(wire).digest(), 4: now}
        ).hex(),
        "route_open": _envelope(MessageType.ROUTE_OPEN, _request_id(1), 2, body).hex(),
        "issuer_kid": F.kid.hex(),
        "issuer_key": F.route_grant_public_key.hex(),
        "session_key": F.session_public_key.hex(),
        "edge_nonce": F.edge_nonce.hex(),
        "policy_hash": grant.policy_hash.hex(),
        "service": F.service_id,
        "channel": F.channel_id.hex(),
        "record_sequence": grant.record_sequence,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    result = build()
    result["wrong_name_route_open"] = build(True)["route_open"]
    raw = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.write:
        OUTPUT.write_text(raw, encoding="utf-8")
    else:
        assert OUTPUT.read_text(encoding="utf-8") == raw, "fixture drift"
    print("connector gateway route fixture PASS")
