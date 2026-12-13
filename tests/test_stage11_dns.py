from dataclasses import replace

import pytest

from nbsr.protocol import ProtocolViolation
from nbsr.protocol.schemas import decode_route_grant, encode_model
from scripts.core_v02_vectors.crypto import encode_cose_sign1, verify_cose_sign1
from scripts.core_v02_vectors.fixtures import FIXTURES as F
from scripts.stage6_local_current import issue_development_grant
from scripts.stage11_dns import resolve_once

NOW = 1750000100


@pytest.fixture
def wire():
    return bytes.fromhex(issue_development_grant(NOW))


def test_dns_bound_to_current_route(wire):
    route = resolve_once(F.service_id, wire, now=NOW + 59)
    assert route.hostname == F.service_id
    assert route.route_binding == F.route_id.hex()
    assert route.synthetic_ipv4 == "127.80.0.1"
    assert route.expires_in == 1


@pytest.mark.parametrize("name,delta", [("other.example", 0), (F.service_id, -1), (F.service_id, 60)])
def test_unavailable_mapping(wire, name, delta):
    with pytest.raises(ValueError, match="fixture DNS rejected"):
        resolve_once(name, wire, now=NOW + delta)


def test_invalid_signature(wire):
    with pytest.raises(ProtocolViolation):
        resolve_once(F.service_id, wire[:-1] + bytes([wire[-1] ^ 1]), now=NOW)


@pytest.mark.parametrize("change", [
    {"destination_edge_set": ("other.edge",)}, {"allowed_ports": (8080,)},
    {"route_id": b"x" * 16}, {"policy_hash": b"x" * 32}, {"source_edge_id": "other.edge"},
])
def test_signed_substitution(wire, change):
    grant = decode_route_grant(verify_cose_sign1(wire, F.route_grant_public_key, F.kid))
    changed = encode_cose_sign1(encode_model(replace(grant, **change)), F.route_grant_seed, F.kid)
    with pytest.raises(ValueError, match="fixture DNS rejected"):
        resolve_once(F.service_id, changed, now=NOW)
