"""Stage 11 loopback DNS fixture. Resolution selects a route, never authorizes a stream."""

from dataclasses import replace
from hashlib import sha256
from socket import AF_INET, SOCK_DGRAM, socket

from dnslib import DNSRecord, QTYPE, RCODE

from nbsr.dns_stub import DnsStub, RouteTable
from nbsr.name_node import NameResolution
from nbsr.name_node_dns import NameNodeDnsAdapter
from nbsr.protocol.schemas import decode_route_grant
from nbsr.resolution_state import NameClassification
from scripts.core_v02_vectors.crypto import verify_cose_sign1
from scripts.core_v02_vectors.fixtures import FIXTURES as F
from scripts.core_v02_vectors.generate import _route_grant


class SignedFixtureNode:
    """Only the public Stage 6 development grant template is eligible."""

    def __init__(self, wire: bytes):
        self.grant = decode_route_grant(verify_cose_sign1(wire, F.route_grant_public_key, F.kid))

    def resolve(self, presentation_name: str, *, now: int) -> NameResolution:
        grant = self.grant
        grant.require_valid_at(now)
        expected = replace(
            _route_grant(), name_digest=sha256(F.service_id.encode("ascii")).digest(),
            not_before=grant.not_before, expires_at=grant.not_before + 60,
            unique_nonce=grant.unique_nonce,
        )
        if presentation_name != F.service_id or grant != expected:
            raise ValueError("unexpected fixture route")
        return NameResolution(
            classification=NameClassification.NBSR_SERVICE, canonical_name=grant.service_id,
            synthetic_ipv4="127.80.0.1", synthetic_ipv6="fd00:6e62:7372::1",
            route_id=grant.route_id, expires_at=grant.expires_at,
        )


def resolve_once(name: str, wire: bytes, *, now: int):
    """One DNS A exchange on private connected UDP sockets, using fixture time."""
    node = SignedFixtureNode(wire)
    table = RouteTable()
    stub = DnsStub(NameNodeDnsAdapter(node, now=lambda: now), table)
    query = DNSRecord.question(name, "A")
    with socket(AF_INET, SOCK_DGRAM) as client, socket(AF_INET, SOCK_DGRAM) as server:
        for sock in (client, server):
            sock.settimeout(1)
            sock.bind(("127.0.0.1", 0))
        client.connect(server.getsockname())
        server.connect(client.getsockname())
        client.send(query.pack())
        server.send(stub.resolve_query(server.recv(4096)))
        answer = DNSRecord.parse(client.recv(4096))
    if (answer.header.id != query.header.id or not answer.header.qr or answer.header.tc
            or answer.header.rcode != RCODE.NOERROR or answer.questions != query.questions
            or len(answer.rr) != 1 or answer.auth or answer.ar):
        raise ValueError("fixture DNS rejected")
    record = answer.rr[0]
    mapping = table.lookup(str(record.rdata))
    if (record.rtype != QTYPE.A or record.rname != query.q.qname or record.rclass != query.q.qclass
            or mapping is None or mapping.hostname != name or mapping.expires_in != record.ttl
            or mapping.route_binding != node.grant.route_id.hex()):
        raise ValueError("fixture DNS binding mismatch")
    return mapping
