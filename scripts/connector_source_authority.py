"""R1.1 cryptographic source prerequisites under supplied commissioning.

No issuer-authority, complete-governance or runtime permit conversion. Merkle
proofs bind accepted history; source honesty and original record authority still
require the commissioned source contract and existing governing verifiers.
"""
from dataclasses import dataclass
import hashlib
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from nbsr.protocol.cose import verify_sign1
from nbsr.protocol.registry import ErrorCode
from nbsr.federation.transparency import EMPTY_TREE_ROOT, leaf_hash, verify_consistency, verify_inclusion
from scripts.connector_anchor_local import binary, uint, utc, exact, need, enc, dec

PROFILE = "connector-authority-contract-review1"


@dataclass(frozen=True)
class SourceRole:
    role: str
    kid: bytes
    key: Ed25519PublicKey
    not_before: int
    expires_at: int

    def __post_init__(self):
        need(self.role in ("source-cut", "source-acceptance"))
        need(type(self.kid) is bytes and 1 <= len(self.kid) <= 64 and isinstance(self.key, Ed25519PublicKey))
        need(utc(self.not_before) and utc(self.expires_at) and self.not_before < self.expires_at)


@dataclass(frozen=True)
class SuppliedSourceAssignment:
    cid: bytes
    scope_digest: bytes
    domain: bytes
    source: bytes
    epoch: int
    cut_role: SourceRole
    acceptance_role: SourceRole
    record_allowlist: frozenset
    initial_size: int
    initial_root: bytes

    def __post_init__(self):
        need(all(binary(x) for x in (self.cid, self.scope_digest, self.domain, self.source, self.initial_root)))
        need(uint(self.epoch) and self.epoch > 0 and uint(self.initial_size))
        need(self.initial_size != 0 or self.initial_root == EMPTY_TREE_ROOT)
        need(type(self.cut_role) is SourceRole and self.cut_role.role == "source-cut")
        need(type(self.acceptance_role) is SourceRole and self.acceptance_role.role == "source-acceptance")
        need(self.cut_role.kid != self.acceptance_role.kid)
        need(self.cut_role.key.public_bytes_raw() != self.acceptance_role.key.public_bytes_raw())
        need(type(self.record_allowlist) is frozenset and 0 < len(self.record_allowlist) <= 64)
        for item in self.record_allowlist:
            need(type(item) is tuple and len(item) == 2)
            need(type(item[0]) is str and 1 <= len(item[0].encode()) <= 64 and uint(item[1]))


@dataclass(frozen=True)
class VerifiedSourceCut:
    wire: bytes
    body_bytes: bytes
    domain: bytes
    epoch: int
    revision: int
    covered_through: int
    log_size: int
    log_root: bytes
    dependencies: tuple


def _signed(wire, role):
    need(type(wire) is bytes and len(wire) <= 65536)
    verified = verify_sign1(wire, {role.kid: role.key}, ErrorCode.NBSR_E_RECORD_UNTRUSTED)
    return verified.payload, dec(verified.payload)


def _binding(value, assignment):
    need(tuple(value[k] for k in range(2, 7)) ==
         (assignment.cid, assignment.scope_digest, assignment.domain, assignment.source, assignment.epoch))
    need(uint(value[6]) and value[6] > 0)


def _ref(value, assignment):
    need(type(value) is list and len(value) == 3)
    need(type(value[0]) is str and uint(value[1]) and binary(value[2]))
    need((value[0], value[1]) in assignment.record_allowlist)
    return enc(value)


def _refs(values, assignment):
    need(type(values) is list and len(values) <= 64)
    refs = [_ref(v, assignment) for v in values]
    need(refs == sorted(set(refs)))
    return refs


def _cut(wire, assignment):
    need(type(assignment) is SuppliedSourceAssignment)
    payload, signed = _signed(wire, assignment.cut_role)
    exact(signed, 6)
    need(signed[0] == "NBSR-Connector-Source-Cut-review1" and type(signed[1]) is int and signed[1] == 1)
    body = signed[2]
    exact(body, 15)
    need(body[0] == "NBSR-Connector-Source-Cut-Body-review1" and type(body[1]) is int and body[1] == 1)
    _binding(body, assignment)
    need(binary(signed[3]) and signed[3] == hashlib.sha256(enc(body)).digest())
    need(uint(body[7]) and body[7] > 0 and utc(body[8]) and uint(body[9]) and binary(body[10]))
    need(utc(signed[4]) and utc(signed[5]) and body[8] <= signed[4] < signed[5])
    need(signed[5] <= min(signed[4] + 30, body[8] + 30))
    need(assignment.cut_role.not_before <= signed[4] < assignment.cut_role.expires_at)
    own_ref = enc([PROFILE, 1, hashlib.sha256(payload).digest()])
    for k in (11, 12, 13):
        need(own_ref not in _refs(body[k], assignment))
    if body[9] == 0:
        need(body[10] == EMPTY_TREE_ROOT and all(body[k] == [] for k in (11, 12, 13)))
    need(type(body[14]) is list and len(body[14]) <= 16)
    domains = []
    for dep in body[14]:
        need(type(dep) is list and len(dep) == 3 and binary(dep[0]))
        need(dep[0] != assignment.domain and uint(dep[1]) and dep[1] > 0 and uint(dep[2]) and dep[2] > 0)
        domains.append(dep[0])
    need(domains == sorted(set(domains)))
    return signed, body


def _fresh(signed, body, assignment, lower, upper):
    need(utc(lower) and utc(upper) and lower <= upper <= lower + 2)
    need(assignment.cut_role.not_before <= lower and upper < assignment.cut_role.expires_at)
    need(body[8] <= lower and upper - body[8] <= 5)
    need(signed[4] <= upper < signed[5])


def verify_cut(wire, assignment, lower, upper, *, retained=None, consistency=()):
    signed, body = _cut(wire, assignment)
    _fresh(signed, body, assignment, lower, upper)
    old_size, old_root = assignment.initial_size, assignment.initial_root
    if retained is not None:
        _, old = _cut(retained, assignment)
        need(body[7] >= old[7])
        if body[7] == old[7]:
            need(wire == retained)  # Exact signed representation is immutable.
        need(body[8] >= old[8])
        old_size, old_root = old[9], old[10]
    need(verify_consistency(old_size, body[9], old_root, body[10], consistency))
    return VerifiedSourceCut(wire, enc(body), assignment.domain, body[6], body[7],
                             body[8], body[9], body[10], tuple(tuple(x) for x in body[14]))


def verify_acceptance(wire, assignment, cut_wire, inclusion, lower, upper):
    signed, body = _cut(cut_wire, assignment)
    _fresh(signed, body, assignment, lower, upper)
    payload, receipt = _signed(wire, assignment.acceptance_role)
    exact(receipt, 11)
    need(receipt[0] == "NBSR-Connector-Source-Acceptance-review1" and type(receipt[1]) is int and receipt[1] == 1)
    _binding(receipt, assignment)
    need(uint(receipt[7]) and 1 <= receipt[7] <= body[9])
    _ref(receipt[8], assignment)
    need(utc(receipt[9]) and utc(receipt[10]) and receipt[9] <= body[8])
    need(assignment.acceptance_role.not_before <= receipt[9] < assignment.acceptance_role.expires_at)
    need(verify_inclusion(leaf_hash(payload), receipt[7] - 1, body[9], inclusion, body[10]))
    return payload


def verify_cut_set(assignments, wires, retained, paths, lower, upper):
    """Complete assigned domain set with exact dependency joins; no network fetch."""
    need(all(type(x) is dict for x in (assignments, wires, retained, paths)))
    need(0 < len(assignments) <= 16 and set(assignments) == set(wires) == set(retained) == set(paths))
    need(all(type(a) is SuppliedSourceAssignment for a in assignments.values()))
    need(len({(a.cid, a.scope_digest) for a in assignments.values()}) == 1)
    # Bound this whole proof subset; the enclosing publisher/status verifier must
    # additionally charge its other fields to the same W6 response budget.
    enc([list(wires.values()), list(paths.values())])
    cuts = {}
    for domain, assignment in assignments.items():
        need(type(assignment) is SuppliedSourceAssignment and domain == assignment.domain)
        cuts[domain] = verify_cut(wires[domain], assignment, lower, upper,
                                  retained=retained[domain], consistency=paths[domain])
    for cut in cuts.values():
        for domain, epoch, revision in cut.dependencies:
            need(domain in cuts and (cuts[domain].epoch, cuts[domain].revision) == (epoch, revision))
    return cuts


def authenticated_head(wire, assignment):
    """Retained signature/binding check; not a fresh-currentness decision."""
    _, body = _cut(wire, assignment)
    return (body[6], body[9], body[10])
