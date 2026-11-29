"""R1 paired-wire evidence, not a complete governing verifier or permit.

Commissioning, retained inputs and the negative latch are supplied explicitly.
Original governing artifacts still require their existing profile verifiers;
transport deadlines and final owner/publication revalidation remain external.
"""
from dataclasses import dataclass
import hashlib
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from nbsr.protocol.cose import verify_sign1
from nbsr.protocol.registry import ErrorCode
from nbsr.protocol.fields import require_text_id
from scripts.connector_anchor_local import binary, uint, utc, exact, need, enc, dec
from scripts.connector_source_authority import SuppliedSourceAssignment, authenticated_head, verify_cut_set
from scripts.connector_status_history import SuppliedStatusTrust, RetainedStatus, commitment, retained_effects


@dataclass(frozen=True)
class SuppliedPairTrust:
    context: bytes
    cid: bytes
    scope: bytes
    grant: bytes
    sources: tuple
    status_source_domain: bytes
    status: SuppliedStatusTrust
    profile: str


@dataclass(frozen=True)
class PairedWireEvidence:
    state_bytes: bytes
    state_digest: bytes
    cut_wires: tuple
    expires_at: int  # Upper cap only; inner governing validity may shorten it.


def digest(value):
    return hashlib.sha256(enc(value)).digest()


def _scope(value):
    exact(value,5)
    need(all(binary(value[k]) for k in (0,1,3)))
    require_text_id(value[2])
    need(type(value[4]) is str and 1 <= len(value[4].encode()) <= 64)


def _refs(values):
    need(type(values) is list and len(values) <= 64)
    refs = []
    for ref in values:
        need(type(ref) is list and len(ref) == 3 and type(ref[0]) is str and 1 <= len(ref[0].encode()) <= 64)
        need(uint(ref[1]) and binary(ref[2]))
        refs.append(enc(ref))
    need(refs == sorted(set(refs)))
    return refs


def _signed(wire, kid, key):
    return dec(verify_sign1(wire,{kid:key},ErrorCode.NBSR_E_RECORD_UNTRUSTED).payload)


def _fresh(issued, expiry, covered, lower, upper, not_before):
    need(utc(issued) and utc(expiry) and utc(covered))
    need(covered <= lower and upper-covered <= 5 and not_before <= issued)
    need(covered <= issued <= upper < expiry <= min(issued+30,covered+30))


def verify_pair(request_wire, response_wire, trust, retained_cuts, retained_status,
                retained_digest, lower, upper, *, status_unavailable, retained_state=None):
    need(type(trust) is SuppliedPairTrust and trust.profile == "connector-currentness-wrapper-review1")
    need(binary(trust.context) and binary(trust.cid) and binary(retained_digest))
    need(type(trust.scope) is bytes and type(trust.grant) is bytes)
    scope, grant = dec(trust.scope), dec(trust.grant)
    _scope(scope)
    exact(grant,10)
    need(grant[0] == "NBSR-Connector-Publisher-Grant-draft1" and type(grant[1]) is int and grant[1] == 1)
    need(type(grant[2]) is bytes and 1 <= len(grant[2]) <= 64 and binary(grant[3]) and grant[4] == scope)
    need(type(grant[5]) is list and 1 <= len(grant[5]) <= 16 and all(binary(x) for x in grant[5]))
    need(grant[5] == sorted(set(grant[5])) and utc(grant[6]) and utc(grant[7]) and 0 < grant[7]-grant[6] <= 86400)
    need(uint(grant[8]) and grant[8] > 0)
    need(type(trust.status) is SuppliedStatusTrust and trust.status.context == trust.context)
    need(trust.status.grant == digest(grant) and trust.status.kid == grant[9])
    need(grant[3] != trust.status.key.public_bytes_raw())
    need(binary(trust.status_source_domain))
    need(type(trust.sources) is tuple and 1 <= len(trust.sources) <= 16)
    need(all(type(a) is SuppliedSourceAssignment for a in trust.sources))
    sources = {a.domain:a for a in trust.sources}
    need(len(sources) == len(trust.sources) and sorted(sources) == grant[5] and trust.status_source_domain in sources)
    need(all(a.cid == trust.cid and a.scope_digest == digest(scope) for a in trust.sources))
    need(type(retained_cuts) is dict and set(retained_cuts) == set(sources))
    need(type(retained_status) is RetainedStatus and type(status_unavailable) is bool and not status_unavailable)
    need(utc(lower) and utc(upper) and lower <= upper <= lower+2)
    need(grant[6] <= lower and upper < grant[7] and trust.status.not_before <= lower and upper < trust.status.expires_at)
    need(type(request_wire) is bytes and len(request_wire) <= 4096)
    request = dec(request_wire)
    exact(request,7)
    need(request[0] == "NBSR-Connector-Currentness-Request-review1" and type(request[1]) is int and request[1] == 1)
    need(request[2] == trust.context and request[3] == scope and binary(request[4]) and request[5] == retained_digest)
    heads = []
    for domain in sorted(sources):
        assignment = sources[domain]
        old = retained_cuts[domain]
        head = (assignment.epoch,assignment.initial_size,assignment.initial_root) if old is None else authenticated_head(old,assignment)
        heads.append([domain,*head])
    need(type(request[6]) is list and len(request[6]) == len(heads))
    for head in request[6]:
        need(type(head) is list and len(head) == 4 and binary(head[0]) and uint(head[1]) and head[1] > 0 and uint(head[2]) and binary(head[3]))
    need(request[6] == heads)
    need(type(response_wire) is bytes and len(response_wire) <= 65536)
    pair = dec(response_wire)
    need(type(pair) is list and len(pair) == 2 and all(type(x) is bytes for x in pair))
    publisher = _signed(pair[0],grant[2],Ed25519PublicKey.from_public_bytes(grant[3]))
    status = _signed(pair[1],trust.status.kid,trust.status.key)
    exact(publisher,11)
    exact(status,14)
    need(publisher[0] == "NBSR-Connector-Currentness-Response-review1" and status[0] == "NBSR-Connector-Publisher-Status-review1")
    for value in (publisher,status):
        need(type(value[1]) is int and value[1] == 1 and value[2] == trust.context)
        need(value[3] == hashlib.sha256(request_wire).digest() and value[4] == request[4] and value[5] == digest(grant))
    state = publisher[6]
    exact(state,6)
    need(state[0] == scope)
    state_digest = digest(["NBSR-Connector-Currentness-State-draft1",1,trust.context,state])
    need(publisher[7] == state_digest and status[6] == state_digest)
    need(type(state[1]) is list and len(state[1]) <= 64)
    artifacts, order = {}, []
    for artifact in state[1]:
        exact(artifact,2)
        ref = _refs([artifact[0]])[0]
        need(type(artifact[1]) is bytes and ref not in artifacts)
        artifacts[ref] = artifact[1]
        order.append(ref)
    need(order == sorted(order))
    for k in (3,4,5):
        need(set(_refs(state[k])) <= set(artifacts))
    need(type(state[2]) is list and len(state[2]) == len(sources))
    cut_wires, coverage_order = {}, []
    for coverage in state[2]:
        exact(coverage,7)
        domain = coverage[0]
        need(binary(domain) and domain in sources and domain not in cut_wires)
        need(binary(coverage[1]) and uint(coverage[2]) and uint(coverage[3]) and binary(coverage[4]) and utc(coverage[5]))
        refs = _refs(coverage[6])
        need(set(refs) <= set(artifacts))
        cut_refs = [r for r in refs if dec(r)[:2] == ["connector-authority-contract-review1",1]]
        need(len(cut_refs) == 1)
        cut_wires[domain] = artifacts[cut_refs[0]]
        coverage_order.append(domain)
    need(coverage_order == sorted(sources))
    proofs = publisher[10]
    need(type(proofs) is list and len(proofs) == len(heads))
    need(status[13] == digest(["NBSR-Connector-Consistency-Proofs-review1",1,proofs]))
    paths = {}
    for proof, head in zip(proofs,heads,strict=True):
        need(type(proof) is list and len(proof) == 7)
        need(binary(proof[0]) and uint(proof[1]) and uint(proof[2]) and binary(proof[3]) and uint(proof[4]) and binary(proof[5]))
        need(proof[:4] == head and type(proof[6]) is list)
        paths[proof[0]] = proof[6]
    cuts = verify_cut_set(sources,cut_wires,retained_cuts,paths,lower,upper)
    expiries = [publisher[9],status[11],grant[7],trust.status.expires_at]
    for coverage, proof in zip(state[2],proofs,strict=True):
        domain = coverage[0]
        cut = cuts[domain]
        body = dec(cut.body_bytes)
        for k in (11,12,13):
            need(set(_refs(body[k])) <= set(artifacts))
        need(set(_refs(body[12])) <= set(_refs(state[3])))
        need(set(_refs(body[13])) <= set(_refs(state[4])))
        # The source verifier authenticated this exact COSE payload above.
        signed_cut = dec(cut.wire[1:])[2]
        cut_ref = enc(["connector-authority-contract-review1",1,hashlib.sha256(signed_cut).digest()])
        need(cut_ref in _refs(coverage[6]))
        need([coverage[k] for k in range(6)] == [domain,sources[domain].source,cut.epoch,cut.revision,digest(body),cut.covered_through])
        need(proof[4:6] == [cut.log_size,cut.log_root])
        expiries.extend([dec(signed_cut)[5],sources[domain].cut_role.expires_at,cut.covered_through+30])
    row = dec(retained_status.row)
    need(uint(status[7]) and status[7] > 0 and status[7] == row[0] and status[8] == commitment(row,trust.status))
    need(utc(status[9]) and status[9] == row[1] == cuts[trust.status_source_domain].covered_through and status[12] == "authorized")
    for ref,effective in retained_effects(retained_status,trust.status):
        need(upper < effective)
        need(ref in _refs(state[4]) and artifacts[ref] == dict(retained_status.artifacts)[ref])
        expiries.append(effective)
    minimum_cut = min(c.covered_through for c in cuts.values())
    _fresh(publisher[8],publisher[9],minimum_cut,lower,upper,grant[6])
    need(publisher[8] >= max(c.covered_through for c in cuts.values()))
    _fresh(status[10],status[11],status[9],lower,upper,trust.status.not_before)
    if all(retained_cuts[d] == cut_wires[d] for d in sources):
        need(type(retained_state) is bytes and retained_state == enc(state))
    return PairedWireEvidence(enc(state),state_digest,tuple(sorted(cut_wires.items())),min(expiries))
