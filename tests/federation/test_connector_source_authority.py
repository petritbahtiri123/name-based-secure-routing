"""Real signatures and Merkle checks under supplied source commissioning."""
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from nbsr.protocol.cbor import encode_deterministic as enc
from nbsr.protocol.cose import sign1
from nbsr.federation.transparency import EMPTY_TREE_ROOT, leaf_hash


@pytest.fixture
def source_case():
    from scripts.connector_source_authority import SourceRole, SuppliedSourceAssignment
    cut_key = Ed25519PrivateKey.from_private_bytes(bytes([1])*32)
    receipt_key = Ed25519PrivateKey.from_private_bytes(bytes([2])*32)
    assignment = SuppliedSourceAssignment(
        b"I"*32, b"S"*32, b"D"*32, b"A"*32, 1,
        SourceRole("source-cut", b"cut", cut_key.public_key(), 90, 200),
        SourceRole("source-acceptance", b"receipt", receipt_key.public_key(), 90, 200),
        frozenset({("fixture-governance", 2)}), 0, EMPTY_TREE_ROOT)
    ref = ["fixture-governance", 2, b"R"*32]
    receipt = {0:"NBSR-Connector-Source-Acceptance-review1", 1:1,
               2:assignment.cid, 3:assignment.scope_digest, 4:assignment.domain,
               5:assignment.source, 6:1, 7:1, 8:ref, 9:100, 10:110}
    body = {0:"NBSR-Connector-Source-Cut-Body-review1", 1:1,
            2:assignment.cid, 3:assignment.scope_digest, 4:assignment.domain,
            5:assignment.source, 6:1, 7:1, 8:100, 9:1,
            10:leaf_hash(enc(receipt)), 11:[], 12:[], 13:[ref], 14:[]}
    def cut(changes=None, issued=101, expiry=125):
        import hashlib
        candidate = body | (changes or {})
        payload = {0:"NBSR-Connector-Source-Cut-review1", 1:1,
                   2:candidate, 3:hashlib.sha256(enc(candidate)).digest(), 4:issued, 5:expiry}
        return sign1(enc(payload), b"cut", cut_key)
    return assignment, cut, body, receipt, receipt_key


def test_signed_source_cut_and_exact_receipt_leaf(source_case):
    from scripts.connector_source_authority import verify_cut, verify_acceptance
    assignment, cut, _, receipt, key = source_case
    verified = verify_cut(cut(), assignment, 101, 102)
    raw = sign1(enc(receipt), b"receipt", key)
    assert verify_acceptance(raw, assignment, verified.wire, [], 101, 102) == enc(receipt)


@pytest.mark.parametrize("changes", [
    {1:True}, {2:b"X"*32}, {3:b"X"*32}, {4:b"X"*32}, {5:b"X"*32},
    {6:2}, {7:0}, {7:True}, {8:103}, {9:True}, {10:b"short"},
    {11:[["unknown", 2, b"R"*32]]}, {12:[["fixture-governance", True, b"R"*32]]},
    {14:[[b"D"*32, 1, 1]]}, {14:[[b"X"*32, 0, 1]]}, {15:None},
    {9:0, 10:EMPTY_TREE_ROOT},
])
def test_signed_malformed_or_wrong_assignment_cut_rejects(source_case, changes):
    from scripts.connector_source_authority import verify_cut
    assignment, cut, *_ = source_case
    with pytest.raises(ValueError):
        verify_cut(cut(changes), assignment, 101, 102)


def test_cut_time_boundaries_and_same_cut_immutability(source_case):
    from scripts.connector_source_authority import verify_cut
    assignment, cut, *_ = source_case
    original = cut()
    verify_cut(original, assignment, 103, 105, retained=original)
    for lower, upper in [(104,106), (True,102), (100,103), (103,102)]:
        with pytest.raises(ValueError):
            verify_cut(original, assignment, lower, upper)
    for wire in [cut(issued=102), cut(expiry=126), cut({7:2}, expiry=131), cut(expiry=102)]:
        with pytest.raises(ValueError):
            verify_cut(wire, assignment, 101, 102, retained=original)


def test_append_consistency_and_revision_floor(source_case):
    from scripts.connector_source_authority import verify_cut
    from nbsr.federation.transparency import node_hash
    assignment, cut, body, *_ = source_case
    old = cut()
    second_leaf = leaf_hash(b"existing-public-test-second-leaf")
    newer = cut({7:2, 9:2, 10:node_hash(body[10], second_leaf)})
    assert verify_cut(newer, assignment, 101, 102, retained=old, consistency=[second_leaf]).log_size == 2
    for path in ([], [b"X"*32], [second_leaf, second_leaf]):
        with pytest.raises(ValueError):
            verify_cut(newer, assignment, 101, 102, retained=old, consistency=path)
    with pytest.raises(ValueError):
        verify_cut(old, assignment, 101, 102, retained=newer)
    with pytest.raises(ValueError):
        verify_cut(cut({7:2, 10:b"X"*32}), assignment, 101, 102, retained=old)


def test_receipt_binding_signature_and_exact_leaf(source_case):
    from scripts.connector_source_authority import verify_acceptance
    from nbsr.protocol.errors import ProtocolViolation
    assignment, cut, _, receipt, key = source_case
    for changes in ({6:2}, {7:0}, {7:2}, {8:["fixture-governance",2,b"X"*32]},
                    {9:101}, {10:111}, {11:None}):
        with pytest.raises(ValueError):
            verify_acceptance(sign1(enc(receipt | changes), b"receipt", key), assignment, cut(), [], 101, 102)
    raw = sign1(enc(receipt), b"receipt", key)
    with pytest.raises(ValueError):
        verify_acceptance(raw, assignment, cut(), [b"X"*32], 101, 102)
    with pytest.raises(ProtocolViolation):
        verify_acceptance(sign1(enc(receipt), b"cut", key), assignment, cut(), [], 101, 102)


def test_roles_cannot_share_key_or_swap_purpose(source_case):
    from dataclasses import replace
    assignment, *_ = source_case
    with pytest.raises(ValueError):
        replace(assignment, acceptance_role=replace(assignment.acceptance_role, key=assignment.cut_role.key))
    with pytest.raises(ValueError):
        replace(assignment, cut_role=assignment.acceptance_role)


def test_complete_domain_set_and_dependency_join(source_case):
    from scripts.connector_source_authority import verify_cut_set
    assignment, cut, *_ = source_case
    domain = assignment.domain
    assignments = {domain:assignment}
    assert set(verify_cut_set(assignments, {domain:cut()}, {domain:None}, {domain:[]}, 101, 102)) == {domain}
    with pytest.raises(ValueError):
        verify_cut_set(assignments, {}, {domain:None}, {domain:[]}, 101, 102)
    with pytest.raises(ValueError):
        verify_cut_set(assignments, {domain:cut({14:[[b"X"*32,1,1]]})}, {domain:None}, {domain:[]}, 101, 102)


@pytest.mark.parametrize("same_scope", [True, False])
def test_join_cannot_combine_different_commissioning_scopes(source_case, same_scope):
    from dataclasses import replace
    from scripts.connector_source_authority import verify_cut_set
    assignment, cut, *_ = source_case
    other = replace(assignment, domain=b"X"*32,
                    scope_digest=assignment.scope_digest if same_scope else b"Y"*32)
    assignments = {assignment.domain:assignment, other.domain:other}
    wires = {assignment.domain:cut({14:[[other.domain,1,1]]}),
             other.domain:cut({3:other.scope_digest, 4:other.domain})}
    heads = {domain:None for domain in assignments}
    paths = {domain:[] for domain in assignments}
    if same_scope:
        assert len(verify_cut_set(assignments, wires, heads, paths, 101, 102)) == 2
    else:
        with pytest.raises(ValueError):
            verify_cut_set(assignments, wires, heads, paths, 101, 102)


def test_signed_empty_log_requires_explicit_empty_state(source_case):
    from scripts.connector_source_authority import verify_cut
    assignment, cut, *_ = source_case
    empty = {9:0, 10:EMPTY_TREE_ROOT, 11:[], 12:[], 13:[]}
    assert verify_cut(cut(empty), assignment, 101, 102).log_size == 0
    with pytest.raises(ValueError):
        verify_cut(cut(empty | {10:b"X"*32}), assignment, 101, 102)


def test_cut_signature_cannot_select_its_own_key(source_case):
    from dataclasses import replace
    from scripts.connector_source_authority import verify_cut
    from nbsr.protocol.errors import ProtocolViolation
    assignment, cut, *_ = source_case
    wrong = Ed25519PrivateKey.from_private_bytes(bytes([3])*32)
    substituted = replace(assignment, cut_role=replace(assignment.cut_role, key=wrong.public_key()))
    with pytest.raises(ProtocolViolation):
        verify_cut(cut(), substituted, 101, 102)
    wire = cut()
    tampered = wire[:-1] + bytes([wire[-1] ^ 1])
    with pytest.raises(ProtocolViolation):
        verify_cut(tampered, assignment, 101, 102)


def test_same_scope_source_b_acceptance_key_cannot_authorize_source_a(source_case):
    from dataclasses import replace
    from nbsr.protocol.cose import verify_sign1
    from nbsr.protocol.registry import ErrorCode
    from nbsr.protocol.errors import ProtocolViolation
    from scripts.connector_source_authority import SourceRole,verify_acceptance
    assignment,cut,_,receipt,_ = source_case
    key_b = Ed25519PrivateKey.from_private_bytes(bytes([3])*32)
    source_b = replace(assignment,domain=b"E"*32,source=b"B"*32,
                       acceptance_role=SourceRole("source-acceptance",b"receipt-b",key_b.public_key(),90,200))
    receipt_b = receipt | {4:source_b.domain,5:source_b.source}
    raw = sign1(enc(receipt_b),b"receipt-b",key_b)
    assert verify_sign1(raw,{b"receipt-b":key_b.public_key()},ErrorCode.NBSR_E_RECORD_UNTRUSTED).payload == enc(receipt_b)
    cut_b = cut({4:source_b.domain,5:source_b.source,10:leaf_hash(enc(receipt_b))})
    assert verify_acceptance(raw,source_b,cut_b,[],101,102) == enc(receipt_b)
    with pytest.raises(ProtocolViolation):
        verify_acceptance(raw,assignment,cut(),[],101,102)
    with pytest.raises(ValueError):
        verify_acceptance(raw,source_b,cut(),[],101,102)


def test_individually_valid_cuts_with_wrong_dependency_revision_reject(source_case):
    from dataclasses import replace
    from scripts.connector_source_authority import verify_cut,verify_cut_set
    assignment,cut,*_ = source_case
    other = replace(assignment,domain=b"E"*32,source=b"B"*32)
    a = cut({14:[[other.domain,1,2]]})
    b = cut({4:other.domain,5:other.source})
    verify_cut(a,assignment,101,102)
    verify_cut(b,other,101,102)
    with pytest.raises(ValueError):
        verify_cut_set({assignment.domain:assignment,other.domain:other},
                       {assignment.domain:a,other.domain:b},
                       {assignment.domain:None,other.domain:None},
                       {assignment.domain:[],other.domain:[]},101,102)


@pytest.fixture
def six_domain_roles(source_case):
    """Six logical domains; source roles are not original issuer governance."""
    from dataclasses import replace
    import hashlib
    from scripts.connector_source_authority import SourceRole
    assignment, _, body, receipt, _ = source_case
    rows = []
    for i in range(6):
        domain = bytes([65 + i]) * 32
        # Public deterministic test seeds only, never deployment credentials.
        keys = [Ed25519PrivateKey.from_private_bytes(bytes([2 * i + j + 1]) * 32)
                for j in range(2)]
        roles = [SourceRole(purpose, f"C{i + 1}-{purpose}".encode(), key.public_key(), 90, 200)
                 for purpose, key in zip(("source-cut", "source-acceptance"), keys)]
        assigned = replace(assignment, domain=domain, source=bytes([97 + i]) * 32,
                           cut_role=roles[0], acceptance_role=roles[1])
        accepted = receipt | {4:domain, 5:assigned.source}
        cut_body = body | {4:domain, 5:assigned.source, 10:leaf_hash(enc(accepted))}
        payload = {0:"NBSR-Connector-Source-Cut-review1", 1:1, 2:cut_body,
                   3:hashlib.sha256(enc(cut_body)).digest(), 4:101, 5:125}
        wire = sign1(enc(payload), roles[0].kid, keys[0])
        rows.append((assigned, payload, accepted, keys, wire))
    return rows


def test_six_domain_source_roles_complete_view(six_domain_roles):
    from scripts.connector_source_authority import verify_cut_set, verify_acceptance
    assignments = {a.domain:a for a, *_ in six_domain_roles}
    wires = {a.domain:wire for a, _, _, _, wire in six_domain_roles}
    retained = dict.fromkeys(assignments)
    paths = {d:[] for d in assignments}
    assert set(verify_cut_set(assignments, wires, retained, paths, 101, 102)) == set(assignments)
    for assigned, _, accepted, keys, wire in six_domain_roles:
        signed = sign1(enc(accepted), assigned.acceptance_role.kid, keys[1])
        assert verify_acceptance(signed, assigned, wire, [], 101, 102) == enc(accepted)
        incomplete = wires.copy()
        del incomplete[assigned.domain]
        with pytest.raises(ValueError):
            verify_cut_set(assignments, incomplete, retained, paths, 101, 102)


@pytest.mark.parametrize("target", range(6), ids=[f"C{i}" for i in range(1, 7)])
@pytest.mark.parametrize("purpose", ["source-cut", "source-acceptance"])
def test_six_domain_role_cannot_impersonate_other_role(six_domain_roles, target, purpose):
    from scripts.connector_source_authority import verify_cut, verify_acceptance
    from nbsr.protocol.errors import ProtocolViolation
    assigned, payload, accepted, _, wire = six_domain_roles[target]
    index = 0 if purpose == "source-cut" else 1
    role = assigned.cut_role if index == 0 else assigned.acceptance_role
    for source, (_, _, _, keys, _) in enumerate(six_domain_roles):
        for key_index, key in enumerate(keys):
            if (source, key_index) == (target, index):
                continue
            # Even claiming the expected kid cannot grant the wrong key its role.
            forged = sign1(enc(payload if index == 0 else accepted), role.kid, key)
            with pytest.raises(ProtocolViolation):
                if index == 0:
                    verify_cut(forged, assigned, 101, 102)
                else:
                    verify_acceptance(forged, assigned, wire, [], 101, 102)
