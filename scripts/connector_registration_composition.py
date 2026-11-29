"""Development-only positive genesis composition; no transport or runtime trust.

Joins the existing signed registration verifier to exact paired currentness.
Revocation delivery/governance and durable publication remain separate gates.
This bounded path rejects negative/event artifacts rather than interpreting them.
"""
from hashlib import sha256

from nbsr.connector_registration_authority_offline import OfflineRegistrationAuthority, PROFILE
from nbsr.connector_registration_offline import decode_body
from scripts.connector_anchor_local import dec, enc, need
from scripts.connector_currentness_pair import digest, verify_pair


def _genesis_records(registration_context):
    records = (registration_context["key_authorization"], *registration_context["chain"])
    expected = {}
    for record in records:
        kind = dec(record.expected_payload)[1]
        ref = enc([PROFILE, kind, sha256(record.expected_payload).digest()])
        need(ref not in expected)
        expected[ref] = record.message
    return expected


def verify_bootstrap_genesis(authority, package, registration, registration_context, *, trust, required_domains):
    """Bind imported genesis bytes to existing signature checks and supplied source trust.

    This verifies the genesis subset, not commissioning/role provenance or a permit.
    Caller must first validate R1 package structure and independent commissioning.
    """
    need(type(authority) is OfflineRegistrationAuthority)
    value = dec(package)
    need(enc(value) == package)
    body = decode_body("REQUEST", registration)
    need(value[5] == {0:body[4], 1:body[3], 2:body[6], 3:body[8], 4:PROFILE})
    need(value[2] == trust.cid and enc(value[5]) == trust.scope and enc(value[9]) == trust.grant)
    need(trust.context == digest(["NBSR-Connector-Provisioning-Context-draft1", 1, package]))
    need(type(required_domains) is tuple and len(required_domains) == 6)
    need(required_domains == tuple(sorted(set(required_domains))))
    need(tuple(a.domain for a in trust.sources) == required_domains)
    need(tuple(row[0] for row in value[7]) == required_domains)
    roles = {digest(row):row for row in value[10]}
    for row, assignment in zip(value[7], trust.sources, strict=True):
        need((row[0], row[1], row[2], row[4], row[7], row[8]) ==
             (assignment.domain, assignment.source, assignment.epoch,
              assignment.scope_digest, assignment.initial_size, assignment.initial_root))
        need(assignment.cid == trust.cid)
        for ref, role in ((row[5], assignment.cut_role), (row[6], assignment.acceptance_role)):
            need(ref in roles)
            actual = roles[ref]
            need((actual[0], actual[1], actual[2], actual[6], actual[7]) ==
                 (role.role, role.kid, role.key.public_bytes_raw(), role.not_before, role.expires_at))
    status = [row for row in value[10] if row[0] == "status" and row[1] == trust.status.kid]
    need(len(status) == 1 and trust.status.context == trust.context and trust.status.grant == digest(value[9]))
    need((status[0][2], status[0][6], status[0][7]) ==
         (trust.status.key.public_bytes_raw(), trust.status.not_before, trust.status.expires_at))
    expected = _genesis_records(registration_context)
    artifacts = {enc(item[0]):item[1] for item in value[8]}
    need(len(artifacts) == len(value[8]) and artifacts == expected)
    # Do not interpret or silently discard signed revocation through the genesis path.
    need(value[11][1] == [] and value[11][2] == [])
    return authority.verify(registration, **registration_context)


def verify_genesis_candidate(authority, registration, registration_context, *,
                             request, response, trust, required_domains, retained_cuts,
                             retained_status, retained_digest, lower, upper,
                             status_unavailable, retained_state=None, previous_receipt=None):
    """Returns evidence, never an OfflineDecision or registration permission."""
    need(type(authority) is OfflineRegistrationAuthority)
    need(type(required_domains) is tuple and len(required_domains) == 6)
    need(required_domains == tuple(sorted(set(required_domains))))
    need(tuple(a.domain for a in trust.sources) == required_domains)
    body = decode_body("REQUEST", registration)
    need(dec(trust.scope) == {0:body[4], 1:body[3], 2:body[6], 3:body[8], 4:PROFILE})
    need(registration_context["now"] == lower)
    pair = verify_pair(request, response, trust, retained_cuts, retained_status,
                       retained_digest, lower, upper, status_unavailable=status_unavailable,
                       retained_state=retained_state)
    state = dec(pair.state_bytes)
    # The current genesis verifier cannot authenticate typed negative/event input.
    # Fail closed here; never use this rejection to discard separately enforced effects.
    need(state[3] == [] and state[4] == [])
    expected = _genesis_records(registration_context)
    artifacts = {enc(item[0]):item[1] for item in state[1]}
    need({enc(ref) for ref in state[5]} == set(expected))
    for ref, wire in expected.items():
        need(artifacts.get(ref) == wire)
    allowed = set(expected)
    for wire in pair.cut_wires:
        # Cut signature and its canonical payload were checked by verify_pair.
        payload = dec(wire[1][1:])[2]
        allowed.add(enc(["connector-authority-contract-review1", 1, sha256(payload).digest()]))
    need(set(artifacts) == allowed)
    if previous_receipt is None:
        receipt = authority.verify(registration, **registration_context)
    else:
        receipt = authority.validate(previous_receipt, registration, **registration_context)
    need(upper < min(pair.expires_at, receipt.admission_ceiling))
    return pair, receipt
