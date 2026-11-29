"""Signed six-source/registration composition with the existing offline coordinator."""
from dataclasses import replace
from hashlib import sha256

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from nbsr.connector_registration_authority_offline import OfflineRegistrationAuthority, PROFILE
from nbsr.federation.transparency import EMPTY_TREE_ROOT, merkle_root
from nbsr.protocol.cose import sign1
from scripts.connector_anchor_local import dec, enc
from scripts.connector_currentness_pair import digest
from scripts.connector_registration_composition import verify_genesis_candidate
from scripts.connector_status_history import RetainedStatus, commitment
from tests.federation.test_connector_currentness_pair import paired_case
from tests.test_connector_registration_authority_offline import fixture


def composed_fixture(*, provisioning_context=b"C"*32, fixture_now=1000, r2_sources=False, **governing_changes):
    kwargs, registration, context = fixture(fixture_now=fixture_now, **governing_changes)
    base_trust, _, pair, base_cut, _ = paired_case.__wrapped__()
    base_trust = replace(base_trust, context=provisioning_context,
                         status=replace(base_trust.status, context=provisioning_context))
    body = dec(registration)
    scope = {0:body[4],1:body[3],2:body[6],3:body[8],4:PROFILE}
    records = (context["key_authorization"], *context["chain"])
    gov = sorted([{0:[PROFILE,dec(r.expected_payload)[1],sha256(r.expected_payload).digest()],1:r.message}
                  for r in records],key=lambda a:enc(a[0]))
    gov_refs = [a[0] for a in gov]
    domains = tuple(bytes([65+i])*32 for i in range(6))
    grant = dec(base_trust.grant) | {4:scope,5:list(domains),6:fixture_now-100,7:fixture_now+1000}
    status = replace(base_trust.status, grant=digest(grant), not_before=fixture_now-100, expires_at=fixture_now+1000)
    sources, artifacts, coverage, proofs = [], list(gov), [], []
    base = dec(dec(base_cut[1:])[2])
    for i, domain in enumerate(domains):
        key = Ed25519PrivateKey.from_private_bytes(bytes([3+2*i])*32)
        receipt_key = Ed25519PrivateKey.from_private_bytes(bytes([4+2*i])*32)
        a = replace(base_trust.sources[0], domain=domain, source=bytes([97+i])*32,
                    scope_digest=digest(scope),
                    cut_role=replace(base_trust.sources[0].cut_role,kid=f"C{i+1}-cut".encode(),
                                     key=key.public_key(),not_before=fixture_now-100,expires_at=fixture_now+1000),
                    acceptance_role=replace(base_trust.sources[0].acceptance_role,kid=f"C{i+1}-accept".encode(),
                                            key=receipt_key.public_key(),not_before=fixture_now-100,expires_at=fixture_now+1000),
                    record_allowlist=frozenset((PROFILE,ref[1]) for ref in gov_refs) |
                        (frozenset({("nbsr-federation-revocation-inclusion-dev-v2",13)}) if r2_sources and i in (2,3,4) else frozenset()))
        # C2's source asserts coverage of the actual signed registration ancestry.
        refs = gov_refs if i == 1 else []
        leaves = [enc({0:"NBSR-Connector-Source-Acceptance-review1",1:1,2:a.cid,3:a.scope_digest,
                       4:domain,5:a.source,6:1,7:j+1,8:ref,9:fixture_now-1,10:fixture_now-1}) for j,ref in enumerate(refs)]
        cut_body = base[2] | {3:digest(scope),4:domain,5:a.source,8:fixture_now-1,9:len(leaves),
                              10:merkle_root(leaves),11:refs}
        cut = base | {2:cut_body,3:digest(cut_body),4:fixture_now-1,5:fixture_now+24}
        wire = sign1(enc(cut),a.cut_role.kid,key)
        ref = ["connector-authority-contract-review1",1,digest(cut)]
        artifacts.append({0:ref,1:wire})
        coverage.append({0:domain,1:a.source,2:1,3:1,4:digest(cut_body),5:fixture_now-1,6:sorted([ref,*refs],key=enc)})
        proofs.append([domain,1,0,EMPTY_TREE_ROOT,len(leaves),cut_body[10],[]])
        sources.append(a)
    trust = replace(base_trust,scope=enc(scope),grant=enc(grant),sources=tuple(sources),
                    status_source_domain=domains[-1],status=status)
    state = {0:scope,1:sorted(artifacts,key=lambda a:enc(a[0])),2:coverage,3:[],4:[],5:gov_refs}
    row = [1,fixture_now-1,[],[]]
    retained = RetainedStatus(enc(row),())
    original_request, original_response = pair()

    def currentness(*, change_state=None, status_changes=None):
        candidate = state if change_state is None else change_state
        query = dec(original_request) | {2:trust.context,3:scope,6:[[d,1,0,EMPTY_TREE_ROOT] for d in domains]}
        request = enc(query)
        old = dec(original_response)
        pub = dec(dec(old[0][1:])[2]) | {2:trust.context,3:sha256(request).digest(),5:digest(grant),6:candidate,
            7:digest(["NBSR-Connector-Currentness-State-draft1",1,trust.context,candidate]),8:fixture_now,9:fixture_now+24,10:proofs}
        stat = dec(dec(old[1][1:])[2]) | {2:trust.context,3:sha256(request).digest(),5:digest(grant),6:pub[7],
            8:commitment(row,status),9:fixture_now-1,10:fixture_now,11:fixture_now+24,
            13:digest(["NBSR-Connector-Consistency-Proofs-review1",1,proofs])}
        stat.update(status_changes or {})
        keys = [Ed25519PrivateKey.from_private_bytes(bytes([i])*32) for i in (1,2)]
        return request,enc([sign1(enc(pub),b"publisher",keys[0]),sign1(enc(stat),b"status",keys[1])])

    request,response = currentness()
    inputs = dict(request=request,response=response,trust=trust,required_domains=domains,
                  retained_cuts=dict.fromkeys(domains),retained_status=retained,retained_digest=b"R"*32,
                  lower=fixture_now,upper=fixture_now+1,status_unavailable=False)
    return kwargs,registration,context,inputs,currentness,state


def test_all_six_sources_join_exact_signed_ancestry():
    kwargs,raw,ctx,inputs,_,_ = composed_fixture()
    pair,receipt = verify_genesis_candidate(OfflineRegistrationAuthority(**kwargs),raw,ctx,**inputs)
    assert len(pair.cut_wires) == 6 and receipt.request_digest == sha256(raw).digest()
    assert min(pair.expires_at,receipt.admission_ceiling) == 1024


@pytest.mark.parametrize("change", ["missing-domain","wrong-scope","wrong-artifact","missing-governance","wrong-status"])
def test_valid_publisher_signatures_cannot_override_governing_join(change):
    from copy import deepcopy
    kwargs,raw,ctx,inputs,produce,state = composed_fixture()
    state = deepcopy(state)
    if change == "missing-domain":
        state[2].pop()
    elif change == "wrong-scope":
        state[0][2] = "another-gateway"
    elif change == "wrong-artifact":
        next(a for a in state[1] if a[0][0] == PROFILE)[1] = b"altered"
    elif change == "missing-governance":
        state[5].pop()
    request,response = produce(change_state=state,status_changes={12:"denied"} if change == "wrong-status" else None)
    with pytest.raises(ValueError):
        verify_genesis_candidate(OfflineRegistrationAuthority(**kwargs),raw,ctx,
                                 **(inputs | {"request":request,"response":response}))


@pytest.mark.parametrize("governing_changes", [{"kar":{35:11}}, {"kar":{7:999}}])
def test_six_valid_source_signatures_cannot_override_invalid_governing_key(governing_changes):
    from nbsr.federation.fields import FederationValidationError
    kwargs,raw,ctx,inputs,_,_ = composed_fixture(**governing_changes)
    with pytest.raises(FederationValidationError):
        verify_genesis_candidate(OfflineRegistrationAuthority(**kwargs),raw,ctx,**inputs)


@pytest.mark.parametrize("interruption", [None,"denial","revision","time","cleanup-failure"])
def test_composed_candidate_rechecks_at_registration_commit_and_cleans_up(interruption):
    kwargs,raw,ctx,inputs,_,_ = composed_fixture()
    run_registration(kwargs,raw,ctx,inputs,interruption)


def run_registration(kwargs,raw,ctx,inputs,interruption,gate=lambda: None):
    from nbsr import connector_registration_offline as api
    authority = OfflineRegistrationAuthority(**kwargs)
    now,revision,receipts = [1000],[1],[]
    class Transport:
        session = ctx["session"]
        closed = False
        fail_close = False
        def export(self,label,context):
            return sha256(b"public fixture exporter"+label+context).digest()
        def close(self):
            if self.fail_close:
                raise OSError("injected close failure")
            self.closed = True
    transport = Transport()
    def verify(request,current,t):
        assert current is transport and request == raw
        gate()
        pair,receipt = verify_genesis_candidate(authority,request,ctx | {"now":t,"revision":revision[0]},
            **(inputs | {"lower":t,"upper":t+1}),previous_receipt=receipts[0] if receipts else None)
        if not receipts:
            receipts.append(receipt)
        return api.OfflineDecision(receipt.request_digest,current,current.session,
            min(pair.expires_at,receipt.admission_ceiling),"signed-six-source-genesis-fixture",
            tuple(r[1] for r in dec(raw)[10]),receipt.revision)
    coordinator = api.Coordinator([api.ServiceConfig.from_request(dec(raw))],verify,lambda:now[0],
        epoch=b"e"*16,nonce=lambda:b"n"*32,registration_id=lambda:b"r"*16,
        clock_skew_seconds=0,revision_source=lambda:revision[0])
    challenge = coordinator.request(transport,ctx["request_id"],1,raw)
    exported = api.exporter_context(transport.session,ctx["request_id"],raw,challenge)
    proof = enc({0:1,1:sha256(raw).digest(),2:challenge[2],3:transport.export(api.EXPORTER_LABEL,exported)})
    if interruption in ("denial","revision","time"):
        if interruption == "time":
            now[0] = 1006
        else:
            revision[0] = 2
            authority.advance_revision(2,revoked_records=frozenset({dec(raw)[9]}) if interruption == "denial" else frozenset())
        with pytest.raises(ValueError):
            coordinator.prove(transport,ctx["request_id"],2,proof)
        assert coordinator.handle(transport) is None
        coordinator.close_attempt(transport)
    else:
        accepted = coordinator.prove(transport,ctx["request_id"],2,proof)
        assert accepted[6] == 1024 and coordinator.eligible(transport)
        owner = coordinator.handle(transport)
        if interruption == "cleanup-failure":
            transport.fail_close = True
            assert coordinator.close_owner(owner) is False
            assert coordinator.handle(transport) == owner and len(coordinator.owners) == 1
            transport.fail_close = False
        assert coordinator.close_owner(owner) is True
    assert transport.closed and not coordinator.connections and not coordinator.owners


def r2_successor_pair(inputs, state, package, mode):
    """Named fixture: original R2 bytes accepted by the selected C3/C4/C5 source."""
    from copy import deepcopy
    trust = inputs["trust"]
    record = dec(dec(package)[3])
    profile = "nbsr-federation-revocation-inclusion-dev-v2"
    assert dec(package)[2] == profile and record[37] == mode
    ref = [profile,13,sha256(dec(package)[3]).digest()]
    index = {1:2,2:3,3:4}[mode]
    assignment = trust.sources[index]
    assert (profile,13) in assignment.record_allowlist
    candidate = deepcopy(state)
    old_cuts = {}
    for coverage in state[2]:
        cut_ref = next(r for r in coverage[6] if r[:2] == ["connector-authority-contract-review1",1])
        old_cuts[coverage[0]] = next(a[1] for a in state[1] if a[0] == cut_ref)
    old = dec(dec(old_cuts[assignment.domain][1:])[2])
    now = inputs["lower"]
    leaf = enc({0:"NBSR-Connector-Source-Acceptance-review1",1:1,2:assignment.cid,
        3:assignment.scope_digest,4:assignment.domain,5:assignment.source,6:assignment.epoch,
        7:1,8:ref,9:now,10:record[6]})
    assert old[2][9] == 0
    body = old[2] | {7:old[2][7]+1,8:now,9:1,10:merkle_root([leaf]),12:[ref]}
    cut = old | {2:body,3:digest(body),4:now,5:now+24}
    wire = sign1(enc(cut),assignment.cut_role.kid,Ed25519PrivateKey.from_private_bytes(bytes([3+2*index])*32))
    cut_ref = ["connector-authority-contract-review1",1,digest(cut)]
    old_ref = ["connector-authority-contract-review1",1,digest(old)]
    candidate[1] = sorted([a for a in candidate[1] if a[0] != old_ref]+[{0:cut_ref,1:wire},{0:ref,1:package}],key=lambda a:enc(a[0]))
    candidate[2][index] = {0:assignment.domain,1:assignment.source,2:assignment.epoch,
        3:body[7],4:digest(body),5:now,6:sorted([cut_ref,ref],key=enc)}
    candidate[3] = [ref]
    old_digest = digest(["NBSR-Connector-Currentness-State-draft1",1,trust.context,state])
    heads=[]; proofs=[]
    for a in trust.sources:
        prior = dec(dec(old_cuts[a.domain][1:])[2])[2]
        current = body if a.domain == assignment.domain else prior
        heads.append([a.domain,prior[6],prior[9],prior[10]])
        proofs.append([*heads[-1],current[9],current[10],[]])
    query = dec(inputs["request"]) | {4:b"S"*32,5:old_digest,6:heads}
    request = enc(query)
    original = dec(inputs["response"])
    pub = dec(dec(original[0][1:])[2]) | {3:sha256(request).digest(),4:query[4],6:candidate,
        7:digest(["NBSR-Connector-Currentness-State-draft1",1,trust.context,candidate]),10:proofs}
    stat = dec(dec(original[1][1:])[2]) | {3:sha256(request).digest(),4:query[4],6:pub[7],
        13:digest(["NBSR-Connector-Consistency-Proofs-review1",1,proofs])}
    response = enc([sign1(enc(pub),b"publisher",Ed25519PrivateKey.from_private_bytes(bytes([1])*32)),
                    sign1(enc(stat),b"status",Ed25519PrivateKey.from_private_bytes(bytes([2])*32))])
    return request,response,old_cuts,old_digest,candidate
