"""Signed R1 wrapper composition, not complete governing authorization."""
import hashlib
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from nbsr.protocol.cbor import encode_deterministic as enc, decode_deterministic as dec
from nbsr.protocol.cose import sign1
from nbsr.federation.transparency import EMPTY_TREE_ROOT
from scripts.connector_source_authority import SourceRole, SuppliedSourceAssignment
from scripts.connector_status_history import SuppliedStatusTrust, RetainedStatus, commitment


def digest(value):
    return hashlib.sha256(enc(value)).digest()


@pytest.fixture
def paired_case():
    from scripts.connector_currentness_pair import SuppliedPairTrust
    keys = [Ed25519PrivateKey.from_private_bytes(bytes([i])*32) for i in range(1,5)]
    scope = {0:b"O"*32,1:b"S"*32,2:"gateway-test",3:b"P"*32,4:"connector-registration-development-v1"}
    domain, context, cid = b"D"*32,b"C"*32,b"I"*32
    grant = {0:"NBSR-Connector-Publisher-Grant-draft1",1:1,2:b"publisher",3:keys[0].public_key().public_bytes_raw(),
             4:scope,5:[domain],6:90,7:200,8:1,9:b"status"}
    source = SuppliedSourceAssignment(cid,digest(scope),domain,b"A"*32,1,
        SourceRole("source-cut",b"cut",keys[2].public_key(),90,200),
        SourceRole("source-acceptance",b"accept",keys[3].public_key(),90,200),
        frozenset({("fixture-governance",2)}),0,EMPTY_TREE_ROOT)
    status = SuppliedStatusTrust(context,digest(grant),1,b"status",keys[1].public_key(),90,200)
    trust = SuppliedPairTrust(context,cid,enc(scope),enc(grant),(source,),domain,status,
                             "connector-currentness-wrapper-review1")
    body = {0:"NBSR-Connector-Source-Cut-Body-review1",1:1,2:cid,3:digest(scope),4:domain,5:source.source,
            6:1,7:1,8:100,9:0,10:EMPTY_TREE_ROOT,11:[],12:[],13:[],14:[]}
    cut = {0:"NBSR-Connector-Source-Cut-review1",1:1,2:body,3:digest(body),4:100,5:125}
    cut_wire = sign1(enc(cut),b"cut",keys[2])
    ref = ["connector-authority-contract-review1",1,digest(cut)]
    state = {0:scope,1:[{0:ref,1:cut_wire}],2:[{0:domain,1:source.source,2:1,3:1,4:digest(body),5:100,6:[ref]}],3:[],4:[],5:[]}
    retained = RetainedStatus(enc([1,100,[],[]]),())

    def pair(challenge=b"Q"*32, publisher_changes=None, status_changes=None, request_changes=None):
        query = {0:"NBSR-Connector-Currentness-Request-review1",1:1,2:context,3:scope,4:challenge,
                 5:b"R"*32,6:[[domain,1,0,EMPTY_TREE_ROOT]]}
        query.update(request_changes or {})
        request = enc(query)
        proofs = [[domain,1,0,EMPTY_TREE_ROOT,0,EMPTY_TREE_ROOT,[]]]
        state_digest = digest(["NBSR-Connector-Currentness-State-draft1",1,context,state])
        pub = {0:"NBSR-Connector-Currentness-Response-review1",1:1,2:context,3:hashlib.sha256(request).digest(),
               4:challenge,5:digest(grant),6:state,7:state_digest,8:101,9:125,10:proofs}
        stat = {0:"NBSR-Connector-Publisher-Status-review1",1:1,2:context,3:hashlib.sha256(request).digest(),
                4:challenge,5:digest(grant),6:state_digest,7:1,8:commitment([1,100,[],[]],status),
                9:100,10:101,11:125,12:"authorized",13:digest(["NBSR-Connector-Consistency-Proofs-review1",1,proofs])}
        pub.update(publisher_changes or {})
        stat.update(status_changes or {})
        return request, enc([sign1(enc(pub),b"publisher",keys[0]),sign1(enc(stat),b"status",keys[1])])
    return trust,retained,pair,cut_wire,state


def test_pair_composes_signed_cut_status_and_consistency(paired_case):
    from scripts.connector_currentness_pair import verify_pair
    trust,retained,pair,_,state = paired_case
    request,response = pair()
    result = verify_pair(request,response,trust,{b"D"*32:None},retained,b"R"*32,101,102,status_unavailable=False)
    assert result.state_bytes == enc(state)
    assert result.expires_at == 125


@pytest.mark.parametrize("which,changes", [
    ("publisher",{0:"NBSR-Connector-Currentness-Response-draft1"}),
    ("status",{0:"NBSR-Connector-Publisher-Status-draft1"}),
    ("publisher",{1:True}),("status",{1:True}),
    ("publisher",{2:b"X"*32}),("status",{3:b"X"*32}),
    ("publisher",{4:b"X"*32}),("status",{5:b"X"*32}),
    ("publisher",{7:b"X"*32}),("status",{6:b"X"*32}),
    ("status",{7:2}),("status",{8:b"X"*32}),("status",{9:101}),
    ("status",{12:"denied"}),("status",{13:b"X"*32}),
    ("publisher",{10:[]}),("publisher",{11:None}),
    ("publisher",{9:102}),("publisher",{9:131}),
])
def test_mixed_or_invalid_signed_wrapper_rejects(paired_case,which,changes):
    from scripts.connector_currentness_pair import verify_pair
    trust,retained,pair,_,_ = paired_case
    args = {which+"_changes":changes}
    request,response = pair(**args)
    with pytest.raises(ValueError):
        verify_pair(request,response,trust,{b"D"*32:None},retained,b"R"*32,101,102,status_unavailable=False)


def test_pair_cannot_mix_responses_or_clear_negative_latch(paired_case):
    from scripts.connector_currentness_pair import verify_pair
    trust,retained,pair,_,_ = paired_case
    request,a = pair()
    _,b = pair(challenge=b"U"*32)
    mixed = enc([dec(a)[0],dec(b)[1]])
    for response,blocked in ((mixed,False),(a,True)):
        with pytest.raises(ValueError):
            verify_pair(request,response,trust,{b"D"*32:None},retained,b"R"*32,101,102,status_unavailable=blocked)


def test_retained_heads_and_same_cut_state_are_independent(paired_case):
    from scripts.connector_currentness_pair import verify_pair
    trust,retained,pair,cut,state = paired_case
    request,response = pair()
    assert verify_pair(request,response,trust,{b"D"*32:cut},retained,b"R"*32,101,102,
                       status_unavailable=False,retained_state=enc(state)).state_bytes == enc(state)
    for old_state in (None,enc({0:"different-state"})):
        with pytest.raises(ValueError):
            verify_pair(request,response,trust,{b"D"*32:cut},retained,b"R"*32,101,102,
                        status_unavailable=False,retained_state=old_state)
    request,response = pair(request_changes={6:[[b"D"*32,1,1,b"X"*32]]})
    with pytest.raises(ValueError):
        verify_pair(request,response,trust,{b"D"*32:None},retained,b"R"*32,101,102,status_unavailable=False)


def test_different_log_predecessors_do_not_change_state_digest(paired_case):
    from scripts.connector_currentness_pair import verify_pair
    from nbsr.federation.transparency import leaf_hash,node_hash
    trust,retained,pair,cut,state = paired_case
    source_key = Ed25519PrivateKey.from_private_bytes(bytes([3])*32)
    old = dec(dec(cut[1:])[2])
    # Public canonical receipt-shaped leaves exercise the wrapper path binding;
    # source acceptance/issuer proof is a separate verifier, not inferred here.
    receipt = {0:"NBSR-Connector-Source-Acceptance-review1",1:1,2:trust.cid,3:digest(dec(trust.scope)),
               4:b"D"*32,5:b"A"*32,6:1,7:1,8:["fixture-governance",2,b"R"*32],9:100,10:100}
    first,second = leaf_hash(enc(receipt)),leaf_hash(enc(receipt | {7:2,8:["fixture-governance",2,b"S"*32]}))
    old[2] = old[2] | {9:1,10:first}
    old[3] = digest(old[2])
    old_wire = sign1(enc(old),b"cut",source_key)
    final = old | {2:old[2] | {7:2,9:2,10:node_hash(first,second)}}
    final[3] = digest(final[2])
    final_wire = sign1(enc(final),b"cut",source_key)
    ref = ["connector-authority-contract-review1",1,digest(final)]
    state = state | {1:[{0:ref,1:final_wire}],2:[{0:b"D"*32,1:b"A"*32,2:1,3:2,4:final[3],5:100,6:[ref]}]}
    sd = digest(["NBSR-Connector-Currentness-State-draft1",1,trust.context,state])
    results = []
    for size,root,path,retained_cut in [(0,EMPTY_TREE_ROOT,[],None),(1,first,[second],old_wire)]:
        proofs = [[b"D"*32,1,size,root,2,final[2][10],path]]
        request,response = pair(request_changes={6:[[b"D"*32,1,size,root]]},
            publisher_changes={6:state,7:sd,10:proofs},status_changes={6:sd,13:digest(["NBSR-Connector-Consistency-Proofs-review1",1,proofs])})
        results.append(verify_pair(request,response,trust,{b"D"*32:retained_cut},retained,b"R"*32,101,102,status_unavailable=False))
    assert results[0].state_bytes == results[1].state_bytes and results[0].state_digest == results[1].state_digest


def test_authorized_wrapper_cannot_erase_retained_effective_withdrawal(paired_case):
    from scripts.connector_currentness_pair import verify_pair
    trust,_,pair,_,_ = paired_case
    key = Ed25519PrivateKey.from_private_bytes(bytes([2])*32)
    withdrawal = {0:"NBSR-Connector-Publisher-Withdrawal-review1",1:1,2:trust.context,3:trust.status.grant,
                  4:1,5:2,6:b"V"*32,7:100,8:100,9:110,10:"withdraw"}
    ref = ["connector-authority-contract-review1",3,digest(withdrawal)]
    row = [2,100,[ref],[]]
    retained = RetainedStatus(enc(row),((enc(ref),sign1(enc(withdrawal),b"status",key)),))
    request,response = pair(status_changes={7:2,8:commitment(row,trust.status)})
    with pytest.raises(ValueError):
        verify_pair(request,response,trust,{b"D"*32:None},retained,b"R"*32,101,102,status_unavailable=False)


@pytest.mark.parametrize("issued", [101,102])
def test_publisher_issue_time_must_cover_every_domain(paired_case,issued):
    from dataclasses import replace
    from scripts.connector_currentness_pair import verify_pair
    trust,retained,pair,cut,state = paired_case
    other = replace(trust.sources[0],domain=b"E"*32,source=b"B"*32)
    grant = dec(trust.grant)
    grant[5] = [b"D"*32,b"E"*32]
    status = replace(trust.status,grant=digest(grant))
    updated = replace(trust,grant=enc(grant),sources=(*trust.sources,other),status=status)
    source_key = Ed25519PrivateKey.from_private_bytes(bytes([3])*32)
    payload = dec(dec(cut[1:])[2])
    body = payload[2] | {4:b"E"*32,5:b"B"*32,8:102}
    payload = payload | {2:body,3:digest(body),4:102}
    ref = ["connector-authority-contract-review1",1,digest(payload)]
    artifact = {0:ref,1:sign1(enc(payload),b"cut",source_key)}
    state = state | {1:sorted([*state[1],artifact],key=lambda a:enc(a[0])),
                     2:[*state[2],{0:b"E"*32,1:b"B"*32,2:1,3:1,4:digest(body),5:102,6:[ref]}]}
    sd = digest(["NBSR-Connector-Currentness-State-draft1",1,trust.context,state])
    heads = [[d,1,0,EMPTY_TREE_ROOT] for d in grant[5]]
    proofs = [[*head,0,EMPTY_TREE_ROOT,[]] for head in heads]
    request,response = pair(request_changes={6:heads},
        publisher_changes={5:digest(grant),6:state,7:sd,8:issued,10:proofs},
        status_changes={5:digest(grant),6:sd,8:commitment([1,100,[],[]],status),
                        13:digest(["NBSR-Connector-Consistency-Proofs-review1",1,proofs])})
    args = (request,response,updated,{d:None for d in grant[5]},retained,b"R"*32,102,103)
    if issued == 101:
        with pytest.raises(ValueError):
            verify_pair(*args,status_unavailable=False)
    else:
        assert verify_pair(*args,status_unavailable=False).state_bytes == enc(state)


@pytest.mark.parametrize("artifact_present", [False,True])
def test_source_declared_negative_cannot_be_omitted_from_state(paired_case,artifact_present):
    from scripts.connector_currentness_pair import verify_pair
    from nbsr.federation.transparency import leaf_hash
    trust,retained,pair,cut,state = paired_case
    source_key = Ed25519PrivateKey.from_private_bytes(bytes([3])*32)
    payload = dec(dec(cut[1:])[2])
    negative = ["fixture-governance",2,b"R"*32]
    root = leaf_hash(enc({0:"supplied-source-history-fixture"}))
    body = payload[2] | {9:1,10:root,12:[negative]}
    payload = payload | {2:body,3:digest(body)}
    ref = ["connector-authority-contract-review1",1,digest(payload)]
    artifacts = [{0:ref,1:sign1(enc(payload),b"cut",source_key)}]
    if artifact_present:
        artifacts.append({0:negative,1:b"unverified governing bytes"})
    state = state | {1:sorted(artifacts,key=lambda a:enc(a[0])),
                     2:[{0:b"D"*32,1:b"A"*32,2:1,3:1,4:digest(body),5:100,6:[ref]}]}
    sd = digest(["NBSR-Connector-Currentness-State-draft1",1,trust.context,state])
    proofs = [[b"D"*32,1,0,EMPTY_TREE_ROOT,1,root,[]]]
    request,response = pair(publisher_changes={6:state,7:sd,10:proofs},
                            status_changes={6:sd,13:digest(["NBSR-Connector-Consistency-Proofs-review1",1,proofs])})
    with pytest.raises(ValueError):
        verify_pair(request,response,trust,{b"D"*32:None},retained,b"R"*32,101,102,status_unavailable=False)
