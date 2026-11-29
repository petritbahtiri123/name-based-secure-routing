"""Local development flow with signed test commissioning, never live authority.

The test channel authenticates an exact fixture package; it is not a new network
protocol. Namespace custody and clock qualification are explicitly simulated.
"""
from contextlib import ExitStack, contextmanager
from hashlib import sha256

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from nbsr.connector_registration_authority_offline import OfflineRegistrationAuthority
from nbsr.protocol.cose import sign1
from scripts.connector_anchor_local import AnchorBinding, AnchorLedger, AnchorReceiptAttempt, SuppliedAnchorTrust, dec, enc
from scripts.connector_bootstrap_local import (BootstrapImport, SuppliedBootstrapApproval,
    TEST_COMMISSIONING_PROFILE, verify_test_commissioning)
from scripts.connector_currentness_pair import digest
from scripts.connector_publication_local import PublicationJournal
from scripts.connector_registration_composition import verify_bootstrap_genesis, verify_genesis_candidate
from scripts.connector_status_history import commitment
from scripts.inclusion_persistence import PRIMARY, WATERMARK
from scripts.local_history_sqlite import LocalHistoryStorage
from tests.federation.test_connector_registration_composition import composed_fixture, run_registration


def commissioned_package(*, with_commissioning=False, **governing_changes):
    kwargs,raw,ctx,inputs,_,state = composed_fixture(**governing_changes)
    trust = inputs["trust"]
    reference_contents = {name:enc(["LOCAL-TEST-REFERENCE",name,trust.cid,dec(trust.scope)]) for name in
                          ("registration_authority_ref","registration_policy_ref","trust_ref")}
    refs = tuple((name,"fixture:"+name,sha256(content).digest()) for name,content in reference_contents.items())
    evidence = {}
    def retain(value):
        raw = enc(value)
        ref = sha256(raw).digest()
        evidence[ref] = raw
        return ref
    roles,assignments = [],[]
    for a in trust.sources:
        assigned = []
        contract = ["LOCAL-TEST-SOURCE-CONTRACT",trust.cid,a.domain,a.source,a.epoch,a.scope_digest]
        if governing_changes.get("r2_sources", False):
            contract = ["LOCAL-TEST-SOURCE-CONTRACT-V2",*contract[1:],sorted([list(x) for x in a.record_allowlist],key=enc)]
        source_prefix = [a.domain,a.source,a.epoch,
                         retain(contract),
                         a.scope_digest]
        for role in (a.cut_role,a.acceptance_role):
            row = [role.role,role.kid,role.key.public_bytes_raw(),a.source,a.source,
                   a.scope_digest,role.not_before,role.expires_at]
            row.append(["local-commissioning-fixture",1,
                        retain(["LOCAL-TEST-ROLE-ELIGIBILITY",trust.cid,row[:],[source_prefix]])])
            roles.append(row)
            assigned.append(digest(row))
        assignments.append([*source_prefix,*assigned,a.initial_size,a.initial_root])
    for role,kid,seed in (("publisher",b"publisher",1),("status",b"status",2),
                          ("recovery-anchor",b"anchor",30),("initial-time",b"initial-time",29)):
        public = Ed25519PrivateKey.from_private_bytes(bytes([seed])*32).public_key().public_bytes_raw()
        row = [role,kid,public,digest([role,"operator"]),digest([role,"control-domain"]),
               digest(dec(trust.scope)),inputs["lower"]-100,inputs["lower"]+1000]
        row.append(["local-commissioning-fixture",1,retain(["LOCAL-TEST-ROLE-ELIGIBILITY",trust.cid,row[:],[]])])
        roles.append(row)
    roles.sort(key=enc)
    time_sources = [retain(["LOCAL-TEST-TIME-SOURCE",trust.cid,"simulated-clock"])]
    clock = {0:"NBSR-Connector-Clock-Policy-review1",1:1,2:2000000,3:1000000,4:250000,
             5:1000,6:time_sources,7:digest(next(r for r in roles if r[0] == "initial-time")),
             8:retain(["LOCAL-TEST-OSCILLATOR",trust.cid,1000,time_sources])}
    # The fixture's 1000 ppb is not a qualified deployment default.
    seed = {0:[[a.domain,1,0,a.initial_root] for a in trust.sources],
            1:[],2:[],3:[b"Z"*32,1,1,inputs["lower"]-1]}
    body = {0:"NBSR-Connector-Bootstrap-review1",1:1,2:trust.cid,3:1,4:None,5:dec(trust.scope),
            6:{name:[logical,h] for name,logical,h in refs},7:assignments,
            8:[a for a in state[1] if a[0][0] != "connector-authority-contract-review1"],
            9:dec(trust.grant),10:roles,11:seed,12:b"N"*32,13:clock,
            14:[[role,"https://fixture.invalid","/"+role,digest([role,"test-tls-identity"])]
                for role in ("distribution","status","recovery")],
            16:trust.profile}
    approval_record = enc(["LOCAL-TEST-COMMISSIONING-APPROVAL",body])
    body[15] = sha256(approval_record).digest()
    package = enc(body)
    approval = SuppliedBootstrapApproval(sha256(package).digest(),body[15],trust.cid,body[12],trust.scope,refs)
    key = Ed25519PrivateKey.from_private_bytes(bytes([31])*32)
    envelope = sign1(enc(["LOCAL-TEST-PACKAGE-DELIVERY",approval.package_digest,approval.approval_digest]),b"commissioner",key)
    context = digest(["NBSR-Connector-Provisioning-Context-draft1",1,package])
    kwargs,raw,ctx,inputs,_,_ = composed_fixture(provisioning_context=context, **governing_changes)
    result = package,approval,envelope,key.public_key(),kwargs,raw,ctx,inputs
    if with_commissioning:
        return result, (approval_record, sign1(approval_record,b"commissioner",key), reference_contents, evidence)
    return result


@contextmanager
def owned_stores(root):
    with ExitStack() as stack:
        stores = {name:stack.enter_context(LocalHistoryStorage.create(root/(name+".db"),
                   journal_mode="wal" if name in ("bootstrap","publication") else "delete"))
                  for name in ("bootstrap","publication","anchor","commissioning")}
        yield stores,stack
    for name in stores:
        (root/(name+".db")).rename(root/(name+".closed"))


@pytest.mark.parametrize("case", ["allow","governance-denial","cleanup-retry","wrong-channel","changed-package",
                                  "restart","rollback","pending-clock-loss"])
def test_signed_fixture_bootstrap_publication_registration_and_cleanup(tmp_path,case):
    material, commissioning = commissioned_package(with_commissioning=True)
    package,approval,envelope,key,kwargs,raw,ctx,inputs = material
    approval_record, approval_signature, references, evidence = commissioning
    if case == "wrong-channel":
        key = Ed25519PrivateKey.from_private_bytes(bytes([32])*32).public_key()
    imported_package = package+b"x" if case == "changed-package" else package
    checks = []
    def governance(candidate):
        # The expected key and package pin are supplied outside the package.
        assert candidate == package
        verify_test_commissioning(candidate,approval_record,approval_signature,envelope,key,
                                  references,evidence,profile=TEST_COMMISSIONING_PROFILE)
        # Actual existing KAR/ownership/delegation signature and scope checks.
        verify_bootstrap_genesis(OfflineRegistrationAuthority(**kwargs),candidate,raw,ctx,
                                 trust=inputs["trust"],required_domains=inputs["required_domains"])
        checks.append("signed-channel-and-genesis")
    root = tmp_path.resolve()
    with owned_stores(root) as (stores,stack):
        importer = BootstrapImport(stores["bootstrap"],approval,governance)
        def pristine(namespace,package_digest):
            with stores["commissioning"].exclusive():
                assert stores["commissioning"].read(PRIMARY) is None
                stores["commissioning"].replace(PRIMARY,enc([namespace,package_digest]))
        if case in ("wrong-channel","changed-package"):
            with pytest.raises(ValueError):
                importer.prepare_first(imported_package,prove_pristine=pristine)
            with stores["commissioning"].exclusive():
                assert stores["commissioning"].read(PRIMARY) is None
            return
        assert importer.prepare_first(package,prove_pristine=pristine) == "VALIDATED_PENDING"
        trust = inputs["trust"]
        binding = AnchorBinding(approval.cid,trust.context,approval.namespace,digest(dec(trust.scope)),dec(raw)[6])
        authority = OfflineRegistrationAuthority(**kwargs)
        def floors(pair):
            source = [[d,1,1,digest(dec(dec(wire[1:])[2])[2])] for d,wire in pair.cut_wires]
            status = [dec(package)[11][3][0],1,1,commitment([1,999,[],[]],trust.status)]
            return sorted([*source,status],key=lambda row:row[0])
        def semantic_snapshot(snapshot,predecessor,deferred):
            assert not deferred
            value = dec(snapshot)
            assert value[2] == trust.context and value[3] == approval.namespace
            assert value[6] == digest(["NBSR-Connector-Anchor-Genesis-review1",1,trust.context,dec(package)[11]])
            pair,_ = verify_genesis_candidate(authority,raw,ctx,**inputs)
            assert value[7] == floors(pair)
            assert value[8] == value[9] == []
            assert value[10] == dec(pair.state_bytes)[5] and value[11] == dec(pair.state_bytes)[1]
            assert predecessor == enc(dec(package)[11])
        journal = PublicationJournal(stores["publication"],binding,semantic_snapshot)
        anchor = AnchorLedger(stores["anchor"],binding)
        def persist(candidate,context,genesis):
            assert candidate == package and context == trust.context
            assert journal.commission_supplied_seed(enc(dec(package)[11])) == genesis
            journal.commission_status(trust.status)
            anchor.commission(genesis)
        assert importer.commit(persist) == "COMMITTED_BLOCKED"
        with stores["publication"].exclusive():
            old_slots = tuple(stores["publication"].read(slot) for slot in (PRIMARY,WATERMARK))
        pair,_ = verify_genesis_candidate(authority,raw,ctx,**inputs)
        genesis = digest(["NBSR-Connector-Anchor-Genesis-review1",1,trust.context,dec(package)[11]])
        snapshot = enc({0:"NBSR-Connector-Safety-Snapshot-review1",1:1,2:trust.context,3:approval.namespace,
                        4:1,5:b"T"*32,6:genesis,
                        7:floors(pair),8:[],9:[],10:dec(pair.state_bytes)[5],11:dec(pair.state_bytes)[1]})
        journal.prepare(snapshot)
        if case == "pending-clock-loss":
            with pytest.raises(ValueError):
                journal.poll_publisher_effects(trust.status,1001,1000)
        request = journal.advance_request(b"Q"*32)
        committed = anchor.handle(request,binding.gateway_id)
        anchor_key = Ed25519PrivateKey.from_private_bytes(bytes([30])*32)
        anchor_trust = SuppliedAnchorTrust(binding,b"anchor",anchor_key.public_key(),900,2000)
        response = {0:"NBSR-Connector-Anchor-Response-review1",1:1,2:binding.context,3:binding.namespace,
                    4:committed.request_digest,5:committed.challenge,6:committed.status,
                    7:committed.sequence,8:committed.digest,9:committed.transaction,10:1000,11:1020}
        attempt = AnchorReceiptAttempt(request,binding,anchor_trust,0,0,genesis)
        outcome = journal.reconcile(attempt,sign1(enc(response),b"anchor",anchor_key),1,1000,1001)
        assert outcome == ("SCOPE_UNAVAILABLE_RECOVERY_ONLY" if case == "pending-clock-loss"
                           else "FINALIZED_REQUIRES_FRESH_AUTHORITY")
        if case in ("restart","rollback"):
            if case == "rollback":
                with stores["publication"].exclusive():
                    for slot,value in zip((PRIMARY,WATERMARK),old_slots,strict=True):
                        stores["publication"].replace(slot,value)
            # A second real connection reads durable state; no cached journal state.
            reopened = stack.enter_context(LocalHistoryStorage.open(root/"publication.db",journal_mode="wal"))
            journal = PublicationJournal(reopened,binding,semantic_snapshot)
            read_request = enc({0:"NBSR-Connector-Anchor-Request-review1",1:1,2:binding.context,
                                3:binding.namespace,4:"read",5:b"R"*32,6:None,7:None,8:None,9:None,10:None})
            retained_anchor = anchor.handle(read_request,binding.gateway_id)
            read_response = response | {4:retained_anchor.request_digest,5:retained_anchor.challenge,6:"current"}
            read_attempt = AnchorReceiptAttempt(read_request,binding,anchor_trust,0,0,genesis)
            if case == "rollback":
                with pytest.raises(ValueError):
                    journal.reconcile(read_attempt,sign1(enc(read_response),b"anchor",anchor_key),1,1000,1001)
            else:
                assert journal.reconcile(read_attempt,sign1(enc(read_response),b"anchor",anchor_key),1,1000,1001) == "MATCHED_REQUIRES_FRESH_AUTHORITY"
        def gate():
            assert importer.inspect() == "COMMITTED_BLOCKED"
            assert not journal.status_unavailable()
            with stores["publication"].exclusive():
                state = dec(stores["publication"].read(PRIMARY))
                assert state[3][-1][0] == snapshot and state[4] is None and not state[5]
        if case == "pending-clock-loss":
            assert journal.poll_publisher_effects(trust.status,1000,1001).blocks_new_use
            assert journal.status_unavailable()
        elif case != "rollback":
            run_registration(kwargs,raw,ctx,inputs,
                             {"allow":None,"restart":None,"governance-denial":"denial","cleanup-retry":"cleanup-failure"}[case],gate)
            assert len(checks) >= 3


@pytest.mark.parametrize("change", ["artifact-bytes", "artifact-ref", "missing-artifact", "extra-artifact",
    "cross-source-cut", "cross-source-acceptance", "source-identity", "initial-root",
    "status-key", "negative-seed", "pending-seed", "context"])
def test_bootstrap_genesis_rejects_rebound_package_before_reserving_namespace(tmp_path, change):
    from dataclasses import replace
    from scripts.connector_bootstrap_local import _package_bindings
    package, approval, _, _, kwargs, raw, ctx, inputs = commissioned_package()
    body = dec(package)
    if change == "artifact-bytes":
        body[8][0][1] = body[8][0][1][:-1] + bytes([body[8][0][1][-1] ^ 1])
    elif change == "artifact-ref":
        body[8][0][0][2] = b"x"*32
        body[8].sort(key=lambda item: enc(item[0]))
    elif change == "missing-artifact":
        body[8].pop()
    elif change == "extra-artifact":
        body[8].append({0:["other-fixture",1,b"x"*32],1:b"opaque"})
        body[8].sort(key=lambda item: enc(item[0]))
    elif change in ("cross-source-cut", "cross-source-acceptance"):
        index = 5 if change == "cross-source-cut" else 6
        body[7][0][index] = body[7][1][index]
    elif change == "source-identity":
        body[7][0][1] = b"x"*32
    elif change == "initial-root":
        body[7][0][8] = b"x"*32
    elif change == "status-key":
        next(row for row in body[10] if row[0] == "status")[2] = b"x"*32
        body[10].sort(key=enc)
    elif change in ("negative-seed", "pending-seed"):
        body[11][1 if change == "negative-seed" else 2] = [body[8][0][0]]
    _package_bindings(body)  # These are structurally valid semantic substitutions.
    package = enc(body)
    approval = replace(approval, package_digest=sha256(package).digest())
    context = digest(["NBSR-Connector-Provisioning-Context-draft1",1,package])
    trust = inputs["trust"]
    trust = replace(trust, context=context, status=replace(trust.status,context=context))
    if change == "context":
        trust = replace(trust,context=b"x"*32)
    def verify(candidate):
        verify_bootstrap_genesis(OfflineRegistrationAuthority(**kwargs),candidate,raw,ctx,
                                 trust=trust,required_domains=inputs["required_domains"])
    with owned_stores(tmp_path.resolve()) as (stores, _):
        with pytest.raises(ValueError):
            BootstrapImport(stores["bootstrap"],approval,verify).prepare_first(
                package,prove_pristine=lambda *_:pytest.fail("unverified authority reserved namespace"))
        with stores["bootstrap"].exclusive():
            assert stores["bootstrap"].read(PRIMARY) is None
            assert stores["bootstrap"].read(WATERMARK) is None


@pytest.mark.parametrize("changes", [{"kar":{35:11}}, {"kar":{7:999}}])
def test_bootstrap_rejects_signed_but_ineligible_genesis(tmp_path, changes):
    package,approval,_,_,kwargs,raw,ctx,inputs = commissioned_package(**changes)
    def verify(candidate):
        verify_bootstrap_genesis(OfflineRegistrationAuthority(**kwargs),candidate,raw,ctx,
                                 trust=inputs["trust"],required_domains=inputs["required_domains"])
    with owned_stores(tmp_path.resolve()) as (stores, _):
        with pytest.raises(ValueError):
            BootstrapImport(stores["bootstrap"],approval,verify).prepare_first(
                package,prove_pristine=lambda *_:pytest.fail("ineligible genesis reserved namespace"))
        with stores["bootstrap"].exclusive():
            assert stores["bootstrap"].read(PRIMARY) is None


@pytest.mark.parametrize("change", [None, "unknown-profile", "wrong-key", "approval-signature",
    "approval-record", "delivery-signature", "missing-reference", "wrong-reference", "extra-reference",
    "missing-role-evidence", "corrupt-role-evidence", "missing-source-contract", "missing-clock-evidence",
    "extra-evidence", "signed-unbound-approval", "signed-wrong-role-claim", "signed-wrong-source-claim",
    "signed-wrong-clock-claim"])
def test_closed_test_commissioning_authenticates_evidence_before_import(tmp_path, change):
    from dataclasses import replace
    material, commissioning = commissioned_package(with_commissioning=True)
    package,approval,delivery,key,_,_,_,_ = material
    record,signature,references,evidence = commissioning
    body = dec(package)
    profile = TEST_COMMISSIONING_PROFILE
    if change == "unknown-profile":
        profile = "production"
    elif change == "wrong-key":
        key = Ed25519PrivateKey.from_private_bytes(bytes([32])*32).public_key()
    elif change == "approval-signature":
        signature = signature[:-1] + bytes([signature[-1] ^ 1])
    elif change == "approval-record":
        record += b"x"
    elif change == "delivery-signature":
        delivery = delivery[:-1] + bytes([delivery[-1] ^ 1])
    elif change == "missing-reference":
        references.pop("trust_ref")
    elif change == "wrong-reference":
        references["trust_ref"] += b"x"
    elif change == "extra-reference":
        references["unexpected"] = b"x"
    elif change == "missing-role-evidence":
        evidence.pop(body[10][0][8][2])
    elif change == "corrupt-role-evidence":
        evidence[body[10][0][8][2]] += b"x"
    elif change == "missing-source-contract":
        evidence.pop(body[7][0][3])
    elif change == "missing-clock-evidence":
        evidence.pop(body[13][8])
    elif change == "extra-evidence":
        evidence[sha256(b"unused").digest()] = b"unused"
    elif change and change.startswith("signed-"):
        signing_key = Ed25519PrivateKey.from_private_bytes(bytes([31])*32)
        if change == "signed-unbound-approval":
            claim = dec(record)
            claim[1][12] = b"x"*32
            record = enc(claim)
        else:
            if change == "signed-wrong-role-claim":
                # Use a non-source role so source assignment digests remain well formed.
                role = next(r for r in body[10] if r[0] == "recovery-anchor")
                old = role[8][2]
                claim = dec(evidence.pop(old))
                claim[2][2] = b"x"*32
                raw_claim = enc(claim)
                role[8][2] = sha256(raw_claim).digest()
                body[10].sort(key=enc)
                evidence[role[8][2]] = raw_claim
            elif change == "signed-wrong-source-claim":
                source = body[7][0]
                claim = dec(evidence.pop(source[3]))
                claim[3] = b"x"*32
                raw_claim = enc(claim)
                source[3] = sha256(raw_claim).digest()
                evidence[source[3]] = raw_claim
            else:
                claim = dec(evidence.pop(body[13][8]))
                claim[2] += 1
                raw_claim = enc(claim)
                body[13][8] = sha256(raw_claim).digest()
                evidence[body[13][8]] = raw_claim
            record = enc(["LOCAL-TEST-COMMISSIONING-APPROVAL",{k:v for k,v in body.items() if k != 15}])
        body[15] = sha256(record).digest()
        package = enc(body)
        approval = replace(approval, package_digest=sha256(package).digest(),approval_digest=body[15])
        signature = sign1(record,b"commissioner",signing_key)
        delivery = sign1(enc(["LOCAL-TEST-PACKAGE-DELIVERY",approval.package_digest,body[15]]),b"commissioner",signing_key)
    def verify(candidate):
        verify_test_commissioning(candidate,record,signature,delivery,key,references,evidence,profile=profile)
    with owned_stores(tmp_path.resolve()) as (stores,_):
        importer = BootstrapImport(stores["bootstrap"],approval,verify)
        if change is None:
            assert importer.prepare_first(package,prove_pristine=lambda *_:None) == "VALIDATED_PENDING"
        else:
            with pytest.raises(ValueError):
                importer.prepare_first(package,prove_pristine=lambda *_:pytest.fail("invalid commissioning reserved namespace"))
            with stores["bootstrap"].exclusive():
                assert stores["bootstrap"].read(PRIMARY) is None
                assert stores["bootstrap"].read(WATERMARK) is None
