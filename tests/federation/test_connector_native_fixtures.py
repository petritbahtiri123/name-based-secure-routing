"""Independent Python verification of retained native public fixtures; no runtime claim."""
import json
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from nbsr.protocol.cbor import decode_deterministic as dec
from scripts.connector_source_authority import SuppliedSourceAssignment, SourceRole
from scripts.connector_status_history import SuppliedStatusTrust, RetainedStatus
from scripts.connector_currentness_pair import SuppliedPairTrust, verify_pair, digest
from scripts import revocation_inclusion_all_modes as r2

ROOT = Path(__file__).resolve().parents[2] / "crates/nbsr-transport/tests/fixtures"


def test_native_commissioning_reuses_existing_signed_flow_without_changing_legacy_fixture():
    from hashlib import sha256
    from scripts.connector_anchor_local import enc
    from scripts.connector_bootstrap_local import verify_test_commissioning, TEST_COMMISSIONING_PROFILE
    from scripts.connector_registration_composition import verify_bootstrap_genesis, verify_genesis_candidate
    from nbsr.connector_registration_authority_offline import OfflineRegistrationAuthority
    from tests.federation.test_connector_stage3_local_flow import commissioned_package

    for filename, now in (("connector_bootstrap_native.json", 1000),
                          ("connector_bootstrap_native_epoch.json", 1750000100)):
        j = json.loads((ROOT / filename).read_text())
        material, evidence = commissioned_package(with_commissioning=True, fixture_now=now)
        package, approval, delivery, key, kwargs, registration, context, inputs = material
        record, signature, references, leaves = evidence
        assert package.hex() == j["package"]
        assert registration.hex() == j["registration"]
        assert kwargs["policy_request"].hex() == j["policy"]
        assert kwargs["scope"].hex() == j["governing_scope"]
        assert record.hex() == j["approval_record"] and signature.hex() == j["approval_signature"]
        assert delivery.hex() == j["delivery_signature"] and key.public_bytes_raw().hex() == j["commissioner"]
        assert {k:v.hex() for k,v in references.items()} == j["references"]
        assert {k.hex():v.hex() for k,v in leaves.items()} == j["leaves"]
        assert sha256(package).hexdigest() == j["pins"]["package"]
        assert approval.approval_digest.hex() == j["pins"]["approval"]
        assert inputs["request"].hex() == j["pair"]["request"]
        assert inputs["response"].hex() == j["pair"]["response"]
        verify_test_commissioning(package, record, signature, delivery, key, references, leaves,
                                  profile=TEST_COMMISSIONING_PROFILE)
        verify_bootstrap_genesis(OfflineRegistrationAuthority(**kwargs), package, registration, context,
                                trust=inputs["trust"], required_domains=inputs["required_domains"])
        pair, receipt = verify_genesis_candidate(OfflineRegistrationAuthority(**kwargs), registration, context, **inputs)
        assert receipt.request_digest == sha256(registration).digest() and len(pair.cut_wires) == 6
        assert dec(registration)[11] == sha256(enc(dec(registration)[10])).digest()


def test_native_registered_r2_targets_the_actual_registered_kar_inventory():
    from hashlib import sha256
    from scripts.connector_anchor_local import enc
    j = json.loads((ROOT / "connector_bootstrap_native_epoch.json").read_text())
    body = dec(bytes.fromhex(j["registration"]))
    scope = dec(bytes.fromhex(j["governing_scope"]))
    target = {1:2, 2:body[4], 3:body[9]}
    rows = json.loads((ROOT / "connector_registered_r2_native.json").read_text())["rows"]
    assert [row["mode"] for row in rows] == [1, 2, 3]
    for row in rows:
        mode = row["mode"]
        issuer = ({1:14,2:r2.render.authority_id(14,1),3:b"c14-k1",4:scope[4]} if mode == 1 else
                  {1:4,2:b"emergency" if mode == 3 else b"normal",3:b"rev",4:scope[4]})
        raw, context, state = r2.make_fixture(mode, enforcement=1 if mode == 3 else 4,
            fixture_scope=scope, fixture_target=target, fixture_controller_operator=scope[4], record_changes={3:issuer})
        assert raw.hex() == row["wire"]
        result, _ = r2.verify_package(raw, context, state, selection=r2.PROFILE)
        assert result["decision"] == row["python_decision"] == "ACCEPT"
        trust = row["trust"]
        inventory = bytes.fromhex(trust["dependency_inventory"])
        assert inventory == enc(body[10]) and sha256(inventory).digest() == body[11]
        assert dec(bytes.fromhex(trust["target"])) == target
        assert dec(bytes.fromhex(trust["scope"])) == scope
        assert sha256(bytes.fromhex(trust["bundle"])).hexdigest() == trust["bundle_digest"]


def test_native_currentness_retained_bytes_match_python():
    for name in ("connector_currentness_native.json", "connector_currentness_native_epoch.json"):
        j=json.loads((ROOT/name).read_text())
        def raw(v):
            return bytes.fromhex(v)
        def role(r,label):
            return SourceRole(label,raw(r["kid"]),Ed25519PublicKey.from_public_bytes(raw(r["key"])),r["not_before"],r["expires"])
        s=j["source"]
        source=SuppliedSourceAssignment(raw(s["cid"]),raw(s["scope"]),raw(s["domain"]),raw(s["source"]),s["epoch"],role(s["cut"],"source-cut"),role(s["acceptance"],"source-acceptance"),frozenset(tuple(x) for x in s["allowlist"]),s["initial_size"],raw(s["initial_root"]))
        status=j["status"]
        status=SuppliedStatusTrust(raw(j["context"]),digest(dec(raw(j["grant"]))),j["status_epoch"],raw(status["kid"]),Ed25519PublicKey.from_public_bytes(raw(status["key"])),status["not_before"],status["expires"])
        trust=SuppliedPairTrust(raw(j["context"]),raw(j["cid"]),raw(j["scope"]),raw(j["grant"]),(source,),raw(j["status_domain"]),status,"connector-currentness-wrapper-review1")
        for case in j["cases"]:
            try:
                verify_pair(raw(case["request"]),raw(case["response"]),trust,{source.domain:None},RetainedStatus(raw(j["row"]),()),b"R"*32,j.get("lower",101),j.get("upper",102),status_unavailable=False)
                accepted=True
            except ValueError:
                accepted=False
            assert accepted is case["accepted"],case["name"]


def test_native_r2_retained_bytes_match_existing_fixture_and_oracle():
    rows=json.loads((ROOT/"connector_r2_native.json").read_text())["rows"]
    for row in rows:
        mode=row["mode"]
        variants={"deny":{},"terminate":{"enforcement":4},"below-quorum":{"count":{1:0,2:2,3:1}[mode]},"wrong-target":{"record_changes":{32:{1:1,2:b"X"*32,3:1,4:1}}},"too-long":{"record_changes":{7:1750000500}},"terminal":{"record_changes":{35:True,7:253402300799}}}
        for case in row["cases"]:
            raw,context,state=r2.make_fixture(mode,**variants[case["name"]])
            assert raw.hex()==case["wire"]
            result,_=r2.verify_package(raw,context,state,selection=r2.PROFILE)
            assert result["decision"]==case["python_decision"]
            assert (result["decision"]=="ACCEPT") is case["accepted"]


def test_native_r2_successor_has_fresh_exact_source_coverage():
    from tests.federation.test_connector_stage3_local_flow import commissioned_package
    from tests.federation.test_connector_registration_composition import r2_successor_pair
    from scripts.connector_anchor_local import enc
    j=json.loads((ROOT/"connector_bootstrap_native_r2_epoch.json").read_text())
    material,_=commissioned_package(with_commissioning=True,fixture_now=1750000100,r2_sources=True)
    package,_,_,_,_,_,_,inputs=material
    from scripts.connector_bootstrap_local import verify_test_commissioning, TEST_COMMISSIONING_PROFILE, TEST_COMMISSIONING_PROFILE_V2
    import pytest
    _,evidence=commissioned_package(with_commissioning=True,fixture_now=1750000100,r2_sources=True)
    record,signature,references,leaves=evidence
    allowlists={a.domain:sorted([list(x) for x in a.record_allowlist],key=enc) for a in inputs["trust"].sources}
    args=(package,record,signature,material[2],material[3],references,leaves)
    verify_test_commissioning(*args,profile=TEST_COMMISSIONING_PROFILE_V2,source_allowlists=allowlists)
    with pytest.raises(ValueError):
        verify_test_commissioning(*args,profile=TEST_COMMISSIONING_PROFILE)
    altered={k:[*v] for k,v in allowlists.items()}
    domain=next(k for k,v in altered.items() if any(row[0]==r2.PROFILE for row in v))
    altered[domain]=[row for row in altered[domain] if row[0]!=r2.PROFILE]
    with pytest.raises(ValueError):
        verify_test_commissioning(*args,profile=TEST_COMMISSIONING_PROFILE_V2,source_allowlists=altered)
    assert package.hex()==j["package"]
    state=dec(dec(dec(inputs["response"])[0][1:])[2])[6]
    original=json.loads((ROOT/"connector_registered_r2_native.json").read_text())["rows"]
    for row,old in zip(j["successors"],original,strict=True):
        request,response,retained,old_digest,candidate=r2_successor_pair(inputs,state,bytes.fromhex(old["wire"]),old["mode"])
        assert row=={"mode":old["mode"],"request":request.hex(),"response":response.hex()}
        verified=verify_pair(request,response,inputs["trust"],retained,inputs["retained_status"],old_digest,
            inputs["lower"],inputs["upper"],status_unavailable=False,retained_state=enc(state))
        assert dec(verified.state_bytes)==candidate
        assert len(candidate[3])==1


def test_stage6_current_export_matches_original_signed_inputs():
    from scripts.stage6_local_current import authority, render

    original = json.loads((ROOT / "connector_bootstrap_native_epoch.json").read_bytes())
    assert json.loads(json.dumps(authority(1750000100))) == original
    epoch = json.loads(render(1750000100))
    expected = json.loads((ROOT / "connector_bootstrap_native_r2_epoch.json").read_bytes())
    # Publication successors are a separate retained replay test.
    assert epoch["bootstrap"] == {k: v for k, v in expected.items() if k != "successors"}
    assert epoch["route"] == json.loads((ROOT / "connector_gateway_route_development.json").read_bytes())
    assert epoch["revocations"] == json.loads((ROOT / "connector_registered_r2_native.json").read_bytes())["rows"]
    other = json.loads(render(1750000200))
    body = dec(bytes.fromhex(other["bootstrap"]["registration"]))
    assert other["bootstrap"]["pair"]["lower"] == other["route"]["now"] == 1750000200
    for row, old in zip(other["revocations"], epoch["revocations"], strict=True):
        assert row["wire"] != old["wire"]
        assert dec(bytes.fromhex(row["trust"]["target"]))[3] == body[9]
        if row["mode"] == 1:
            assert row["trust"]["controller"]["target"] == row["trust"]["target"]
        assert dec(bytes.fromhex(row["trust"]["dependency_inventory"])) == body[10]
