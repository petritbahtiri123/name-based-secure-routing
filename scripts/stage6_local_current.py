"""Short-lived development inputs. Only signed matrix outputs may cross to test VMs."""
from hashlib import sha256
import json
from pathlib import Path
import time

from nbsr.connector_registration_authority_offline import OfflineRegistrationAuthority
from nbsr.protocol.cbor import decode_deterministic as dec
from scripts import revocation_inclusion_all_modes as r2
from scripts.check_connector_gateway_route_fixture import build
from scripts.connector_anchor_local import enc
from scripts.connector_bootstrap_local import TEST_COMMISSIONING_PROFILE_V2
from scripts.connector_bootstrap_local import TEST_COMMISSIONING_PROFILE, verify_test_commissioning
from scripts.connector_registration_composition import verify_bootstrap_genesis, verify_genesis_candidate
from tests.federation.test_connector_stage3_local_flow import commissioned_package


def role(r):
    return dict(kid=r.kid.hex(), key=r.key.public_bytes_raw().hex(), not_before=r.not_before, expires=r.expires_at)


def record(obj):
    a = obj.authority
    signer = dict(kid=a.kid.hex(), key=a.public_key.public_bytes_raw().hex(), operator=a.operator_id.hex(),
                  purpose=int(a.purpose), lifecycle=int(a.lifecycle), generation=a.generation, sequence=a.sequence,
                  not_before=a.not_before, expires=a.expires_at, revoked=a.revoked)
    return dict(wire=obj.message.hex(), payload=obj.expected_payload.hex(), signer=signer)


def authority(now, *, revocations=False):
    material, evidence = commissioned_package(with_commissioning=True, fixture_now=now, r2_sources=revocations)
    package, approval, delivery, key, kwargs, registration, context, inputs = material
    raw, signature, references, leaves = evidence
    trust = inputs["trust"]
    profile = TEST_COMMISSIONING_PROFILE_V2 if revocations else TEST_COMMISSIONING_PROFILE
    options = {}
    if revocations:
        options["source_allowlists"] = {
            a.domain: sorted([list(x) for x in a.record_allowlist], key=enc) for a in trust.sources
        }
    verify_test_commissioning(package, raw, signature, delivery, key, references, leaves, profile=profile, **options)
    verify_bootstrap_genesis(OfflineRegistrationAuthority(**kwargs), package, registration, context,
                             trust=trust, required_domains=inputs["required_domains"])
    pair, receipt = verify_genesis_candidate(OfflineRegistrationAuthority(**kwargs), registration, context, **inputs)
    if receipt.request_digest != sha256(registration).digest() or len(pair.cut_wires) != 6:
        raise ValueError("incomplete commissioned test authority")
    sources = [dict(cid=a.cid.hex(), scope=a.scope_digest.hex(), domain=a.domain.hex(), source=a.source.hex(),
                    epoch=a.epoch, cut=role(a.cut_role), acceptance=role(a.acceptance_role),
                    allowlist=sorted(a.record_allowlist), initial_size=a.initial_size, initial_root=a.initial_root.hex())
               for a in trust.sources]
    return dict(label="PUBLIC DETERMINISTIC LOCAL COMMISSIONING FIXTURE; no runtime authority",
                package=package.hex(), approval_record=raw.hex(), approval_signature=signature.hex(),
                delivery_signature=delivery.hex(), commissioner=key.public_bytes_raw().hex(),
                references={k: v.hex() for k, v in references.items()}, leaves={k.hex(): v.hex() for k, v in leaves.items()},
                pins=dict(package=approval.package_digest.hex(), approval=approval.approval_digest.hex(),
                          cid=approval.cid.hex(), namespace=approval.namespace.hex(), scope=approval.scope_bytes.hex(),
                          references={k: [v, h.hex()] for k, v, h in approval.references}),
                registration=registration.hex(), policy=kwargs["policy_request"].hex(), governing_scope=kwargs["scope"].hex(),
                peer=context["peer_key"].hex(), records=[record(o) for o in (context["key_authorization"], *context["chain"])],
                pair=dict(context=trust.context.hex(), cid=trust.cid.hex(), scope=trust.scope.hex(), grant=trust.grant.hex(),
                          status_domain=trust.status_source_domain.hex(), status=role(trust.status), status_epoch=trust.status.epoch,
                          sources=sources, row=inputs["retained_status"].row.hex(), request=inputs["request"].hex(),
                          response=inputs["response"].hex(), retained_digest=inputs["retained_digest"].hex(),
                          lower=inputs["lower"], upper=inputs["upper"]))


def signed_revocations(bootstrap, now):
    # Reuse the reviewed public test roster, thresholds, policies and obligations.
    source = Path(__file__).resolve().parents[1] / "crates/nbsr-transport/tests/fixtures/connector_registered_r2_native.json"
    rows = json.loads(source.read_bytes())["rows"]
    body = dec(bytes.fromhex(bootstrap["registration"]))
    scope = dec(bytes.fromhex(bootstrap["governing_scope"]))
    target = {1: 2, 2: body[4], 3: body[9]}
    for mode, row in zip((1, 2, 3), rows, strict=True):
        trust = row["trust"]
        if row["mode"] != mode or dec(bytes.fromhex(trust["scope"])) != scope:
            raise ValueError("R2 authority mismatch")
        issuer = dec(bytes.fromhex(trust["issuer"]))
        wire, context, state = r2.make_fixture(
            mode, fixture_now=now, enforcement=1 if mode == 3 else 4, fixture_scope=scope,
            fixture_target=target, fixture_controller_operator=scope[4], record_changes={3: issuer})
        result, _ = r2.verify_package(wire, context, state, selection=r2.PROFILE)
        if result["decision"] != "ACCEPT" or result["runtime_authority"] is not False:
            raise ValueError("R2 fixture verification")
        bundle = dec(bytes.fromhex(trust["bundle"]))
        bundle[6], bundle[7] = now - 1, now + 300
        trust.update(now=now, bundle=enc(bundle).hex(), bundle_digest=sha256(enc(bundle)).hexdigest(),
                     anchor=dec(dec(wire)[9][1:])[2].hex(), dependency_inventory=enc(body[10]).hex(),
                     target=enc(target).hex())
        if mode == 1:
            trust["controller"]["target"] = enc(target).hex()
        row["wire"] = wire.hex()
    return rows


def render(now):
    route = build(now=now)
    route["wrong_name_route_open"] = build(True, now=now)["route_open"]
    bootstrap = authority(now, revocations=True)
    return json.dumps(dict(profile="stage6-local-current-v1", bootstrap=bootstrap, route=route,
                           revocations=signed_revocations(bootstrap, now)),
                      sort_keys=True, separators=(",", ":")).encode()


def issue_development_grant(now):
    from dataclasses import replace
    from secrets import token_bytes
    from nbsr.protocol.schemas import encode_model
    from scripts.core_v02_vectors.generate import _route_grant
    from scripts.core_v02_vectors.crypto import encode_cose_sign1, verify_cose_sign1
    from scripts.core_v02_vectors.fixtures import FIXTURES as F

    grant = replace(_route_grant(), name_digest=sha256(F.service_id.encode("ascii")).digest(),
                    not_before=now, expires_at=now + 60, unique_nonce=token_bytes(16))
    payload = encode_model(grant)
    wire = encode_cose_sign1(payload, F.route_grant_seed, F.kid)
    if verify_cose_sign1(wire, F.route_grant_public_key, F.kid) != payload:
        raise ValueError("fixture grant verification")
    return wire.hex()


def render_matrix(now):
    data = json.loads(render(now))
    data["profile"] = "stage6-signed-matrix-v1"
    grants = {label: issue_development_grant(now) for label in ("allow", "controller", "normal", "emergency")}
    data["grants"] = grants
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode()


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("output", type=Path)
    parser.add_argument("--matrix", action="store_true")
    args = parser.parse_args()
    data = (render_matrix if args.matrix else render)(int(time.time()))
    with args.output.open("xb") as f:
        f.write(data)
    print(sha256(data).hexdigest())
