"""Explicit R2 local successor; supplied commissioning is not runtime authority."""
from dataclasses import dataclass
from hashlib import sha256
import json

from nbsr.federation.revocation import TypedRevocationRecord
from nbsr.protocol.cbor import decode_deterministic as dec, encode_deterministic as enc
from scripts import revocation_inclusion_v2 as prior
from scripts import render_federation_threshold_container as render
from scripts import verify_federation_threshold_container_fixtures as oracle

PROFILE = "nbsr-federation-revocation-inclusion-dev-v2"
AMENDMENT = prior.ROOT / "docs/protocol/registries/revocation-inclusion-all-modes-local-v1.json"
VECTORS = prior.ROOT / "vectors/revocation-inclusion-all-modes-local-v1/packages.json"
CONTROLLER = "target-controller-revocation-v1"
POLICIES = {1:(CONTROLLER,"controller",14,1),
            2:(prior.normal.NAME,prior.normal.GROUP,4,5),
            3:("deny-only-emergency-v1","emergency",4,5)}


@dataclass(frozen=True)
class FixtureState(prior.FixtureState):
    """Distinct state type prevents accidental reuse across selected profiles."""


def load_profile(selection):
    if selection != PROFILE:
        raise ValueError("explicit R2 profile required")
    amendment = json.loads(AMENDMENT.read_text(encoding="utf-8"))
    if (amendment["profile"] != PROFILE or amendment["runtime_enabled"] is not False
            or amendment["live_enabled"] is not False):
        raise ValueError("invalid R2 local amendment")
    for name, expected in amendment["parent_sha256"].items():
        if sha256((prior.ROOT/name).read_bytes()).hexdigest() != expected:
            raise ValueError("R2 historical parent drift")
    profile = prior.load_profile()
    profile["named_policies"][CONTROLLER] = amendment["controller_policy"]
    return profile


def parse_record(raw):
    if type(raw) is not bytes or len(raw) > 32768:
        raise ValueError("record size")
    value = dec(raw)
    if (type(value) is not dict or any(type(k) is not int for k in value)
            or type(value.get(2)) is not int or value[2] != 2
            or type(value.get(1)) is not int or value[1] != 13
            or type(value.get(37)) is not int or value[37] not in POLICIES):
        raise ValueError("R2 typed record/version/mode")
    # Syntax validation only, exactly as in the parent: original v2 bytes remain
    # the signed/logged identity. No v1 inclusion mapping is invented.
    TypedRevocationRecord.from_bytes(enc(value | {2:1}))
    if value[3][1] != POLICIES[value[37]][2] or value[39][4] is not None:
        raise ValueError("issuer class/prior anchor")
    return value


def _governance(wire, record, context):
    value = dec(wire)
    name,group,authority_class,eligible = POLICIES[record[37]]
    if value[5][3] != name or len(value[5][5]) != 1 or len(value[9]) != 1 or value[9][0][1] != group:
        raise ValueError("selected authority alternative only")
    if (value[4] != sha256(enc(record)).digest() or value[6] != render.digest(record[33])
            or value[7] != {1:record[4],2:record[5],3:record.get(8)}):
        raise ValueError("exact record/scope/lineage binding")
    decision,reason,_ = oracle.verify_literal(wire,context["validation"],load_profile(PROFILE),expected_profile_id=PROFILE)
    if decision != "ACCEPT":
        return decision,reason
    controls = context["control_domains"]
    if (type(controls) is not dict or set(controls) != {v.hex() for v in value[5][5][0][6]}
            or any(type(v) is not str or not v for v in controls.values())
            or len(set(controls.values())) != eligible):
        raise ValueError("independently supplied eligible controls")
    obligations = context["obligations"]
    if type(obligations) is not dict or not obligations or any(v != "satisfied-fixture" for v in obligations.values()):
        return "PENDING","ERR_EVIDENCE_MISSING"
    if record[37] == 1:
        controller = context["controller"]
        if type(controller) is not dict or set(controller) != {"authority_id","operator_id","kid","scope","target"}:
            raise ValueError("exact independent controller assignment")
        if (record[3] != {1:authority_class,2:controller["authority_id"],3:controller["kid"],4:controller["operator_id"]}
                or enc(record[33]) != controller["scope"] or enc(record[32]) != controller["target"]):
            raise ValueError("controller target/scope/operator binding")
        entries = value[9][0][2]
        if len(entries) != 1 or entries[0][2] != controller["authority_id"] or entries[0][4] != controller["kid"]:
            raise ValueError("controller signature identity")
    return "ACCEPT","NONE"


def verify_package(raw, context, state, *, selection):
    if selection != PROFILE:
        return {"decision":"REJECT","reason":"ERR_VERSION","typed_enforcement":None,
                "runtime_authority":False,"fixture_state_changed":False},state
    return prior._verify_package(raw,context,state,profile_id=PROFILE,record_parser=parse_record,
                                 governance=_governance,state_type=FixtureState)


def make_fixture(mode, *, count=None, enforcement=1, record_changes=None, **options):
    """Public deterministic keys and supplied controller/control-domain fixtures."""
    if type(mode) is not int or mode not in POLICIES:
        raise ValueError("explicit fixture mode")
    name,group,cls,eligible = POLICIES[mode]
    count = ({1:1,2:3,3:2}[mode] if count is None else count)
    controller = {"authority_id":render.authority_id(14,1),"operator_id":b"O"*32,"kid":b"c14-k1"}
    controller["operator_id"] = options.pop("fixture_controller_operator", controller["operator_id"])
    changes = {37:mode}
    if mode == 1:
        changes[3] = {1:14,2:controller["authority_id"],3:controller["kid"],4:controller["operator_id"]}
    elif mode == 3:
        changes[3] = {1:4,2:b"emergency",3:b"rev",4:b"O"*32}
    changes.update(record_changes or {})
    raw,context,initial = prior.make_fixture(enforcement=enforcement,record_changes=changes,**options)
    package = dec(raw)
    record = dec(package[3])
    # Take intended scope/target from the original unmodified fixture assignment.
    baseline = dec(bytes.fromhex(prior.normal.signed_case()["record_hex"]))
    controller |= {"scope":enc(options.get("fixture_scope", baseline[33])),
                   "target":enc(options.get("fixture_target", baseline[32]))}
    envelope,validation = render.envelope(load_profile(PROFILE),name,[count],object_type=13,message_type=16407,
                                         scope_digest=render.digest(record[33]),authority_classes=render.CLASS | {"TARGET_CONTROLLER":14})
    validation["agreed_profile_id"] = PROFILE
    envelope[2],envelope[4] = PROFILE,sha256(package[3]).digest()
    envelope[7] = {1:record[4],2:record[5],3:record.get(8)}
    # Preserve the caller's explicit event binding from the parent fixture.
    old = dec(package[4])
    validation["now"] = context["validation"]["now"]
    envelope[8] = old[8]
    validation["expected_request_event_transition_id"] = old[8][2].hex()
    signature_context = oracle.expected_signature_context(envelope,group,oracle.capability_session_binding(validation))
    envelope[9][0][2] = sorted([render.signer(group,cls,12,i,signature_context)[0] for i in range(1,count+1)],
                              key=lambda e:(e[1],e[2],e[3],e[4]))
    package[2],package[4] = PROFILE,enc(envelope)
    context |= {"profile":PROFILE,"validation":validation,"controller":controller,
                "control_domains":{render.authority_id(cls,i).hex():f"fixture-control-{cls}-{i}" for i in range(1,eligible+1)}}
    return enc(package),context,FixtureState(initial.floor)


def build_vectors():
    cases = []
    for mode,enforcement in ((1,1),(1,4),(2,1),(2,4),(3,1)):
        raw,context,state = make_fixture(mode,enforcement=enforcement)
        result,accepted = verify_package(raw,context,state,selection=PROFILE)
        if result["decision"] != "ACCEPT" or verify_package(raw,context,accepted,selection=PROFILE)[0]["decision"] != "IDEMPOTENT":
            raise ValueError("R2 retained fixture failed verification")
        cases.append({"authority_mode":mode,"enforcement":enforcement,"package_hex":raw.hex(),"sha256":sha256(raw).hexdigest()})
    return {"profile":PROFILE,"runtime_enabled":False,"live_enabled":False,
            "scope":"public local role fixtures; supplied custody and time","cases":cases}


def main():
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile",required=True,choices=[PROFILE])
    parser.add_argument("--check",action="store_true")
    args = parser.parse_args()
    load_profile(args.profile)
    text = json.dumps(build_vectors(),indent=2)+"\n"
    if args.check:
        if VECTORS.read_text(encoding="utf-8") != text:
            raise ValueError("R2 retained fixture drift")
    else:
        VECTORS.parent.mkdir(parents=True,exist_ok=True)
        VECTORS.write_text(text,encoding="utf-8")
    print("5 R2 packages verified: controller, normal, emergency; runtime disabled")


if __name__ == "__main__":
    main()
