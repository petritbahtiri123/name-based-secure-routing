"""Signed per-attempt authorization of the fixed SPHERE guest release.

The old archive supplies only immutable workload and administrative templates.
Eligibility is derived only from a verified release with a separately pinned key.
"""
from copy import deepcopy
from hashlib import sha256
import re

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from finite16k_pair import encode, pin
from finite16k_service import RUN, ROLES, TARGETS, INPUT_SHA, observed_policy
from finite16k_traffic import PURPOSE, release_blockers
from phases import CUTS

DOMAIN=b"NBSR/SPHERE/16k/experimental-xdc/runtime-release/v1\x00"
PARENT="daa71b877fc850851c5d7f3323155e105989842bf4ce13937f655842f80afdfe"
TEMPLATES="60b8b0da388a641a6d920b3635e3f6226fdf9a09bf616258aa21f97b69b0000a"
INPUTS="5320e437aed60c6b0649378004ba6ebd4aebf79bbfe1710ea027c313caaab58c"
COLLECTOR="8a8f1d6a6da05963d95df1167700c8e3200882b395ee97832fad88e59b84734b"


def _plans(templates,public):
    if pin(templates)!=TEMPLATES or type(public) is not bytes or len(public)!=32 or not any(public):
        raise ValueError("unrecognized templates or enrollment")
    plans={}
    for r in ROLES:
        previous=templates[r]
        actions=deepcopy(previous["actions"])
        start=actions["start_endpoint"]
        control=previous["control"]
        python=start["program"][0]
        entry=control+"/finite16k_entry.py"
        start["program"]=[python,"-B",entry,"--site-public",public.hex(),"--role",r]
        start["systemd"][-1]=("--property=ExecStopPost="+python+" -B "+entry+
                              " --site-public "+public.hex()+" --receipt "+r)
        plans[r]=dict(run=RUN,role=r,host=TARGETS[r][0],boot=TARGETS[r][1],
                      uid=60002,gid=60002,control=control,alias=previous["alias"],
                      unit=previous["unit"],tls_unit=previous["tls_unit"],
                      binary=deepcopy(previous["binary"]),authority=previous["authority"],
                      argv_sha256=previous["argv_sha256"],actions=actions,
                      action_template_sha256={k:pin(v) for k,v in actions.items()},
                      parent_role_sha256=pin(previous))
    return plans


def statement(templates,public,files):
    if (type(files) is not dict or not {"finite16k_owner.py","finite16k_entry.py",
            "finite16k_release.py","finite16k_exchange.py","finite16k_traffic.py",
            "finite16k_stop75.py","finite16k_supervisor75.py","finite16k_service.py",
            "benchmark_contract.py","release-build-manifest.json"}<=set(files)
            or any(type(k) is not str or not re.fullmatch("[a-zA-Z0-9_-]+[.](py|json|zip)",k)
                   or type(v) is not str or not re.fullmatch("[0-9a-f]{64}",v) for k,v in files.items())):
        raise ValueError("invalid runtime inventory")
    plans=_plans(templates,public)
    return dict(purpose=PURPOSE,run=RUN,parent_sha256=PARENT,inputs_sha256=INPUT_SHA,
                service_sha256=pin(files),collector_sha256=COLLECTOR,
                roles={r:pin(plans[r]) for r in ROLES},site_public=public.hex(),
                clock_policy=observed_policy(),deadlines_seconds=CUTS,tls_seconds=75,
                rate=16000,payload=1024,depth=1,streams=8,warmup_seconds=3,
                benchmark_seconds=20,expected_measurements=320000)


def verified_release(templates,public,files,data,envelope):
    templates,files,data,envelope=deepcopy((templates,files,data,envelope))
    expected=statement(templates,public,files)
    if (pin(data)!=INPUTS or type(envelope) is not dict or set(envelope)!={"statement","signature"}
            or encode(envelope["statement"])!=encode(expected)
            or type(envelope["signature"]) is not str
            or not re.fullmatch("[0-9a-f]{128}",envelope["signature"])):
        raise ValueError("different signed runtime release")
    try:
        Ed25519PublicKey.from_public_bytes(public).verify(
            bytes.fromhex(envelope["signature"]),DOMAIN+encode(expected))
    except InvalidSignature as exc:
        raise ValueError("invalid administrative signature") from exc
    plans=_plans(templates,public)
    roles={r:dict(plan,native_enabled=True) for r,plan in plans.items()}
    runtime={"config":data["config"],"release-build-manifest":data["release-build-manifest"]}
    for r in ROLES:
        fixed=data[r]
        if (fixed["argv_sha256"]!=plans[r]["argv_sha256"] or fixed["binary"]!=plans[r]["binary"]
                or fixed["service"]!=plans[r]["unit"] or fixed["holder_unit"]!=plans[r]["tls_unit"]):
            raise ValueError("inconsistent native role")
        runtime[r]=dict(run=RUN,role=r,argv=fixed["argv"],binary=fixed["binary"],
                        argv_sha256=fixed["argv_sha256"],service=fixed["service"],
                        holder_unit=fixed["holder_unit"],release_sha256=pin(expected),
                        native_admission=True)
    runtime["index"]=dict(run=RUN,native_admission=True,expected_measurements=320000,
                          status="SIGNED_PAIRED_INPUTS",warmup_seconds=3,
                          sha256={k+".json":pin(v) for k,v in runtime.items()})
    admin=dict(expected,scope="APPROVED_TRAFFIC_RELEASE",launch_allowed=True,native_enabled=True,
               release_sha256=pin(expected),sha256={r+".json":pin(roles[r]) for r in ROLES},
               required=["reviewed_load_service_and_stop_receipt","site_authorized_action_hashes",
                         "fresh_host_and_unit_checks","live_xdc_watch","same_run_tls_and_single_use_permit",
                         "independent_cleanup_and_archive"])
    index=dict(run=RUN,scope=PURPOSE,native_admission=True,sha256=files)
    release=(index,runtime,admin,roles)
    if release_blockers(*release,experimental=True):
        raise ValueError("inconsistent release")
    return release
