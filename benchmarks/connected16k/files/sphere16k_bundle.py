"""Reproducible private XDC package with original stage, collector and role pins."""
import ast,json
from importlib.metadata import distribution
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from zipfile import ZipFile, ZipInfo, ZIP_DEFLATED
import launch_sphere16k_75 as launch
from sphere16k_native import build,exchange
from holder_noload_issuer import SIGNER_SHA

ROOT=launch.ROOT
OVERLAY={
    "linux_native_finite_run.py":"4c87f99acf556a43011575dbdd158179805f2090f3de5bf034702d617e3c3992",
    "linux_native_lifecycle_coordinator.py":"ca806c2c9429b3f44f5cf574014f0c9a80ea129e44535b7d64dde32b99aa5f61",
    "linux_native_finite_control.py":"221e5866fecf17ab09efd5edc4cc1dc3bcbee028dccc363a089e0653ccd2b408",
    "fixed_metadata.py":"cf57196d3155599e3324f2e8d615fb689d18d612e8173d50e590612a585b92ad",
    "linux_native_peer.py":"28ca05674360d0f7651334266a522b56031fcf5cabe0b2ff6f1df080ce015614",
    "recv_error_collection.py":"2323dffa747034e911f7c916e581a1cfaa7acd9806c7c7f266add16aec6960be",
}
RUNTIME={
    "archive_extract.py":"90a85dcc6f343ded355c8874e5cc436624ce9c146638fb8db24236fc20905429",
    "scripts/performance/recv_error_validate.py":"6aec90d96cce715ca2441566bbf8c86d984fb0337dc2657bd4276977fa12e966",
    "scripts/performance/recv_error_handoff.py":"b564a7587af1334c5b1073e98853d5c08a0fdea56abaadc56d31072a38f99d09",
    "scripts/performance/load_capture.py":"46ed7a353cc3f32506a60e2f775dcee616321757b25f75065f5b0e65c1dc0787",
    "paired_validation.py":"0de7b61569975f484b8fabe8c01600c816f267f0fc0d6a21ecf226d8586a5f69",
    "load_finalize.py":"2092d658bbbb5450b424e8e632a88df22e6e0f0ba0deb3df29d6a21ab05c8b6a",
    "shared_reservation.py":"94a4cf5cdfbfb485d1662c2853aaf82d9491681564fb4a936e1367c17547fdcb",
    "process_limit.py":"f2fc71bcf73bab4db2c69c36a51f1f6549d9b365b3b7621e44d21587a7f6fb1a",
}


def literal(src,name):
    item,=[n.value for n in ast.parse(src).body if isinstance(n,ast.Assign)
           and len(n.targets)==1 and getattr(n.targets[0],"id",None)==name]
    return ast.literal_eval(item)


CBOR={'cbor2-5.9.0.dist-info/licenses/LICENSE.txt': '2c5440ab09944b1249ce6447c27030969c22a5e212e90c2e0db45705c96324c8', 'cbor2/__init__.py': '64fece76bcc9b0b15877774b16b8807ec7cbed9f68e0730a5fef77afe5f65877', 'cbor2/_decoder.py': 'bfba35a7e9af9ff7dedfa272d5cc5a6790b3d4e41bae58c01a3302a5fed05224', 'cbor2/_encoder.py': '185da9ab7c2c20730fb0a3a4010709a8cc633fa78d69a920b134940559f9d3f4', 'cbor2/_types.py': 'f8b042265af7a6708a1250ab77aa9cf280238ae758ff13aac5c0a199cd7b4d94'}


def snapshot():
    files,_,_,_=build()
    out={"xdc-harmonized-20261212/"+n:v for n,v in files.items() if n.endswith(".py")}
    for n in ("finite16k_observed_lease.py","holder_noload_issuer.py"):
        path="xdc-harmonized-20261212/"+n
        out[path]=(ROOT/path).read_bytes()
    for n in ("launch_sphere16k_75","build_sphere16k_exchange","sphere16k_admin75","sphere16k_session",
              "sphere16k_native","sphere16k_provision","sphere16k_controller","sphere16k_stage",
              "sphere16k_relay","sphere16k_tls_guest","tls_public_chain","sphere16k_worker",
              "sphere16k_routes_live","sphere16k_result","sphere16k_attempt","sphere16k_host","sphere16k_observe"):
        out[n+".py"]=(ROOT/(n+".py")).read_bytes()
    for path in (exchange.ARCHIVE,ROOT/f"service-install-{launch.RUN}-{launch.SERVICE_SHA[:12]}.json",
                 ROOT/f"transfer19-{launch.RUN}.json"):
        out[path.name]=path.read_bytes()
    launch._installed_services()
    launch._delta_receipts()
    raw,_=launch._collector()
    out[launch.COLLECTOR.name]=raw
    with ZipFile(BytesIO(raw)) as z:
        for name in z.namelist():
            if not name.startswith("scripts/") or not name.endswith(".py"):
                raise ValueError("unexpected collector path "+name)
            out[name]=z.read(name)
    for name,digest in OVERLAY.items():
        p=ROOT.parent/"connected16k-t0-binding01/overlay"/name
        out["scripts/performance/"+name]=launch._verified(p,digest,524288)
    for name,digest in RUNTIME.items():
        p=ROOT.parent/"connected16k-disabled-package01/runtime"/name
        out[name]=launch._verified(p,digest,524288)
    recovered=ROOT.parent/"connected16k-source-recovery01-4c832498"
    manifest=json.loads(launch._verified(recovered/"NBSR-PROVENANCE.json",
            "c7132a8219d5e78394c320a9a24593afdaae09996f9456b5b25c990efa0c1678",65536))
    if manifest["commit"]!=launch.inputs(files[launch.PACKAGE])["config"]["source_sha"] or len(manifest["files"])!=31:
        raise ValueError("different NBSR source")
    for name,item in manifest["files"].items():
        path=recovered/"stage/connected16k-disabled-package01/runtime"/name
        out[name]=launch._verified(path,item["sha256"],item["bytes"])
        if len(out[name])!=item["bytes"]:
            raise ValueError("different source extent")
    d=distribution("cbor2")
    if d.version!="5.9.0":
        raise ValueError("different controller dependency")
    for n,digest in CBOR.items():
        out[n]=launch._verified(d.locate_file(n),digest,131072)
    out["sign_public.py"]=launch._verified(ROOT.parent/"connected16k-paired-tls01-d9b66630/sign_public.py",
                                           SIGNER_SHA,8192)
    for name, digest in {'sphere16k_routes.py': 'd86a8b20958bb9dfeb194b9aa6c7d9bc05db090c004d7bfb0033af98b0aa56dc', 'clock_guest.py': '537569ea10379f4b7fc3048f95059e4aeaaafe733a55a30aa207a55f5dec4755'}.items():
        out[name]=launch._verified(ROOT/name,digest,262144)
    out["inventory_guest.py"]=literal((ROOT/"sphere16k_native_probe.py").read_text(),"GUEST").encode("ascii")
    for name in out:
        if any(x in ("",".","..") for x in name.split("/")) or "\\" in name or ":" in name:
            raise ValueError("unsafe member")
    return out


def bundle():
    content=snapshot()
    content["inventory.json"]=launch.encode({n:sha256(v).hexdigest() for n,v in content.items()})
    buf=BytesIO()
    with ZipFile(buf,"w") as z:
        for n,v in sorted(content.items()):
            info=ZipInfo(n)
            info.create_system=3
            info.external_attr=0o100600<<16
            z.writestr(info,v,compress_type=ZIP_DEFLATED)
    return buf.getvalue()
