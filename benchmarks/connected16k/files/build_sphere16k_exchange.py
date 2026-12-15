"""Build a bounded, reproducible guest candidate from pinned inputs. No enrollment."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import sys
from zipfile import ZipFile, ZipInfo, ZIP_DEFLATED

import launch_sphere16k_75 as launch
from sphere16k_admin75 import verify

ROOT=launch.ROOT
ARCHIVE_SHA="5bfa9fa92a0cd262d2a1fa82bccf35f32a617b26de01b071cffecef2ae027f8f"
ARCHIVE=ROOT/f"sphere16k-exchange-{launch.RUN}-{ARCHIVE_SHA[:12]}.pyz"
MODULES={
    "finite16k_traffic.py":"717e0c296f0e436c1a9d262bc1d74b3d51baf0d2b19202e8e8b49165ab19fa1f",
    "finite16k_exchange.py":"14c3a81f2874f5380e8023b5cd5019cdef24328e77ddca1eee606935da2bb607",
}
MAIN=b'''"""Guest package consistency check. Cannot authorize a release."""
import json
import sys
from zipfile import ZipFile
from hashlib import sha256
from finite16k_service import inputs, PACKAGE, RUN, ROLES, observed_policy
from finite16k_exchange import guest_exchange
from finite16k_traffic import release_blockers
from finite16k_guest_gate import argv_pin
from finite16k_pair import encode, pin

if len(sys.argv)!=3 or sys.argv[1]!="--check" or sys.argv[2] not in ROLES:
    raise SystemExit("expected --check source|destination")
role=sys.argv[2]
with ZipFile(sys.argv[0]) as archive:
    record=json.loads(archive.read("package-index.json"))
    if (record["run"]!=RUN or sorted(archive.namelist())!=sorted([*record["files"],"package-index.json"])
            or any(sha256(archive.read(k)).hexdigest()!=v for k,v in record["files"].items())):
        raise SystemExit("inconsistent package")
    data=inputs(archive.read(PACKAGE))
    service=json.loads(archive.read("service-index.json"))
    admin=json.loads(archive.read("admin-index.json"))
    roles={r:json.loads(archive.read(r+".json")) for r in ROLES}
    if (encode(admin["clock_policy"])!=encode(observed_policy())
            or any(pin(roles[r])!=admin["sha256"][r+".json"] or roles[r]["run"]!=RUN
                   or roles[r]["role"]!=r or roles[r]["binary"]!=data[r]["binary"]
                   or roles[r]["argv_sha256"]!=argv_pin(data[r]["argv"])
                   or roles[r]["unit"]!=data[r]["service"]
                   or roles[r]["tls_unit"]!=data[r]["holder_unit"] for r in ROLES)):
        raise SystemExit("different role binding")
    blocks=release_blockers(service,data,admin,roles,experimental=True)
    print(json.dumps(dict(role=role,run=RUN,inventory_verified=True,blockers=blocks,
                          signing_key_configured=bool(admin.get("site_public")),
                          traffic_started=False),sort_keys=True))
    raise SystemExit(2 if blocks else 0)
'''


def build():
    launch._administrative_inputs(experimental=True)
    admin_path,expected=launch.admin_package(experimental=True)
    if verify(admin_path,expected)!=launch.XDC_ADMIN_SHA:
        raise ValueError("wrong administrative parent")
    with ZipFile(BytesIO(expected)) as archive:
        service=archive.read("service.zip")
        files={name:archive.read(name) for name in ("admin-index.json","source.json","destination.json")}
    if sha256(service).hexdigest()!=launch.SERVICE_SHA:
        raise ValueError("wrong service parent")
    with ZipFile(BytesIO(service)) as archive:
        for name in archive.namelist():
            if Path(name).name!=name or name in files or name in MODULES or name.startswith("__"):
                raise ValueError("unexpected service member")
            files[name]=archive.read(name)
    for name,digest in MODULES.items():
        files[name]=launch._verified(ROOT/"xdc-harmonized-20261212"/name,digest,65536)
    files["__main__.py"]=MAIN
    files["package-index.json"]=launch.encode(dict(run=launch.RUN,service_parent=launch.SERVICE_SHA,
        administrative_parent=launch.XDC_ADMIN_SHA,files={k:sha256(v).hexdigest() for k,v in files.items()}))
    buf=BytesIO()
    with ZipFile(buf,"w") as archive:
        for name,blob in sorted(files.items()):
            entry=ZipInfo(name)
            entry.create_system=3
            entry.external_attr=0o100600<<16
            archive.writestr(entry,blob,compress_type=ZIP_DEFLATED,compresslevel=9)
    raw=buf.getvalue()
    if len(raw)>262144:
        raise ValueError("package too large")
    return raw


def check():
    # Transport identity is exact even when local DEFLATE implementations differ.
    raw=launch._verified(ARCHIVE,ARCHIVE_SHA,262144)
    with ZipFile(BytesIO(raw)) as stored, ZipFile(BytesIO(build())) as local:
        if stored.namelist()!=local.namelist():
            raise ValueError("package inventory mismatch")
        for name in local.namelist():
            if (stored.read(name)!=local.read(name)
                    or stored.getinfo(name).external_attr!=local.getinfo(name).external_attr):
                raise ValueError("package content mismatch "+name)
    return raw


if __name__=="__main__":
    if sys.argv[1:] not in (["--build"],["--check"]):
        raise SystemExit("expected --build or --check")
    if sys.argv[1]=="--build":
        raw=build()
        if sha256(raw).hexdigest()!=ARCHIVE_SHA:
            raise ValueError("build differs from pinned archive")
        with ARCHIVE.open("xb") as stream:
            if stream.write(raw)!=len(raw):
                raise OSError("short package write")
    raw=check()
    print(ARCHIVE.name,len(raw),sha256(raw).hexdigest())
