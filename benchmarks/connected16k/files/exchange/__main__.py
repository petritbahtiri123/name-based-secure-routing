"""Guest package consistency check. Cannot authorize a release."""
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
