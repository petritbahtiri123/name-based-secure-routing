
import os,sys,hashlib,stat,json,socket,tempfile,zipfile
from pathlib import Path
s=json.loads(sys.argv[1])
def require(cond):
    if not cond:
        raise ValueError("guest scope mismatch")
require(os.getuid()==os.getgid()==60002 and socket.gethostname()==s["host"])
require(Path("/proc/sys/kernel/random/boot_id").read_text().strip()==s["boot"])
blob=sys.stdin.buffer.read(262145)
require(len(blob)<=262144 and hashlib.sha256(blob).hexdigest()==s["archive"])
with tempfile.TemporaryFile(mode="w+b",dir="/tmp") as f:
    require(f.write(blob)==len(blob))
    f.flush()
    require(os.fstat(f.fileno()).st_nlink==0)
    archive="/proc/self/fd/"+str(f.fileno())
    sys.path.insert(0,archive)
    import finite16k_entry,finite16k_owner,finite16k_service,finite16k_stop75
    from finite16k_release import verified_release
    from finite16k_pair import pin
    for module in (finite16k_entry,finite16k_owner,finite16k_service,finite16k_stop75):
        require(module.__file__.startswith(archive+"/"))
    role=s["role"]
    with zipfile.ZipFile(f) as z:
        inventory=json.loads(z.read("runtime-files.json"))
        require(sorted(z.namelist())==sorted([*inventory,"runtime-files.json"]+
            (["runtime-release.json"] if s["signed"] else [])))
        require(all(hashlib.sha256(z.read(k)).hexdigest()==v for k,v in inventory.items()))
        data=finite16k_service.inputs(z.read(finite16k_service.PACKAGE))
        if s["signed"]:
            release=verified_release(json.loads(z.read("templates.json")),bytes.fromhex(s["key"]),
                         inventory,data,json.loads(z.read("runtime-release.json")))
            require(release[2]["release_sha256"]==s["statement"])
    cfg=data["config"][role]
    binary=Path(cfg["binaries"])/data[role]["binary"]["name"]
    require(binary.resolve(strict=True)==binary and binary.stat().st_uid==60002)
    require(stat.S_IMODE(binary.stat().st_mode)==0o500)
    require(finite16k_service.verify_program(binary,data["release-build-manifest"],role)==data[role]["binary"])
    require(not os.path.lexists(cfg["authority"]) and not os.path.lexists(Path(cfg["build_manifest"]).parent))
    require(not os.path.lexists(cfg["output"]))
    require(os.path.samefile(Path(sys.executable).parent/"python3",sys.executable))
    namespaces={n:os.readlink("/proc/self/ns/"+n) for n in ("user","mnt")}
result=dict(host=s["host"],boot=s["boot"],archive=s["archive"],statement=s["statement"],
            public_sha256=hashlib.sha256(bytes.fromhex(s["key"])).hexdigest() if s["signed"] else None,
            temporary_file_closed=f.closed,namespaces=namespaces,
            check=dict(run=finite16k_service.RUN,role=role,inventory_verified=True,traffic_started=False,
                       signing_key_configured=s["signed"],blockers=[] if s["signed"] else ["UNSIGNED"]))
print(json.dumps(result))
