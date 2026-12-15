"""Bounded independent verification on XDC after the assigned guest services exit."""
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import time

CAP=2097152
ROLES=("source","destination")


def save(path,value):
    raw=json.dumps(value,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
    if len(raw)>CAP:
        raise ValueError("evidence extent")
    with path.open("xb") as f:
        if f.write(raw)!=len(raw):
            raise OSError("short evidence write")
        f.flush()
        os.fsync(f.fileno())
    if path.read_bytes()!=raw:
        raise ValueError("changed evidence")
    return json.loads(raw)


def validate(root):
    import resource
    from process_limit import LIMIT,require_current_limit
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    resource.setrlimit(resource.RLIMIT_AS,(LIMIT,LIMIT))
    require_current_limit()
    from shared_reservation import precheck_ustar_stream
    from archive_extract import extract_public_archive
    from load_finalize import verify_role,complete_counts
    from paired_validation import validate as paired
    scope=json.loads((root/"validation-input.json").read_bytes())
    for r in ROLES:
        path=root/(r+".tar")
        size=path.stat().st_size
        with path.open("rb") as f:
            precheck_ustar_stream(f,size)
        extract_public_archive(path,root/r,maximum_bytes=CAP,maximum_entries=1000)
        expected=scope["expected"][r]
        frame={k:expected[k] for k in ("run","unit","invocation")}
        frame.update(role=r,index_sha256=sha256((root/r/"checksums.sha256").read_bytes()).hexdigest(),
                     events={v["event"]:v for v in scope["events"][r]})
        verify_role(root/r,json.dumps(frame,sort_keys=True,separators=(",",":")).encode(),r)
    result=paired(root)
    final=complete_counts(root)
    if result["status"]!="PAIRED_VALIDATORS_ACCEPTED" or result["completed"]!=320000:
        raise ValueError("paired validation incomplete")
    return dict(status="CONNECTED_SINGLE16K_EVIDENCE_VERIFIED",strict16k_qualified=False,
                counts={k:final[k] for k in ("offered","issued","completed","missed","errors","timeouts")},
                validation=result)


def capture(routes,root,r,deadline):
    from sphere16k_routes_live import require
    scope=dict(routes.scope(r),stage=routes.stages[r],op="archive")
    argv=routes.python(r,"sphere16k_observe.py",scope,12)
    p=subprocess.run(argv,stdin=subprocess.DEVNULL,capture_output=True,timeout=min(15,deadline-time.monotonic()))
    require(not p.stderr and p.returncode==0 and 0<len(p.stdout)<=CAP,"public endpoint archive")
    with (root/(r+".tar")).open("xb") as f:
        require(f.write(p.stdout)==len(p.stdout),"short archive")
        f.flush()
        os.fsync(f.fileno())
    return sha256(p.stdout).hexdigest()


def verify_cleanup(owner,observed):
    from finite16k_pair import confirm_cleanup,pin
    from sphere16k_routes_live import require
    confirm_cleanup(owner.pair,owner.claims,observed)
    for r,row in observed.items():
        receipt=row["receipts"]
        claim=owner.claims[r]
        final=receipt["owner-final.json"]
        terminal=receipt["unit-"+r+".json"]
        pair=pin(owner.pair)
        require(row["units_absent"] is True and row["control_removed"] is True and receipt["load-entry.claim"]==claim and
                receipt["stop.claim"]==dict(claim_sha256=pin(claim)) and
                terminal["invocation"]==claim["invocation"] and terminal["unit"]==claim["service"]
                and terminal["role"]==r and terminal["run"]==claim["run"]
                and terminal["SERVICE_RESULT"]=="success" and terminal["EXIT_STATUS"]=="0"
                and terminal["EXIT_CODE"]=="exited" and terminal["tls_cleanup"]=="MATERIAL_REMOVED"
                and terminal["claim_sha256"]==pin(claim) and terminal["pair_sha256"]==pair
                and terminal["observed_ns"]<=row["observed_monotonic_ns"]
                and final["pair_sha256"]==pair and final["reaped"] is True and final["postflight"] is True
                and final["exit"]==0 and final["run"]==claim["run"] and final["role"]==r
                and receipt["traffic-release.claim"]==dict(run=claim["run"],role=r,
                    pair_sha256=pair,traffic_sha256=owner.traffic)
                and receipt["readback.claim"]==dict(run=claim["run"],role=r,
                    transcript_sha256=owner.transcript,native_admission=False),"guest service settlement")


def evidence_pins(data):
    """Check the signed canonical value, then pin the exact peer writer representation."""
    from finite16k_pair import pin
    manifest=data["release-build-manifest"]
    if pin(manifest)!=data["index"]["sha256"]["release-build-manifest.json"]:
        raise ValueError("different runtime build manifest")
    peer=(json.dumps(manifest,indent=2,sort_keys=True,allow_nan=False)+"\n").encode("utf8")
    pins=dict(build_manifest_sha256=sha256(peer).hexdigest(),
              runtime_source_sha=data["config"]["source_sha"],
              client_binary_sha256=data["source"]["binary"]["sha256"],
              server_binary_sha256=data["destination"]["binary"]["sha256"])
    return pins


def settle(root,routes,owner,relay,observed,phases):
    from sphere16k_routes_live import both,require
    from finite16k_pair import pin
    from finite16k_veto import enrolled, verify_receipts
    release=routes.package.check()
    data=release[1]
    session=owner.session
    w=session.watch
    verify_cleanup(owner,observed)
    public=enrolled(release)
    for role in ROLES:
        report=json.loads((root/(role+"-owner-report.json")).read_bytes())
        require(pin(report)==observed[role]["receipts"]["owner-final.json"]["report_sha256"],
                "changed supervision evidence")
        verify_receipts(report,role,owner.pair,owner.traffic,public,owner.veto.sent[role])
    phases.check("cleanup")
    w.check(owner.pair,"cleanup")
    pins=evidence_pins(data)
    save(root/"validation-input.json",dict(relay,config=data["config"],pins=pins,observation=observed))
    report=dict(run=owner.pair["run"],pair_sha256=pin(owner.pair),transcript_sha256=owner.transcript)
    clocks=session.finish(report,phases,lambda item:save(root/"clock-pending.json",item))
    save(root/"clock-rows.json",w.rows)
    save(root/"clock-verification.json",clocks)
    deadline=w.archive_deadline/1e9
    archives=both(lambda r:capture(routes,root,r,deadline))
    proc=subprocess.run([sys.executable,"-IB",str(Path(__file__).resolve()),str(root)],
                        stdin=subprocess.DEVNULL,capture_output=True,timeout=min(20,deadline-time.monotonic()))
    if proc.returncode or proc.stderr or len(proc.stdout)>131072:
        with (root/"validation-error.log").open("xb") as out:
            out.write(proc.stderr[:65536])
        raise ValueError("isolated paired validator refused")
    result=json.loads(proc.stdout)
    require(result["status"]=="CONNECTED_SINGLE16K_EVIDENCE_VERIFIED" and time.monotonic()<deadline,
            "invalid archive settlement")
    return dict(result,clocks=clocks,archive_sha256=archives,independent_cleanup=True,
                traffic_sha256=owner.traffic,**report)


if __name__=="__main__":
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    print(json.dumps(validate(Path(sys.argv[1])),allow_nan=False))
