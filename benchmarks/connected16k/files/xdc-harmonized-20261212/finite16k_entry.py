"""Signed two-role service entry and ExecStopPost for the fixed SPHERE test."""
from contextlib import ExitStack
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import sys
import time
import traceback

from finite16k_guest_runtime import _scope_dir, _persist_once
from finite16k_pair import pin, encode
from finite16k_service import (RUN, ROLES, PACKAGE, MAX_PACKAGE, PROGRAMS, inputs,
                               _owned_file, _selection, _identity, verify_program)
from finite16k_owner import serve, validate_scope, _Progress
from finite16k_release import verified_release, COLLECTOR, PARENT
from finite16k_stop75 import record
from finite16k_deadline import GuestDeadline
from finite16k_traffic import verify_actions
from holder_pipe_transport import HolderPipe

GROUPED="7c83640e6622379ded88f1e00eca902c59671c71113538947d9df1db65169ca4"


def _json(fd,name,limit=16384):
    raw=_owned_file(fd,name,limit)
    data=json.loads(raw)
    if type(data) is not dict or encode(data)!=raw:
        raise ValueError("noncanonical staged object")
    return data


def _directory(stack,path,parent=None):
    fd=os.open(path,os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_RDONLY,dir_fd=parent)
    stack.callback(os.close,fd)
    _scope_dir(fd)
    if parent is not None and os.fstat(fd).st_dev!=os.fstat(parent).st_dev:
        raise ValueError("different state mount")
    return fd


def _progress(selected,output):
    raw=(selected/"scripts/performance/b5_grouped.py").read_bytes()
    if sha256(raw).hexdigest()!=GROUPED:
        raise ValueError("grouped progress validator changed")
    scope={"__name__":"_pinned_grouped"}
    exec(compile(raw,"b5_grouped.py","exec"),scope)
    return _Progress(Path(output),scope["ProgressValidator"](1,1024))


def _release(fd,site):
    files=_json(fd,"runtime-files.json")
    data=inputs(_owned_file(fd,PACKAGE,MAX_PACKAGE))
    release=verified_release(_json(fd,"templates.json",65536),site,files,data,
                             _json(fd,"runtime-release.json"))
    for name,digest in files.items():
        if sha256(_owned_file(fd,name,2097152)).hexdigest()!=digest:
            raise ValueError("different installed runtime module")
    return release


def _retain_report(state,report,role,pair_digest):
    """Preserve counter timing only after the measured child has exited."""
    _scope_dir(state)
    if (report["role"]!=role or report["pair_sha256"]!=pair_digest
            or report["reaped"] is not True or report["postflight"] is not True
            or report["exit"]!=0 or report["counter_trace"]["dropped"]!=0):
        raise ValueError("unsettled counter report")
    raw=encode(report)
    if not 0<len(raw)<=2097152:
        raise ValueError("counter report extent")
    flags=os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_CLOEXEC|os.O_NOFOLLOW
    with os.fdopen(os.open("owner-report.json",flags,0o600,dir_fd=state),"wb") as f:
        if f.write(raw)!=len(raw):
            raise OSError("short counter report")
        f.flush()
        os.fsync(f.fileno())
    os.fsync(state)
    if _owned_file(state,"owner-report.json",2097152)!=raw:
        raise ValueError("changed counter report")
    return sha256(raw).hexdigest()


def entry(role,site,digest=None,readback=None):
    if role not in ROLES:
        raise ValueError("fixed service role required")
    stage=Path(__file__).resolve().parent
    with ExitStack() as stack:
        root=_directory(stack,stage)
        release=_release(root,site)
        _,data,admin,roles=release
        cfg=data["config"][role]
        if (stage!=Path(cfg["build_manifest"]).parent or Path.cwd()!=Path(cfg["checkout"])
                or str(stage)!=roles[role]["control"]):
            raise ValueError("different installed service paths")
        state=_directory(stack,"entry-state",root)
        pair=_json(root,"pair.json")
        actual=pin(pair)
        validate_scope(pair,actual,release)
        pins=pair["administrative"]
        if (pins["admin_sha256"]!=PARENT or pins["release_sha256"]!=admin["release_sha256"]
                or pins["service_sha256"]!=admin["service_sha256"]
                or pins["roles"]!={r:pin(roles[r]) for r in ROLES}
                or pair["collector_sha256"]!=COLLECTOR):
            raise ValueError("unbound native service")
        if digest is None:
            return record(role,pair,state)
        if digest!=actual:
            raise ValueError("wrong staged pair")
        authorization=_json(root,"authorization.json")
        signed=authorization["statement"]
        public=bytes.fromhex(signed["xdc_public"])
        stages=signed["stages"]
        actions=signed["site_authorized_action_hashes"]
        verify_actions(pair,roles,stages,actions,public,admin,authorization)
        if signed["readback_public"]!=readback.hex():
            raise ValueError("different startup key")
        stage_info=_json(root,"stage.json")
        if stage_info!=dict(role=role,run=RUN,pair_sha256=actual,action_sha256=actions[role],
                            xdc_public=readback.hex(),release_sha256=admin["release_sha256"]):
            raise ValueError("wrong role installation")
        if sha256(_owned_file(root,"control.zip",2097152)).hexdigest()!=stages[role]:
            raise ValueError("different signed control archive")
        grant=dict(authorization=authorization,public=public,readback_public=readback,
                   stages=stages,actions=actions)
        window=GuestDeadline(pair["roles"][role])
        window.check("readiness")
        _identity(role,data[role])
        program=Path(cfg["binaries"])/PROGRAMS[role]
        if (program.resolve(strict=True)!=program or program.stat().st_uid!=60002
                or program.stat().st_mode & 0o7777!=0o500
                or verify_program(program,data["release-build-manifest"],role)!=data[role]["binary"]):
            raise ValueError("wrong role binary")
        from finite16k_selection import check_import
        try:
            with _selection(data,pair,role,root,stage) as selected:
                check_import(selected,Path(cfg["checkout"]),sys.executable,data[role]["argv"],role)
                progress=_progress(selected,cfg["output"]) if role=="source" else None
                window.check("readiness")
                link=HolderPipe(sys.stdout.buffer,sys.stdin.buffer)
                report=serve(pair,actual,role,release,link,state,pair["roles"][role]["host_namespaces"],
                             selected,progress,grant)
        except BaseException as failure:
            # Keep bounded structural diagnostics outside the endpoint protocol.
            frames=[[Path(frame.filename).name[:48],frame.lineno,frame.name[:36]]
                    for frame in traceback.extract_tb(failure.__traceback__)[-5:]]
            diagnosis=dict(role=role,pair_sha256=actual,kind=type(failure).__name__[:48],frames=frames,
                           counter_gap=isinstance(failure,ValueError) and str(failure)=="counter coverage gap")
            try:
                _persist_once(state,"owner-error.json",diagnosis,
                              pair["roles"][role]["scope"]["origin_ns"]+119*10**9,time.monotonic_ns)
            except Exception as capture_error:
                failure.add_note("diagnostic failure "+type(capture_error).__name__)
            raise
        receipt=dict(run=RUN,role=role,pair_sha256=actual,report_sha256=_retain_report(state,report,role,actual),
                     reaped=report["reaped"],postflight=report["postflight"],exit=report["exit"])
        _persist_once(state,"owner-final.json",receipt,pair["roles"][role]["scope"]["active_ns"],time.monotonic_ns)
        return report


def main(args):
    if (len(args) not in (4,8) or args[0]!="--site-public"
            or not re.fullmatch("[0-9a-f]{64}",args[1]) or args[3] not in ROLES):
        raise ValueError("expected fixed native service arguments")
    site=bytes.fromhex(args[1])
    if len(args)==4 and args[2]=="--receipt":
        return entry(args[3],site)
    if (len(args)!=8 or args[2::2]!=["--role","--pair-sha256","--xdc-public"]
            or any(not re.fullmatch("[0-9a-f]{64}",k) for k in args[5::2])):
        raise ValueError("wrong live arguments")
    return entry(args[3],site,args[5],bytes.fromhex(args[7]))


if __name__=="__main__":
    main(sys.argv[1:])
