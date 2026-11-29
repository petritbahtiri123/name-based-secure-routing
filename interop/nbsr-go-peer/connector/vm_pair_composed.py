"""Explicit Go/Rust native-provider control profile; no application relay."""
import hashlib
import json
import re
import vm_pair_stage3 as native
PROFILE = "connector-stage3-composed-control-v1"
CASES = ("allow", "proof-clock-loss", "renew-clock-loss", "bad_exporter", "r2-controller", "r2-normal", "r2-emergency")
BINARY = "rust-stage3-live"
TEST = "native_go_rust_commissioned_control"
INPUTS = native.INPUTS + ("interop/nbsr-go-peer/connector", "interop/nbsr-go-peer/internal/cbor", "interop/nbsr-go-peer/go.mod", "interop/nbsr-go-peer/go.sum")

def receipt(repo, artifacts, case):
    if case not in CASES:
        raise ValueError("unselected composed case")
    head, files = native.source_inventory(repo, INPUTS)
    names = json.loads((artifacts / "test-inventory.json").read_text())
    if type(names) is not list or names != sorted(set(names)) or TEST not in names or not all(type(n) is str and re.fullmatch(r"[A-Za-z0-9_:]+", n) for n in names):
        raise ValueError("native test inventory")
    return {"profile": PROFILE, "case": case, "source_commit": head, "source_sha256": files,
            "artifacts": {name:hashlib.sha256((artifacts/name).read_bytes()).hexdigest() for name in ("go-connector",BINARY)},
            "selected_test":TEST,"excluded_component_tests":len(names)-1,"test_inventory":names,
            "synthetic_authority":True,"native_governing_verifier":True,"ready":"NOT_ESTABLISHED",
            "scope":"real inter-host Go/Rust control and TLS exporter; commissioned role/time inputs are fixtures; no application relay"}

def check(repo, artifacts, case):
    expected=receipt(repo,artifacts,case)
    if json.loads((artifacts/"manifest.json").read_text())!=expected:
        raise ValueError("composed artifact provenance mismatch")
    return expected

def handoff(line, case):
    if not line.startswith(b"STAGE3_HANDOFF ") or len(line)>128*1024:
        raise ValueError("missing private handoff")
    raw=line[len(b"STAGE3_HANDOFF "):]; cfg=json.loads(raw)
    if set(cfg)!={"Endpoint","Case","Now","CA","Cert","Key","ServerKey","Request"} or cfg["Case"]!=case or cfg["Now"]!=1750000100:
        raise ValueError("handoff fixture binding")
    match=re.fullmatch(r"10\.77\.0\.1:([0-9]+)",cfg["Endpoint"])
    if not match or not 1024<=int(match[1])<=65535:
        raise ValueError("handoff endpoint scope")
    for key in ("CA","Cert","Key","ServerKey","Request"):
        if type(cfg[key]) is not list or not 1<=len(cfg[key])<=16384 or not all(type(v) is int and 0<=v<=255 for v in cfg[key]):
            raise ValueError("handoff byte bounds")
    return raw

def execute_tests(vm, manifest):
    case=manifest["case"]
    if vm.remaining(35) < 30:
        raise TimeoutError("insufficient remaining control-trial budget")
    seconds=max(1,int(vm.remaining(35))-4)
    cp,cq=vm.start("client",f"printf 'STAGE3_CLIENT_READY\n'; export NBSR_CONNECTOR_STAGE3=1 NBSR_STAGE3_TWO_VM=1; timeout --kill-after=3s {seconds}s ./go-connector '-test.run=^TestStage3ComposedProcess$' -test.count=1 -test.timeout=30s")
    if next(vm.each(cq,12),None)!=b"STAGE3_CLIENT_READY":
        raise ValueError("client not ready")
    seconds=max(1,int(vm.remaining(30))-4)
    sp,sq=vm.start("server",f"TMPDIR={vm.ROOT}/fixture-tmp NBSR_STAGE3_CASE={case} NBSR_STAGE3_TWO_VM=1 timeout --kill-after=3s {seconds}s ./{BINARY} --exact {TEST} --ignored --nocapture --test-threads=1")
    lines=vm.each(sq,25)
    for line in lines:
        if line.startswith(b"STAGE3_HANDOFF "):
            vm.write(cp,handoff(line,case)+b"\n");cp.stdin.close();break
        if line not in (b"",b"running 1 test",b"test "+TEST.encode()+b" ... "):
            raise ValueError("unexpected server preface")
    else:
        raise ValueError("missing handoff")
    seen=set()
    for line in vm.each(cq,20):
        if re.fullmatch(rb"loopback_socket_released=10\.77\.0\.2:[0-9]+",line): event="socket"
        elif line==b"STAGE3_CONNECTOR_PASS owner_count=0 socket_released=true gateway_policy=supplied_fixture":event="owner"
        elif line==b"PASS":event="passed"
        elif not line:continue
        else:raise ValueError("unexpected connector result; diagnostics suppressed")
        if event in seen:raise ValueError("duplicate connector receipt")
        seen.add(event)
    if cp.wait(timeout=vm.remaining(3))!=0 or seen!={"socket","owner","passed"}:
        raise ValueError("connector result incomplete")
    vm.emit("client composed_control_pass owner_count=0 socket_released=true")
    vm.write(sp,b"STAGE3_CONNECTOR_EXIT_0_SOCKET_RELEASED\n");sp.stdin.close()
    seen=set()
    expected=f"STAGE3_CONTROL_PASS case={case} native_authority=true fixture_sources=true real_tls_exporter=true owner_count=0 socket_released=true".encode()
    summary=rb"test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; "+str(manifest["excluded_component_tests"]).encode()+rb" filtered out; finished in [0-9.]+s"
    for line in lines:
        if line==expected:event="control"
        elif re.fullmatch(summary,line):event="summary"
        elif line in (b"",b"ok"):continue
        else:raise ValueError("unexpected gateway result; diagnostics suppressed")
        if event in seen:raise ValueError("duplicate gateway receipt")
        seen.add(event)
    if sp.wait(timeout=vm.remaining(3))!=0 or seen!={"control","summary"}:
        raise ValueError("gateway result incomplete")
    vm.emit(f"server composed_control_pass case={case} native_authority=true real_tls_exporter=true owner_count=0 socket_released=true")
