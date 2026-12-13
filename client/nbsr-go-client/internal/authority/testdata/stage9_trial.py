"""Orchestrate one isolated Ubuntu SoftHSM test. Run as nobody inside the guest."""
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import secrets
import subprocess as sp
import sys


def check(ok, name):
    if not ok:
        raise RuntimeError(name)


def token(op, kid="", expected="", **changes):
    req = dict(pin=pin, serial=serial, op=op, id=kid)
    req.update(changes)
    p = sp.run(["/usr/bin/python3", "-I", "-B", "stage9_softhsm.py"],
               input=json.dumps(req).encode(), capture_output=True, timeout=4)
    out = json.loads(p.stdout)
    check(out.get("error", "") == expected and p.returncode == int(bool(expected)),
          op + "-" + out.get("error", "unexpected"))
    return out


def report(name, value="ok"):
    print("S9_" + name, value, flush=True)


EXPECTED_TESTS = {
    "TestDeviceSignerLifecycleFixture",
    "TestDeviceSoftHSM",
    "TestDeviceSignerPKCS11Policy",
    "TestDeviceSignerRechecksScopeAndSignature",
    "TestDeviceRuntimeRejectsFallback",
    "TestEnrollmentHTTPClientIndependentlyRejectsWrongIssuerPurposeAndKID",
    "TestClientRuntimeConcurrentInitialEnrollmentHasOneOutboundWinner",
}


def check_go_tests(log):
    passed = re.findall(r"^--- PASS: (Test\S+) ", log, re.M)
    check("--- SKIP" not in log and len(passed) == len(EXPECTED_TESTS)
          and set(passed) == EXPECTED_TESTS, "go-inventory")


def main():
    global pin, serial
    check(os.geteuid() == 65534 and Path.cwd() == Path("/opt/s9"), "guest")
    pin, serial = secrets.token_hex(16).encode().hex(), ""
    serial = token("init")["serial"]
    report("MECHANISMS")
    public = {kid: token("generate", kid)["public"] for kid in ("1904", "1905", "1906")}
    check(len(set(public.values())) == 3, "duplicate-public")
    report("ATTRIBUTES_AND_EXPORT_DENIAL")
    for kid, key in public.items():
        report("KEY_" + kid, sha256(bytes.fromhex(key)).hexdigest())
    token("sign", "1905", "substituted-key", data="01", thumb=sha256(bytes.fromhex(public["1904"])).hexdigest())
    report("SUBSTITUTION_DENIED_BEFORE_SIGN")
    token("probe", "19ff", "missing")
    token("probe", "1904", "token", serial="00" * 16)
    report("MISSING_AND_SUBSTITUTED_TOKEN")
    token("generate", "1907")
    token("duplicate", "1907")
    token("probe", "1907", "ambiguous")
    report("AMBIGUOUS_OBJECT")
    data = json.dumps(dict(pin=pin, serial=serial, public=public)).encode()
    result = sp.run(["./authority.test", "-test.run=^Test(Device|EnrollmentHTTPClientIndependentlyRejectsWrongIssuerPurposeAndKID|ClientRuntimeConcurrentInitialEnrollmentHasOneOutboundWinner)", "-test.v",
                     "-test.count=1", "-test.parallel=2", "-test.timeout=25s"],
                    capture_output=True, input=data, timeout=28)
    # No raw worker output, arguments, provider diagnostics or PINs in receipts.
    log = result.stdout.decode(errors="replace")
    for name in ("ENROLLED", "ACTIVE_REMOVAL", "RESTARTS", "TRANSITIONS"):
        if "S9_" + name in log:
            report(name)
    for line in log.splitlines():
        loc = re.search(r"([a-z0-9_]+\.go:\d+):", line)
        if result.returncode and "authority error" in line:
            report("AUTHORITY", re.search(r"authority error (\d+)", line)[1])
        if loc and result.returncode:
            report("LOCATION", loc[1])
        if line.startswith("--- PASS: Test"):
            report("TEST", line.split()[2])
    check(result.returncode == 0 and
          all("S9_" + name in log for name in ("ENROLLED", "ACTIVE_REMOVAL", "RESTARTS", "TRANSITIONS")), "go")
    check_go_tests(log)
    # Simulate removal with no process or session open. Never touch a host token.
    root = Path("/run/nbsr-stage9/tokens")
    paths = list(root.iterdir())
    check(len(paths) == 1 and paths[0].is_dir() and not paths[0].is_symlink(), "inventory")
    hidden = root.parent / "removed" / "offline"
    paths[0].rename(hidden)
    try:
        token("probe", "1906", "token-count")
    finally:
        hidden.rename(paths[0])
    check(token("probe", "1906")["public"] == public["1906"], "reopen")
    report("REMOVAL_AND_REOPEN")
    report("PASS")


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as exc:
        report("FAIL", str(exc))
        sys.exit(1)
