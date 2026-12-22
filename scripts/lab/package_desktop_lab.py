"""Build a portable, explicitly lab-only desktop bundle from a verified worker."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
import zipfile

SOURCE = Path(__file__).resolve().parent
SOURCES = ("split_pair_shell.py", "desktop_client.py", "pairing_https.py")
MAX_BINARY = 64 * 1024 * 1024
README = """NBSR desktop client — isolated lab only

Requires Python 3.12–3.14 with Tk installed. Go, SSH and a source checkout
are not required on the client. No production or pilot authorization.

IT supplies the public lab-tls.pem (verify its fingerprint out of band) and
client.json with exactly "listen" (private Ubuntu IPv4:port) and "dial"
(the private reachable IPv4:port, same port). Neither file is bundled.
Keep the extracted folder private; do not copy the admin key or worker.
Windows: open NBSR Client.cmd.
Linux: ensure client and nbsr-client are executable, then open ./nbsr-client.
The GUI requests an expiring lab code; IT approves and separately grants.
The test verifies one private HTML copy only. Disconnect closes the client.
The lab server still requires the explicitly approved, scoped private lab path.
"""
ADMIN_README = """NBSR admin shell — isolated lab only

Requires Linux, Python 3.12–3.14, an owned directory mode 0700. No Go
or source checkout needed. Extract, then set worker and nbsrctl mode 0700.
IT provides an explicit admin.json containing only listen, dial, peer
(private IPv4 bind and reachable IPv4:the same nonprivileged port; one
private client IPv4). Also provide the non-sensitive lab-index.html copy,
the lab-tls.pem certificate and private lab-tls.key with mode 0600.
The run directory is single use; do not share its key, profile or evidence.
Only use on the approved private lab path. No firewall changes are made.
Run ./nbsrctl shell for the legacy owner-only lab; help, pending,
approve C CODE, grant C service.example, receipts, revoke C, exit.
For explicit RBAC, provision private operator-rbac.json and a separate owned
socket directory mode 0711; run ./nbsrctl shell --rbac-policy PATH as service
owner. Authorized operator users use nbsrctl shell --operator-socket PATH --operator-uid UID
from trusted public code (not the private admin bundle). Kernel peer UID
is checked per command; service stdin only supports lifecycle exit. Grant is distinct from approval. This is one
synthetic service; no production authority or service registration.
The same operator_cli.py is used as the existing development shell.
"""
MULTI_CLIENT_README = """NBSR desktop client - isolated multi-client synthetic lab only

Requires Python 3.12-3.14 with Tk. No Go, repo or SSH credentials required.
Extract each client into its own private directory. IT supplies its public
lab-tls.pem (verify trusted fingerprint independently) and client.json exactly:
{"mode":"multi-client-lab","listen":"PRIVATE_BIND_IP:PORT","dial":"PRIVATE_DIAL_IP:PORT"}
Use the same explicitly commissioned gateway and port; no unrestricted address.
Windows: NBSR Client.cmd. Linux: chmod 700 client nbsr-client; ./nbsr-client.
Request access, give IT the displayed device label, fingerprint and expiring code.
Approval is NOT authorization. Check access; Open test service only after verified.
For lab continuity, Hold synthetic stream; share the random request ID with IT.
After IT revokes the other device and pulses this ID, Read IT pulse. For the
revoked device, Verify stream reset and Check access to confirm new-use denial.
The browser opens an isolated synthetic page, not a production application.
Disconnect closes this instance. No production or pilot authorization.
"""
MULTI_ADMIN_README = """NBSR admin shell - isolated multi-client synthetic lab only

Extract to an owned directory mode 0700; chmod 700 worker nbsrctl. Provide
admin.json mode 0600 and private lab-tls.key mode 0600, public lab-tls.pem.
Exact admin.json schema (replace synthetic addresses with approved private scope):
{"mode":"multi-client-lab","listen":"192.168.10.2:44333","dial":"10.0.0.12:44333",
 "peers":["10.0.0.13","10.0.0.14"],"capacity":4,"pending_limit":2}
Only explicit private addresses; shared NAT can use one peer scope. Labels and
source IPs are not authorization identities. No firewall changes are made.
Use ./nbsrctl shell --rbac-policy PATH with separately commissioned kernel UID
policy/socket, or ./nbsrctl shell for explicitly owned laboratory console.
Authorized operator users connect with shell --operator-socket PATH --operator-uid UID.
Commands: pending | get clients | status B | approve B CODE | grant B service.example
| revoke C | receipts | logs | pulse REQUEST_ID (synthetic only). Auditor is read-only.
Confirm device identity and code independently before approval; grant separately.
Use two separate client packages; hold both streams, revoke C, then pulse B's
request ID; verify C's remote reset and fresh denial, B's original stream progress
and fresh browser access. Reverse in a NEW private run directory (single use).
The worker serves only a bounded synthetic page; no production/pilot authorization.
"""

ADMIN_LAUNCHER = ('#!/bin/sh\nset -eu\n'
    'base=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)\n'
    'if [ "$#" -eq 5 ] && [ "$1" = shell ] && [ "$2" = --operator-socket ] && [ "$4" = --operator-uid ]; then exec python3 -B "$base/nbsr/operator_cli.py" shell --operator-socket "$3" --operator-uid "$5"; fi\n'
    'if [ "$#" -eq 3 ] && [ "$1" = shell ] && [ "$2" = --rbac-policy ]; then exec python3 -B "$base/nbsr/operator_cli.py" shell --lab-profile "$base/admin.json" --rbac-policy "$3"; fi\n'
    'if [ "$#" -ne 1 ] || [ "$1" != shell ]; then echo "Usage: nbsrctl shell" >&2; exit 2; fi\n'
    'exec python3 -B "$base/nbsr/operator_cli.py" shell --lab-profile "$base/admin.json"\n')
LAUNCHERS = {
    "windows-amd64": ("NBSR Client.cmd",
        '@echo off\r\nsetlocal\r\npython -B "%~dp0split_pair_shell.py" desktop-https-profile "%~dp0client.json"\r\nif errorlevel 1 pause\r\n'),
    "linux-amd64": ("nbsr-client",
        '#!/bin/sh\nset -eu\nbase=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)\nexec python3 -B "$base/split_pair_shell.py" desktop-https-profile "$base/client.json"\n'),
}


def binary_matches(platform, data):
    if platform == "linux-amd64":
        return data[:6] == b"\x7fELF\x02\x01" and data[18:20] == b"\x3e\x00"
    if platform == "windows-amd64" and data[:2] == b"MZ" and len(data) >= 64:
        offset = int.from_bytes(data[60:64], "little")
        return 64 <= offset <= len(data)-6 and data[offset:offset+6] == b"PE\x00\x00\x64\x86"
    return False


def build_package(platform, binary, expected_sha256, output, *, role="client", multi_client=False):
    if type(multi_client) is not bool:
        raise ValueError("explicit package mode required")
    binary, output = Path(binary), Path(output)
    if role not in ("client", "admin") or (role == "admin" and platform != "linux-amd64"):
        raise ValueError("unsupported isolated package role")
    if platform not in LAUNCHERS or binary.is_symlink() or not binary.is_file():
        raise ValueError("explicit supported lab worker required")
    if not re.fullmatch(r"[0-9a-f]{64}", expected_sha256) or not 0 < binary.stat().st_size <= MAX_BINARY:
        raise ValueError("bounded verified worker required")
    data = binary.read_bytes()
    if len(data) > MAX_BINARY or hashlib.sha256(data).hexdigest() != expected_sha256 or not binary_matches(platform, data):
        raise ValueError("worker digest or platform mismatch")
    if role == "admin":
        worker, launcher = "worker", "nbsrctl"
        files = {
            "nbsr/operator_cli.py": (SOURCE.parents[1] / "nbsr/operator_cli.py").read_bytes(),
            "scripts/lab/split_pair_shell.py": (SOURCE / "split_pair_shell.py").read_bytes(),
            "scripts/lab/pairing_https.py": (SOURCE / "pairing_https.py").read_bytes(),
            "scripts/lab/operator_access.py": (SOURCE / "operator_access.py").read_bytes(),
            worker: data, launcher: ADMIN_LAUNCHER.encode(), "README.txt": ADMIN_README.encode(),
        }
        # The same nbsrctl entry point loads the explicitly provisioned lab profile.
        mode="isolated-admin-lab"
        if multi_client:
            files["scripts/lab/multi_pair_shell.py"] = (SOURCE / "multi_pair_shell.py").read_bytes()
            files["README.txt"] = MULTI_ADMIN_README.encode()
            mode="isolated-multi-admin-lab"
    else:
        worker = "client.exe" if platform == "windows-amd64" else "client"
        launcher, launch_text = LAUNCHERS[platform]
        files = {name: (SOURCE / name).read_bytes() for name in SOURCES}
        files.update({worker: data, launcher: launch_text.encode(), "README.txt": README.encode()})
        mode="isolated-desktop-lab"
        if multi_client:
            files["multi_pair_shell.py"] = (SOURCE / "multi_pair_shell.py").read_bytes()
            files["README.txt"] = MULTI_CLIENT_README.encode()
            mode="isolated-multi-client-lab"
    manifest = dict(mode=mode, platform=platform, pilot_authorized=False,
                    files={name: hashlib.sha256(value).hexdigest() for name,value in files.items()})
    files["manifest.json"] = (json.dumps(manifest, indent=2, sort_keys=True)+"\n").encode()
    # Validate the complete archive before promoting it; never replace an existing output.
    with tempfile.TemporaryDirectory(prefix=".nbsr-package-", dir=output.parent) as staging:
        candidate = Path(staging) / "candidate.zip"
        with zipfile.ZipFile(candidate, "x", compression=zipfile.ZIP_DEFLATED, compresslevel=3) as archive:
            for name,value in files.items():
                info=zipfile.ZipInfo(name)
                info.create_system=3
                info.external_attr=(0o100700 if name in (worker,launcher) else 0o100600)<<16
                info.compress_type=zipfile.ZIP_DEFLATED
                archive.writestr(info,value)
        with zipfile.ZipFile(candidate) as archive:
            if set(archive.namelist()) != set(files) or archive.testzip() is not None:
                raise ValueError("package inventory or CRC mismatch")
            for name,value in files.items():
                if hashlib.sha256(archive.read(name)).digest() != hashlib.sha256(value).digest():
                    raise ValueError("package digest mismatch")
        if os.name == "nt":
            candidate.rename(output)  # Windows rename refuses an existing target.
        else:
            os.link(candidate,output)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--platform", choices=tuple(LAUNCHERS), required=True)
    parser.add_argument("--role", choices=("client", "admin"), default="client")
    parser.add_argument("--multi-client", action="store_true", help="explicit synthetic multi-client lab package")
    parser.add_argument("--worker", type=Path, required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args=parser.parse_args()
    build_package(args.platform,args.worker,args.sha256,args.output,role=args.role,multi_client=args.multi_client)


if __name__=="__main__":
    main()
