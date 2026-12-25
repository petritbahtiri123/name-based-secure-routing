"""Build a portable, explicitly lab-only desktop bundle from a verified worker."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import tempfile
import zipfile

SOURCE = Path(__file__).resolve().parent
SOURCES = ("split_pair_shell.py", "desktop_client.py", "pairing_https.py")
MAX_BINARY = 64 * 1024 * 1024
COMMISSIONED_PROFILE = "authority-retention-v3-commissioned32"
HELD_CLIENT_PROFILE = "held-client-control-lab-v1"
HELD_CLIENT_README = """NBSR held desktop client - isolated control-only lab
Requires Python 3.12-3.14 with Tk and a private per-device OS-protected root.
The exact binary hash must be independently verified by the trusted supervisor.
Use HeldDesktopControlBackend from held_desktop_control.py with canonical
public pairing and active source commissioning, separate device identity.
No operator credentials, shared device keys, source server or application
URL are bundled. Grant status is control-only, not an application receipt.
No live browser/application stream, restart, production or pilot authorization.
"""
HELD_CLIENT_FILES = ("desktop_client.py", "held_desktop_control.py", "pairing_https.py")

def _held_client_worker(platform):
    return "nbsr-commissioned-client-lab.exe" if platform == "windows-amd64" else "nbsr-commissioned-client-lab"

def _held_client_metadata(base_commit, source_snapshot_sha256):
    return dict(role="held-client", profile=HELD_CLIENT_PROFILE,
                base_commit=base_commit, source_snapshot_sha256=source_snapshot_sha256,
                candidate_dirty=True, control_only=True, application_verified=False,
                restart_supported=False)

COMMISSIONED_MODE = "isolated-commissioned-source-lab"
COMMISSIONED_WORKER = "nbsr-commissioned-source-lab"
COMMISSIONED_README = """NBSR commissioned source worker - isolated pre-enrolled lab only

Linux amd64, user-scoped systemd-creds and a private 0700 local profile
directory on a supported filesystem are required. No Go compiler or repository
is required to execute the standalone binary. No gateway or GUI is included.
This package alone does not implement live pairing, operator authentication,
persistent restart, upgrades or a controlled pilot. Do not use for production.
The trusted same-user lab launcher must verify the externally pinned archive
and worker SHA-256, then use the exact profile and inherited private pipes.
Provisioning emits public pins only: no raw-key fallback, no automatic rotation.
The worker refuses arbitrary listeners, missing pipes, wrong roles/profiles,
and stale/partial profile roots. It denies initial enrollment.
The one-use working directory is outside the extracted executable package.
Only a trusted preverified roster, not an IP/name/code, can be commissioned.
The worker's runtime is bounded to a ten-minute lab session.
No network topology, keys, credentials, grants or deployment config is bundled.
"""


COMMISSIONED_GATEWAY_MODE = "isolated-commissioned-gateway-lab"
COMMISSIONED_GATEWAY_WORKER = "nbsr-commissioned-gateway-lab"
COMMISSIONED_GATEWAY_README = """NBSR commissioned gateway worker - isolated pre-enrolled lab only

Linux amd64, user-scoped systemd-creds and a private 0700 local profile
directory on a supported filesystem are required. No Go compiler or repository
is required to execute the standalone binary. No source or GUI is included.
This package alone does not implement live pairing, operator authentication,
persistent restart, upgrades or a controlled pilot. Do not use for production.
The trusted same-user lab launcher must verify the externally pinned archive
and worker SHA-256, then use the exact profile and inherited private pipes.
Create-only provisioning emits distinct gateway receipt and TLS public pins.
No source, issuer or operator private key is accepted by this gateway.
The worker requires a signed source roster and explicit loopback endpoints.
The one-use working directory is outside the extracted executable package.
The worker's runtime is bounded to a ten-minute lab session.
No network topology, keys, credentials, grants or deployment config is bundled.
"""
COMMISSIONED_PAIR_MODE = "isolated-commissioned-pair-lab"
COMMISSIONED_PAIR_WORKER = "nbsr-commissioned-pair-lab"
COMMISSIONED_PAIR_README = """NBSR commissioned pair supervisor - isolated pre-enrolled lab only

Linux amd64, private inherited FIFO control and separately pinned source and
gateway packages are required. No repository or Go compiler is required.
Provide only a trusted public roster, explicit scoped route and create-only
private profile roots. No network administration listener, raw signing keys,
automatic fallback, production or pilot authorization is included.
The trusted launcher must externally pin each archive and worker SHA-256.
The ten-minute lab session is single-use. Live enrollment and restart are
not supported by this package.
"""
COMMISSIONED_LIVE_SOURCE_MODE = "isolated-commissioned-live-source-lab"
COMMISSIONED_LIVE_PAIR_MODE = "isolated-commissioned-live-pair-lab"
COMMISSIONED_LIVE_SOURCE_README = """NBSR commissioned source worker - explicit live enrollment lab only

Linux amd64, user-scoped systemd-creds, independent exact public operator pins,
private inherited control FIFOs and fresh private profile roots are required.
Use only the explicit serve-live operation supplied by the trusted supervisor.
Pairing is TLS1.3/h2 with proof-of-possession and mTLS; an authenticated admin
must freeze the verified bounded roster before any gateway commission.
Application grants and revocation require signed active operator control.
This archive contains no private keys or deployment configuration.
No persistent restart, GUI, production, or pilot authorization is included.
"""
COMMISSIONED_LIVE_PAIR_README = """NBSR commissioned pair supervisor - explicit live enrollment lab only

Requires Linux amd64 and separately verified live source and gateway packages.
Use source_live; send signed enrollment commands and freeze the verified roster
before starting the single gateway. Use signed live_admin and close_live.
The supervisor never holds device or operator signing keys.
No static-mode fallback is part of the live lifecycle. No keys or config bundled.
No persistent restart, GUI, production, or pilot authorization is included.
"""
COMMISSIONED_HELD_SOURCE_README = """NBSR held source worker - isolated lab only
Use explicit provision-independent and serve-live-independent, five protected
source keys and separate independent worker pins/private FIFOs. A controlled
recover-independent operation restores only the verified identity and
quarantines authorization: signed deny-only TLS, no old grant/session reuse,
no recommission or supported service restart. Requires exact external holder
pin and canonical signed record. No GUI, production or pilot authorization.
"""
COMMISSIONED_HELD_PAIR_README = """NBSR held pair supervisor - isolated lab only
Use source_live_independent_held with four separately pinned Linux amd64
role packages and distinct private same-user roots, including the external
holder outside source/gateway/independent rollback roots. Use signed
live_admin and close_live_held. A controlled close returns the exact holder
pin; retain it independently. No normal service restart, GUI or production.
"""
COMMISSIONED_INDEPENDENT_README = """NBSR independent retention worker - isolated lab only
Use retention-independent-lab-v1, provision and serve through private FIFOs,
with protected anchor/clock keys and separately retained exact signed head.
Same-host laboratory trust only: no independent physical clock/storage or
production claim. No keys, network listener, gateway or GUI bundled.
"""
COMMISSIONED_HELD_ROLES = frozenset({"commissioned-held-source", "commissioned-held-pair", "commissioned-independent"})
COMMISSIONED_LIVE_ROLES = frozenset({"commissioned-live-source", "commissioned-live-pair", "commissioned-held-source", "commissioned-held-pair"})

def _commissioned_metadata(role):
    result = dict(profile="retention-independent-lab-v1" if role == "commissioned-independent" else COMMISSIONED_PROFILE,
                  live_enrollment=role in COMMISSIONED_LIVE_ROLES, restart_supported=False)
    if role in COMMISSIONED_HELD_ROLES:
        result.update(external_retention_holder=True, recovery_quarantine=role == "commissioned-held-source")
    return result


COMMISSIONED_ROLES = {
    "commissioned-source": (COMMISSIONED_MODE, COMMISSIONED_WORKER, COMMISSIONED_README),
    "commissioned-gateway": (COMMISSIONED_GATEWAY_MODE, COMMISSIONED_GATEWAY_WORKER, COMMISSIONED_GATEWAY_README),
    "commissioned-pair": (COMMISSIONED_PAIR_MODE, COMMISSIONED_PAIR_WORKER, COMMISSIONED_PAIR_README),
    "commissioned-live-source": (COMMISSIONED_LIVE_SOURCE_MODE, COMMISSIONED_WORKER, COMMISSIONED_LIVE_SOURCE_README),
    "commissioned-live-pair": (COMMISSIONED_LIVE_PAIR_MODE, COMMISSIONED_PAIR_WORKER, COMMISSIONED_LIVE_PAIR_README),
    "commissioned-held-source": ("isolated-commissioned-held-source-lab", COMMISSIONED_WORKER, COMMISSIONED_HELD_SOURCE_README),
    "commissioned-held-pair": ("isolated-commissioned-held-pair-lab", COMMISSIONED_PAIR_WORKER, COMMISSIONED_HELD_PAIR_README),
    "commissioned-independent": ("isolated-commissioned-independent-lab", "nbsr-commissioned-independent-lab", COMMISSIONED_INDEPENDENT_README),
}


README = """NBSR desktop client â€” isolated lab only

Requires Python 3.12â€“3.14 with Tk installed. Go, SSH and a source checkout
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
ADMIN_README = """NBSR admin shell â€” isolated lab only

Requires Linux, Python 3.12â€“3.14, an owned directory mode 0700. No Go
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
Capacity and explicit peer allowlist are bounded at 32; pending <= capacity.
Only explicit private addresses; shared NAT can use one peer scope. Labels and
source IPs are not authorization identities. No firewall changes are made.
Use ./nbsrctl shell --rbac-policy PATH with separately commissioned kernel UID
policy/socket, or ./nbsrctl shell for explicitly owned laboratory console.
Authorized operator users connect with shell --operator-socket PATH --operator-uid UID.
Commands: pending [PAGE] | get clients [PAGE] | status B | approve B CODE FINGERPRINT | grant B service.example --ttl 30s
| revoke C | receipts | logs | pulse REQUEST_ID (synthetic only). Auditor is read-only.
Group commands: get groups [PAGE], group assign B finance,
grant-group finance service.example --ttl 30s, revoke-group finance.
Assignment alone gives no access. Batch grants apply one signed revision for
eligible enrolled members; previously revoked/expired grants are never revived.
One group per device, one service, disposable lab only.
Use help grant or grant --help for syntax, purpose, role and examples;
help never executes the named command. Use help recover in the recovery role.
Pending shows the device and user claims, not authenticated personal identity.
Use status DEVICE to inspect the full pending fingerprint; confirm it and the code
independently with the requesting user before approval; grant separately. The
optional lab --ttl accepts 1-180 seconds and never exceeds credential expiry;
status DEVICE shows the effective grant deadline. Longer entitlements are not implemented.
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


def build_package(platform, binary, expected_sha256, output, *, role="client", multi_client=False,
                  base_commit=None, source_snapshot_sha256=None):
    if type(multi_client) is not bool:
        raise ValueError("explicit package mode required")
    binary, output = Path(binary), Path(output)
    if role not in ("client", "admin", "held-client", *COMMISSIONED_ROLES) or (role not in ("client", "held-client") and platform != "linux-amd64"):
        raise ValueError("unsupported isolated package role")
    if role in COMMISSIONED_ROLES or role == "held-client":
        if multi_client or not isinstance(base_commit,str) or not re.fullmatch(r"[0-9a-f]{40}",base_commit) or not isinstance(source_snapshot_sha256,str) or not re.fullmatch(r"[0-9a-f]{64}",source_snapshot_sha256):
            raise ValueError("commissioned role requires explicit candidate provenance")
    elif base_commit is not None or source_snapshot_sha256 is not None:
        raise ValueError("candidate provenance reserved for commissioned roles")
    if platform not in LAUNCHERS or binary.is_symlink() or not binary.is_file():
        raise ValueError("explicit supported lab worker required")
    if not re.fullmatch(r"[0-9a-f]{64}", expected_sha256) or not 0 < binary.stat().st_size <= MAX_BINARY:
        raise ValueError("bounded verified worker required")
    data = binary.read_bytes()
    if len(data) > MAX_BINARY or hashlib.sha256(data).hexdigest() != expected_sha256 or not binary_matches(platform, data):
        raise ValueError("worker digest or platform mismatch")
    if role in COMMISSIONED_ROLES:
        mode, worker, readme = COMMISSIONED_ROLES[role]
        launcher = worker
        files = {worker:data, "README.txt":readme.encode()}
    elif role == "held-client":
        worker = launcher = _held_client_worker(platform)
        mode = "isolated-held-client-control-lab"
        files = {name: (SOURCE / name).read_bytes() for name in HELD_CLIENT_FILES}
        files.update({worker: data, "README.txt": HELD_CLIENT_README.encode()})
    elif role == "admin":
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
    license_text = (SOURCE.parents[1] / "LICENSE").read_bytes()
    if not license_text.strip():
        raise ValueError("empty project license")
    if len(license_text) > 64<<10:
        raise ValueError("oversized project license")
    files["LICENSE"] = license_text
    manifest = dict(mode=mode, platform=platform, pilot_authorized=False,
                    files={name: hashlib.sha256(value).hexdigest() for name,value in files.items()})
    if role in COMMISSIONED_ROLES:
        manifest.update(role=role, base_commit=base_commit,
                        source_snapshot_sha256=source_snapshot_sha256, candidate_dirty=True,
                        **_commissioned_metadata(role))
    elif role == "held-client":
        manifest.update(**_held_client_metadata(base_commit, source_snapshot_sha256))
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


def _verify_commissioned_package_entries(package, archive_sha256, worker_sha256, base_commit, source_snapshot_sha256, role):
    """Verify externally pinned immutable bytes, exact role/profile and inventory."""
    mode_name, worker_name, expected_readme = COMMISSIONED_ROLES[role]
    path=Path(package)
    if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= MAX_BINARY + (1<<20):
        raise ValueError("invalid package path or size")
    payload=path.read_bytes()
    if len(payload)>MAX_BINARY+(1<<20) or hashlib.sha256(payload).hexdigest()!=archive_sha256:
        raise ValueError("package external digest mismatch")
    with zipfile.ZipFile(io.BytesIO(payload)) as archive:
        entries=archive.infolist()
        bounds={worker_name:MAX_BINARY,"README.txt":8192,"LICENSE":64<<10,"manifest.json":8192}
        if len(entries)!=len(bounds) or {i.filename for i in entries}!=set(bounds):
            raise ValueError("package inventory mismatch")
        for info in entries:
            mode=0o100700 if info.filename==worker_name else 0o100600
            if not 0<info.file_size<=bounds[info.filename] or info.create_system!=3 or (info.external_attr>>16)!=mode or info.flag_bits&1:
                raise ValueError("package entry invalid")
        worker=archive.read(worker_name)
        readme=archive.read("README.txt")
        license_text=archive.read("LICENSE")
        if not license_text.strip():
            raise ValueError("empty project license")
        if not binary_matches("linux-amd64",worker) or hashlib.sha256(worker).hexdigest()!=worker_sha256 or readme!=expected_readme.encode():
            raise ValueError("worker digest, platform or documentation mismatch")
        if not isinstance(base_commit,str) or not re.fullmatch(r"[0-9a-f]{40}",base_commit) or not isinstance(source_snapshot_sha256,str) or not re.fullmatch(r"[0-9a-f]{64}",source_snapshot_sha256):
            raise ValueError("invalid candidate provenance")
        expected=dict(mode=mode_name,platform="linux-amd64",pilot_authorized=False,
                      files={worker_name:worker_sha256,"README.txt":hashlib.sha256(readme).hexdigest(),
                             "LICENSE":hashlib.sha256(license_text).hexdigest()},
                      role=role,base_commit=base_commit,
                      source_snapshot_sha256=source_snapshot_sha256,candidate_dirty=True,
                      **_commissioned_metadata(role))
        if archive.read("manifest.json")!=(json.dumps(expected,indent=2,sort_keys=True)+"\n").encode():
            raise ValueError("manifest role, profile or provenance mismatch")
        return {worker_name:worker, "README.txt":readme, "LICENSE":license_text}


def _verify_commissioned_package(package, archive_sha256, worker_sha256, base_commit, source_snapshot_sha256, role):
    files = _verify_commissioned_package_entries(package, archive_sha256, worker_sha256,
                                                base_commit, source_snapshot_sha256, role)
    return files[COMMISSIONED_ROLES[role][1]]


def verify_commissioned_source_package(package, archive_sha256, worker_sha256, base_commit, source_snapshot_sha256):
    """Return only the externally pinned source-worker bytes, never execute."""
    return _verify_commissioned_package(package, archive_sha256, worker_sha256,
                                       base_commit, source_snapshot_sha256, "commissioned-source")


def verify_commissioned_gateway_package(package, archive_sha256, worker_sha256, base_commit, source_snapshot_sha256):
    """Return only the externally pinned gateway-worker bytes, never execute."""
    return _verify_commissioned_package(package, archive_sha256, worker_sha256,
                                       base_commit, source_snapshot_sha256, "commissioned-gateway")


def verify_commissioned_pair_package(package, archive_sha256, worker_sha256, base_commit, source_snapshot_sha256):
    """Return only the externally pinned supervisor bytes, never execute."""
    return _verify_commissioned_package(package, archive_sha256, worker_sha256,
                                       base_commit, source_snapshot_sha256, "commissioned-pair")


def verify_commissioned_live_source_package(package, archive_sha256, worker_sha256, base_commit, source_snapshot_sha256):
    return _verify_commissioned_package(package, archive_sha256, worker_sha256,
                                       base_commit, source_snapshot_sha256, "commissioned-live-source")


def verify_commissioned_live_pair_package(package, archive_sha256, worker_sha256, base_commit, source_snapshot_sha256):
    return _verify_commissioned_package(package, archive_sha256, worker_sha256,
                                       base_commit, source_snapshot_sha256, "commissioned-live-pair")


def prepare_commissioned_pair_install(root, specs, *, live=False, held=False):
    """Verify every externally pinned role archive before any create-only extraction.

    Linux same-user private lab. This never executes a worker or writes a key.
    A partial installation on I/O failure is deliberately not reused.
    """
    roles = ("source", "gateway", "pair", "independent") if held else ("source", "gateway", "pair")
    if os.name != "posix" or type(live) is not bool or type(held) is not bool or (held and not live) or set(specs) != set(roles):
        raise ValueError("explicit Linux role installation required")
    root = Path(root)
    if not root.is_absolute() or root.resolve(strict=True) != root:
        raise ValueError("private canonical root required")
    root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(root_fd)
        if info.st_uid != os.geteuid() or info.st_mode & 0o7777 != 0o700:
            raise ValueError("private owned root required")
        packages = {}
        package_roles = {role: "commissioned-" + (("held-" if held else "live-") if live and role in ("source", "pair") else "") + role for role in roles}
        for role in roles:
            if len(specs[role]) != 5:
                raise ValueError("exact external pins required")
            packages[role] = _verify_commissioned_package_entries(*specs[role], package_roles[role])
            try:
                os.stat("installed-" + role, dir_fd=root_fd, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                raise ValueError("installation already exists")
        if len({specs[role][2] for role in roles}) != len(roles):
            raise ValueError("role worker hashes must be distinct")
        paths = {}
        for role in roles:
            dirname = "installed-" + role
            name = COMMISSIONED_ROLES[package_roles[role]][1]
            os.mkdir(dirname, 0o700, dir_fd=root_fd)
            fd = os.open(dirname, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root_fd)
            try:
                if os.fstat(fd).st_mode & 0o7777 != 0o700:
                    raise ValueError("private role directory required")
                worker = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o700, dir_fd=fd)
                with os.fdopen(worker, "wb") as stream:
                    stream.write(packages[role][name])
                    stream.flush()
                    os.fsync(stream.fileno())
                worker = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd)
                with os.fdopen(worker, "rb") as stream:
                    st = os.fstat(stream.fileno())
                    if st.st_uid != os.geteuid() or st.st_mode & 0o7777 != 0o700 or st.st_nlink != 1 or hashlib.file_digest(stream, "sha256").hexdigest() != specs[role][2]:
                        raise ValueError("extracted worker pin mismatch")
                # Preserve the exact verified distribution text beside the installed worker.
                for document in ("LICENSE", "README.txt"):
                    document_fd = os.open(document, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=fd)
                    with os.fdopen(document_fd, "wb") as stream:
                        stream.write(packages[role][document])
                        stream.flush()
                        os.fsync(stream.fileno())
                    document_fd = os.open(document, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd)
                    with os.fdopen(document_fd, "rb") as stream:
                        st = os.fstat(stream.fileno())
                        if st.st_uid != os.geteuid() or st.st_mode & 0o7777 != 0o600 or st.st_nlink != 1 or stream.read() != packages[role][document]:
                            raise ValueError("extracted distribution text mismatch")
                os.fsync(fd)
                paths[role] = root / dirname / name
            finally:
                os.close(fd)
        os.fsync(root_fd)
        return paths
    finally:
        os.close(root_fd)



def verify_held_client_package(package, archive_sha256, worker_sha256, base_commit, source_snapshot_sha256, platform):
    """Verify a complete client-only archive without reading any checkout files."""
    if platform not in LAUNCHERS or not re.fullmatch(r"[0-9a-f]{40}", base_commit) or not re.fullmatch(r"[0-9a-f]{64}", source_snapshot_sha256):
        raise ValueError("invalid held client provenance")
    path = Path(package)
    if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= MAX_BINARY + (1<<20):
        raise ValueError("invalid held client archive")
    payload = path.read_bytes()
    if len(payload) > MAX_BINARY+(1<<20) or hashlib.sha256(payload).hexdigest() != archive_sha256:
        raise ValueError("held archive external digest mismatch")
    worker = _held_client_worker(platform)
    bounds = {worker: MAX_BINARY, **{name: 256<<10 for name in HELD_CLIENT_FILES},
              "README.txt": 8192, "LICENSE": 64<<10, "manifest.json": 8192}
    with zipfile.ZipFile(io.BytesIO(payload)) as archive:
        entries = archive.infolist()
        if len(entries) != len(bounds) or {i.filename for i in entries} != set(bounds):
            raise ValueError("held client inventory mismatch")
        for info in entries:
            mode = 0o100700 if info.filename == worker else 0o100600
            if not 0 < info.file_size <= bounds[info.filename] or info.create_system != 3 or info.external_attr>>16 != mode or info.flag_bits&1:
                raise ValueError("invalid held client entry")
        files = {name: archive.read(name) for name in bounds}
    if (not binary_matches(platform, files[worker]) or hashlib.sha256(files[worker]).hexdigest() != worker_sha256
            or files["README.txt"] != HELD_CLIENT_README.encode() or not files["LICENSE"].strip()):
        raise ValueError("held client worker or documentation mismatch")
    expected = dict(mode="isolated-held-client-control-lab",platform=platform,pilot_authorized=False,
                    files={name:hashlib.sha256(value).hexdigest() for name,value in files.items() if name!="manifest.json"},
                    **_held_client_metadata(base_commit, source_snapshot_sha256))
    if files["manifest.json"] != (json.dumps(expected,indent=2,sort_keys=True)+"\n").encode():
        raise ValueError("held client manifest mismatch")
    return files


def prepare_held_client_install(root, spec):
    """Create-only native client extraction; no configuration or key creation."""
    if len(spec) != 6:
        raise ValueError("exact six-field client package provenance required")
    files = verify_held_client_package(*spec)
    platform = spec[-1]
    if (os.name == "nt") != (platform == "windows-amd64"):
        raise ValueError("native client platform required")
    root = Path(root).absolute()
    if root.parent.resolve(strict=True) != root.parent or root.exists() or root.is_symlink():
        raise ValueError("clean canonical client root required")
    root.mkdir(mode=0o700)
    worker = _held_client_worker(platform)
    for name, value in files.items():
        path = root/name
        with path.open("xb") as stream:
            stream.write(value)
            stream.flush()
            os.fsync(stream.fileno())
        if os.name == "posix":
            path.chmod(0o700 if name == worker else 0o600)
        if hashlib.sha256(path.read_bytes()).digest() != hashlib.sha256(value).digest():
            raise ValueError("held client extraction digest mismatch")
    return root/worker


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--platform", choices=tuple(LAUNCHERS), required=True)
    parser.add_argument("--role", choices=("client", "admin", "held-client", *COMMISSIONED_ROLES), default="client")
    parser.add_argument("--multi-client", action="store_true", help="explicit synthetic multi-client lab package")
    parser.add_argument("--worker", type=Path, required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--base-commit")
    parser.add_argument("--source-snapshot-sha256")
    args=parser.parse_args()
    build_package(args.platform,args.worker,args.sha256,args.output,role=args.role,multi_client=args.multi_client,base_commit=args.base_commit,source_snapshot_sha256=args.source_snapshot_sha256)


if __name__=="__main__":
    main()
