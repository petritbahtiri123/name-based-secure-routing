"""Two-client Docker fixture. --full adds the Rust destination and registered Connector."""

import base64
import hashlib
import io
import json
import tarfile
import os
from pathlib import Path
import secrets
import subprocess
import sys
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from nbsr.protocol.models import Revocation, RevocationMode, RevocationReason, RevocationTargetType
from nbsr.protocol.schemas import encode_model


def scratch(binary, name):
    # No registry, shell or host bind mount. Only the statically linked test executable.
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w") as archive:
        member = tarfile.TarInfo("lab")
        member.mode = 0o555
        member.size = binary.stat().st_size
        with binary.open("rb") as f:
            archive.addfile(member, f)
    subprocess.run(
        ["docker", "import", "--change", "LABEL nbsr.trial=" + name, "-", name],
        input=data.getvalue(),
        check=True,
        timeout=20,
        stdout=subprocess.PIPE,
    )
    return docker("image", "inspect", name, "--format", "{{.Id}}")


DOMAIN = b"NBSR-S11-LOCAL-ROUTE-FIXTURE-v1"


def require(ok, msg):
    if not ok:
        raise RuntimeError(msg)


def docker(*args):
    return subprocess.check_output(["docker", *args], timeout=20, text=True).strip()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def trial(binary, output, mode, full=False):
    require(mode in ("terminate", "deny"), "choose terminate or deny")
    terminate = mode == "terminate"
    require(not output.exists() and binary.is_file(), "fresh output and Linux test binary required")
    require(docker("context", "show") == "desktop-linux" and not os.getenv("DOCKER_HOST"), "local Docker Desktop only")
    require(
        docker("context", "inspect", "desktop-linux", "--format", "{{.Endpoints.docker.Host}}").startswith("npipe://"),
        "local pipe required",
    )

    name = "s11-sel-" + secrets.token_hex(6)
    events, networks, containers, processes = [], [], {}, {}
    sources = [Path(__file__), *sorted(Path("interop/nbsr-go-peer/wirepeer").glob("stage11*.go"))]
    if full:
        sources += [Path("scripts/stage11_selective_rust.patch"), Path("interop/nbsr-go-peer/connector/stage11_selective_test.go")]
    report = dict(
        source_sha256={p.resolve().relative_to(Path.cwd().resolve()).as_posix(): digest(p.read_bytes()) for p in sources},
        run=name,
        mode=mode,
        status="FAIL",
        full_stage11="BLOCKED",
        image=None,
        scope="Go ingress only, isolated synthetic origin, no Rust B or registration R2",
        source=subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(),
        binary_sha256=digest(binary.read_bytes()),
        events=events,
        cleanup=False,
        clocks="Go time.Since per role, Rust Instant elapsed, Python monotonic_ns for controller/issuer. No cross-clock subtraction. "
        "Post generation gated on observed apply, reset and retry. Unknown uncertainty.",
        uncertainty_ns=None,
        command=sys.argv,
    )

    def send(role, data):
        stream = processes[role].stdin
        stream.write(json.dumps(data).encode() + b"\n")
        stream.flush()

    def read(role):
        line = processes[role].stdout.readline(16384)
        require(line.endswith(b"\n") and line.startswith(b"{"), role + " missing event")
        return json.loads(line)

    def expect(role, event, value=None):
        item = read(role)
        require(item["event"] == event and (value is None or item["value"] == value), role + " expected " + event)
        require(type(item["ns"]) is int and item["ns"] > 0, "missing timestamp")
        events.append(dict(role=role, **item))
        return item["value"]

    def control(role, prefix, *, exact=True):
        line = processes[role].stdout.readline(131073)
        require(line.endswith(b"\n") and len(line) <= 131072, role + " missing " + prefix)
        line = line.rstrip(b"\r\n")
        require(line == prefix.encode() if exact else line.startswith(prefix.encode()), role + " expected " + prefix)
        return line[len(prefix) :]

    def forward(receipt, *, exact=True):
        control("rust", "S4_GO_READ")
        tail = control("connector", receipt, exact=exact)
        processes["rust"].stdin.write(receipt.encode() + tail + b"\n")
        processes["rust"].stdin.flush()

    def mark(event, value):
        events.append(dict(role="controller", event=event, ns=time.monotonic_ns(), value=value))

    label = "nbsr.trial=" + name
    try:
        report["image"] = scratch(binary, name)
        for suffix, subnet in [("front", "17"), ("private", "18")]:
            network = name + "-" + suffix
            networks.append(network)
            docker("network", "create", "--label", label, "--internal", "--subnet", f"10.203.{subnet}.0/24", network)
        roles = [("origin", "18.3"), ("gateway", "17.2"), ("A", "17.3"), ("B", "17.4")]
        if full:
            from scripts.stage6_local_current import render, issue_development_grant

            artifacts = binary.parent
            runtime = "sha256:408fe88047cef61a2087653b0c5255fa51c0f2d6d94ddedd7a2562a9b91a46f6"
            middle = name + "-relay"
            docker("network", "create", "--label", label, "--internal", "--subnet", "10.77.0.0/24", "--gateway", "10.77.0.254", middle)
            roles.extend([("connector", "0.2"), ("rust", "0.1")])
            report.update(
                scope="six local containers, signed test route decision, one native fixture registration",
                full_stage11="FAIL",
                runtime=runtime,
                binaries={f: digest((artifacts / f).read_bytes()) for f in ("connector", "rust-stage3-live", "wirepeer")},
            )
        for role, ip in roles:
            network = networks[int(role == "origin")]
            addr = "10.203." + ip
            flags = ["--entrypoint", "/lab", report["image"], "-test.run=^TestSelectiveRole$", "-test.timeout=50s"]
            if full and role == "gateway":
                seed_path = "vectors/core-v0.2/keys/test-only-session-ed25519-seed.hex"
                seed = output.parent / (name + "-vector")
                with seed.open("xb") as f:
                    f.write(subprocess.check_output(["git", "show", "HEAD:" + seed_path]))
                seed_owned = True
                flags = ["-e", "S11_HOPS=two", "--mount", f"type=bind,src={seed},dst=/test-only-session-ed25519-seed.hex,readonly", *flags]
            if role in ("connector", "rust"):
                network, addr = middle, "10.77." + ip
                executable = artifacts / ("connector" if role == "connector" else "rust-stage3-live")
                mount = ["--mount", f"type=bind,src={executable},dst=/trial,readonly", "--entrypoint", "/trial"]
                if role == "connector":
                    flags = ["-e", "NBSR_STAGE3_TWO_VM=1", *mount, runtime, "-test.run=^TestSelectiveConnector$", "-test.timeout=40s"]
                else:
                    epoch = int(time.time())
                    payload = render(epoch)
                    route = json.loads(payload)["route"]
                    epoch_file = output.with_suffix(".epoch")
                    with epoch_file.open("xb") as f:
                        f.write(payload)
                    report["epoch_hash"] = digest(payload)
                    flags = [
                        "-e",
                        "NBSR_STAGE6_PAIR=vm",
                        "-e",
                        "NBSR_STAGE5_PAIR=vm",
                        "-e",
                        "NBSR_STAGE5_CASE=allow",
                        "-e",
                        "NBSR_STAGE6_CURRENT_SHA256=" + digest(payload),
                        "--mount",
                        f"type=bind,src={epoch_file},dst=/current/epoch.json,readonly",
                        *mount,
                        runtime,
                        "--exact",
                        "selective_pair",
                        "--ignored",
                        "--nocapture",
                        "--test-threads=1",
                    ]

            containers[role] = name + "-" + role
            cid = docker(
                "create",
                "-i",
                "--label",
                label,
                "--pull=never",
                "--name",
                name + "-" + role,
                "--network",
                network,
                "--ip",
                addr,
                "--read-only",
                "--tmpfs",
                "/tmp:rw,noexec,nosuid,size=8m,mode=1777",
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges",
                "--user",
                "65532:65532",
                "--memory=96m",
                "--cpus=0.5",
                "--pids-limit=48",
                "--log-driver=none",
                "-e",
                "NBSR_S11_LOCAL_SELECTIVE=isolated",
                "-e",
                "NBSR_S11_WORKLOAD=fixture",
                "-e",
                "S11_ROLE=" + role,
                "-e",
                "S11_EXPECT=" + (mode if role == "A" else "blind"),
                *flags,
            )
            containers[role] = cid
            if full and role == "gateway":
                docker("network", "connect", "--ip", "10.77.0.3", middle, cid)
            elif (full and role == "connector") or (not full and role == "gateway"):
                docker("network", "connect", "--ip", "10.203.18.2", networks[1], cid)
        for role, cid in containers.items():
            processes[role] = subprocess.Popen(["docker", "start", "-ai", cid], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        if full:
            expected = {
                "A": ["front"],
                "B": ["front"],
                "gateway": ["front", "relay"],
                "rust": ["relay"],
                "connector": ["private", "relay"],
                "origin": ["private"],
            }
            for segment in ("front", "relay", "private"):
                require(docker("network", "inspect", name + "-" + segment, "--format", "{{.Internal}}") == "true", "external network")
            for role, segments in expected.items():
                attached = json.loads(docker("inspect", "--format", "{{json .NetworkSettings.Networks}}", containers[role]))
                require(set(attached) == {name + "-" + seg for seg in segments}, role + " network membership")
            report["internal_networks"] = expected
        expect("origin", "ready", True)
        if full:
            control("rust", "")
            control("rust", "running 1 test")
            cfg = json.loads(control("rust", "test selective_pair ... S4_GO_CONFIG ", exact=False))
            send("connector", cfg)
            forward("STAGE4_REGISTERED session=1")
            control("rust", "PASS REGISTERED")
            mark("registered", 1)
        hello = [read(role) for role in "AB"]
        signer = Ed25519PrivateKey.generate()
        send("gateway", dict(Key=base64.b64encode(signer.public_key().public_bytes_raw()).decode(), Clients=hello))
        clients = report["clients"] = {}
        for role, h in zip("AB", hello, strict=True):
            cfg = read("gateway")
            send(role, cfg)
            if full:
                expect("gateway", "need_hop", role)
                app = json.loads(control("rust", "S4_APP_CONFIG ", exact=False))
                require(app["registered"] and app["allow"] and app["profile"] == "connector-stage6-split-v2", "hop profile")

                def enc(b):
                    return base64.b64encode(b).decode()

                grant = bytes.fromhex(issue_development_grant(epoch))
                send(
                    "gateway",
                    dict(
                        Endpoint=app["endpoint"],
                        Material=[enc(bytes(v)) for v in app["material"]],
                        Grant=enc(grant),
                        Issuer=enc(bytes.fromhex(route["issuer_key"])),
                        Kid=enc(bytes.fromhex(route["issuer_kid"])),
                        Epoch=epoch,
                    ),
                )
                binding = expect("gateway", "bound").split("/")
                require(len(binding) == 3 and binding[2] == digest(grant), "grant correlation")
                control("rust", "S6_CURRENT_GRANT verified=true")
                control("rust", "S6_STREAM_ADMITTED fresh_pop=true stale_proof_rejected=true")
            clients[role] = dict(
                leaf=digest(base64.b64decode(h["Leaf"])),
                proof=digest(base64.b64decode(h["Proof"])),
                grant=digest(base64.b64decode(cfg["Grant"])),
                stream=expect("gateway", "active"),
            )
            if full:
                require(binding[0] == clients[role]["stream"].split("/")[0], "ingress channel")
                clients[role].update(hop_channel=binding[1], hop_grant=binding[2], connector_stream=1 if role == "A" else 5)
        if full:
            control("rust", "SELECTIVE_READY streams=1,5")
        for key in clients["A"]:
            require(clients["A"][key] != clients["B"][key], "shared " + key)
        for role in "AB":
            expect(role, "stream", clients[role]["stream"])
        for n in range(1, 5):
            if n == 3:
                target = bytes.fromhex(clients["A"]["grant"])
                uid = secrets.token_bytes(16)
                record = Revocation(
                    1,
                    uid,
                    DOMAIN,
                    1,
                    RevocationTargetType.ROUTE,
                    target,
                    RevocationMode.TERMINATE_ACTIVE_USE if terminate else RevocationMode.DENY_NEW_USE,
                    1750000100,
                    None,
                    None,
                    RevocationReason.ADMINISTRATIVE,
                )
                signature = signer.sign(DOMAIN + encode_model(record))
                events.append(dict(role="issuer", event="issued", ns=time.monotonic_ns(), value=uid.hex()))
                send(
                    "gateway",
                    dict(
                        Target=list(target),
                        Decision=dict(ID=list(uid), Generation=1, Mode=int(record.mode), Signature=base64.b64encode(signature).decode()),
                    ),
                )
                expect("gateway", "verified", uid.hex())
                expect("gateway", "applied", uid.hex())
                send("A", "applied")
                if terminate:
                    if full:
                        tick, channel = control("rust", "SELECTIVE_REVOKED 1 ", exact=False).split()
                        require(channel.decode() == clients["A"]["hop_channel"], "wrong revoked channel")
                        ns = int(tick)
                        control("rust", "SELECTIVE_REJECTED wrong_channel wrong_grant replay")
                        report["native_rejections"] = ["wrong_channel", "wrong_grant", "replay"]
                        events.append(dict(role="rust", event="revoked", ns=ns, value=1))
                        control("connector", "SELECTIVE_STOP 1")
                        mark("connector_stop_observed", 1)
                    expect("gateway", "cancel_confirmed", clients["A"]["stream"].split("/")[0])
                    expect("A", "remote_reset", 4)
                expect("gateway", "retry_checked", True)
                expect("A", "retry_denied", 8)
                if terminate:
                    expect("origin", "origin_A_eof", True)
            time.sleep(0.25)
            send("origin", n)
            for role in "AB" if n < 3 or not terminate else "B":
                data = f"{role}-{'pre' if n < 3 else 'post'}-{n}\n"
                expect("origin", "produced", data)
                expect("origin", "sent", data)
                expect(role, "received", data)
        send("origin", "finish")
        expect("origin", "origin_counts", {"A": 1, "B": 1})
        if full:
            control("connector", "SELECTIVE_CONNECTOR_DONE")
            control("rust", "SELECTIVE_OWNER_STILL_ELIGIBLE")
            mark("same_registration_eligible", 1)
            forward("loopback_socket_released=", exact=False)
            forward("STAGE4_CLEANED session=1 owner_count=0 socket_released=true")
            forward("SELECTIVE_CONNECTOR_CLEAN")
            control("rust", "S4_GO_EXIT")
            processes["rust"].stdin.write(b"S4_GO_EXIT_OK\n")
            processes["rust"].stdin.flush()
            control("rust", "SELECTIVE_GATEWAY_CLEAN")
            mark("registration_cleanup", 0)
        send("gateway", "finish")
        for role, proc in processes.items():
            require(proc.wait(timeout=5) == 0, role + " exit")
            tail = proc.stdout.read().strip()
            require(b"1 passed; 0 failed" in tail if role == "rust" else tail == b"PASS", role + " test receipt")
        report["status"] = "PASS" if full else "PASS_INGRESS_ONLY"
        if full:
            report["full_stage11"] = "PASS"
    finally:
        clean = True
        for listing, remove in [
            (("ps", "-aq"), ("rm", "-f")),
            (("network", "ls", "-q"), ("network", "rm")),
            (("image", "ls", "-q"), ("image", "rm")),
        ]:
            try:
                query = (*listing, "--no-trunc", "--filter", "label=" + label)
                for owned in docker(*query).splitlines():
                    docker(*remove, owned)
                if docker(*query):
                    clean = False
            except subprocess.SubprocessError:
                clean = False
        for proc in processes.values():
            if proc.poll() is None:
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                    clean = False
        for target in [seed if "seed_owned" in locals() else None, epoch_file if "epoch_hash" in report else None]:
            if target is not None:
                try:
                    target.unlink()
                    if target.exists():
                        clean = False
                except OSError:
                    clean = False
        report["cleanup"] = clean
        if not clean:
            report["status"] = report["full_stage11"] = "FAIL"
        with output.open("x") as out:
            json.dump(report, out, indent=2)
        require(clean, "cleanup not confirmed")


if __name__ == "__main__":
    require(len(sys.argv) == 4 or sys.argv[4:] == ["--full"], "binary output.json deny|terminate [--full]")
    trial(Path(sys.argv[1]).resolve(), Path(sys.argv[2]), sys.argv[3], sys.argv[4:] == ["--full"])
