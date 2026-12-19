"""One bounded operator-origin lab run, never a deployment action."""
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import tempfile
import uuid

import validate_config as offline

_IMAGE = "docker.io/library/alpine@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f"
_PORTS = {18761: "A", 18762: "B"}
_REGISTRY = "docs/protocol/registries/federation-v0.1-development.json"
_REGISTRY_SHA256 = "ed880f236a2b4b5e11e281e58c540534e1cd27f7c752d3990291cf1be55c80d0"


def selections(paths):
    if not 1 <= len(paths) <= 2:
        raise offline.ConfigError("select one or two isolated lab configurations")
    result = []
    for path in paths:
        with offline.local_input_path(str(path)).open("rb") as stream:
            raw = stream.read(offline.MAX_CONFIG_BYTES + 1)
        target = offline.parse_configuration(raw).origin.services[0].target
        if target.host != "127.0.0.1" or target.port not in _PORTS:
            raise offline.ConfigError("origin does not select a registered synthetic lab application")
        result.append((target.port, _PORTS[target.port], sha256(raw).hexdigest()))
    return result


def run(root, paths, evidence):
    selected = selections(paths)  # Reject every invalid input before build or startup.
    registry = root / _REGISTRY
    if sha256(registry.read_bytes()).hexdigest() != _REGISTRY_SHA256:
        raise RuntimeError("development registry pin differs")
    context = "desktop-linux" if os.name == "nt" else "default"
    env = {k: v for k, v in os.environ.items() if not k.startswith(("COMPOSE_", "DOCKER_"))}
    env.update(GOOS="linux", GOARCH="amd64", CGO_ENABLED="0", GOWORK="off",
               GOPROXY="off", GOTOOLCHAIN="local", GOFLAGS="")
    cli = ["docker", "--context", context]

    def command(args, *, cwd=root, timeout=20):
        return subprocess.run(args, cwd=cwd, env=env, capture_output=True, stdin=subprocess.DEVNULL,
                              text=True, timeout=timeout, check=True).stdout

    endpoint = command(["docker", "context", "inspect", context, "--format", "{{.Endpoints.docker.Host}}"]).strip()
    if not endpoint.startswith(("npipe:////./pipe/", "unix:///")):
        raise RuntimeError("a local Docker engine is required")
    if command([*cli, "image", "inspect", "--format", "{{.Os}}/{{.Architecture}}", _IMAGE]).strip() != "linux/amd64":
        raise RuntimeError("pinned development image is not installed")
    result = dict(mode="development-lab", config_validated=True, ready=False,
                  references_verified=False, pilot_authorized=False, cases=[])
    with evidence.open("x", encoding="utf-8") as receipt, tempfile.TemporaryDirectory(prefix="nbsr-operator-lab-") as temp:
        scratch = Path(temp)
        binary = scratch / "app.test"
        try:
            command(["go", "test", "-c", "-p=2", "-mod=readonly", "-modfile=roadmap-join.mod",
                     f"-gcflags=all=-trimpath={root}=>/fixture",
                     "-tags=roadmap_fixture,roadmap_join,connector_development,stage6_quic,stage11_quic",
                     "-o", str(binary), "./internal/authority"], cwd=root / "client/nbsr-go-client", timeout=120)
            result["binary_sha256"] = sha256(binary.read_bytes()).hexdigest()
            result["runtime_started"] = False
            for port, alias, revision in selected:
                name = "nbsr-lab-app-" + uuid.uuid4().hex
                case = dict(config_sha256=revision, effective_app=alias, verified_receipt=False)
                result["cases"].append(case)
                labels = ["--label", "nbsr.operator.lab=" + name]
                args = [*cli, "run", "--rm", "--name", name, *labels, "--pull", "never", "--network", "none",
                        "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--user", "65534:65534",
                        "--pids-limit", "48", "--cpus", "1", "--memory", "256m", "--env", "HOME=/tmp",
                        "--env", f"NBSR_ROADMAP_LAB_PORT={port}",
                        "--tmpfs", "/tmp:rw,exec,nosuid,nodev,size=32m,mode=1777",
                        "--mount", f"type=bind,source={binary},target=/app.test,readonly",
                        "--mount", f"type=bind,source={registry},target=/fixture/{_REGISTRY},readonly",
                        "--entrypoint", "/app.test", _IMAGE,
                        "-test.run=^TestRoadmapRunDeclaredApp$", "-test.count=1", "-test.timeout=20s", "-test.v"]
                label = "label=nbsr.operator.lab=" + name
                try:
                    out = command(args, timeout=35).splitlines()
                    result["runtime_started"] = True
                    expected = f"NBSR_LAB_APP app={alias} selected=1 other=0"
                    if "PASS" not in out or sum(line.strip().endswith(expected) for line in out) != 1:
                        raise RuntimeError("application receipt missing")
                    case.update(verified_receipt=True, selected_requests=1, other_requests=0)
                finally:
                    remaining = command([*cli, "ps", "-aq", "--filter", label]).split()
                    if remaining:
                        command([*cli, "rm", "-f", *remaining])
                    case["cleanup_confirmed"] = not command([*cli, "ps", "-aq", "--filter", label]).strip()
                    if not case["cleanup_confirmed"]:
                        raise RuntimeError("lab cleanup unconfirmed")
            result["passed"] = True
        except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
            result.update(passed=False, error=type(exc).__name__)
        finally:
            json.dump(result, receipt, indent=2)
    return result


def recorded_status(session, config_digest, alias, *, export=False):
    """Summarize local reports, not current authority or gateway health."""
    import re

    stage, device, missing = "NOT_STARTED", None, False
    checks = {}
    stages = (
        ("enroll", "LAB_ENROLLED", "ENROLLED", {"application_requests": 0}),
        ("grant", "LAB_GRANT_VERIFIED", "GRANT_REHEARSED", {"application_requests": 1}),
        ("rehearse-revoke", "LAB_SELECTIVE_REVOCATION_VERIFIED", "SELECTIVE_REVOCATION_REHEARSED",
         dict(target_before=1, target_after=0, control_before=1, control_after=1,
              control_same_stream=True, target_reset=True, target_fresh_denied=True, uses_fresh_fixture_grants=True)),
    )
    for step, status, next_stage, fields in stages:
        path = session / f"{step}.json"
        if not os.path.lexists(path):
            missing = True
            continue
        with offline.local_input_path(str(path)).open("rb") as receipt:
            raw = receipt.read(8193)
        if missing or len(raw) > 8192:
            raise offline.ConfigError("invalid lab receipt chain")
        try:
            record = json.loads(raw, object_pairs_hook=offline.closed_pairs, parse_constant=offline.reject_constant)
        except RecursionError as exc:
            raise offline.ConfigError("invalid lab receipt nesting") from exc
        stable = dict(passed=True, ready=False, pilot_authorized=False, mode="development-lab-windows",
                      config_sha256=config_digest, effective_app=alias, status=status)
        if not isinstance(record, dict) or any(
            type(record.get(k)) is not type(v) or record[k] != v for k, v in (stable | fields).items()
        ):
            raise offline.ConfigError("invalid lab receipt")
        candidate = record.get("device_sha256")
        if (not isinstance(candidate, str) or not re.fullmatch(r"[0-9a-f]{64}", candidate)
                or (device is not None and candidate != device)):
            raise offline.ConfigError("lab receipts refer to different devices")
        stage, device = next_stage, candidate
        checks[step] = {key: record[key] for key in fields}
    report = dict(passed=True, mode="development-lab-receipts-only", ready=False, pilot_authorized=False,
                  recorded_stage=stage, effective_app=alias, restart_verified=False)
    if export:
        if stage != "SELECTIVE_REVOCATION_REHEARSED":
            raise offline.ConfigError("export requires a complete lab receipt chain")
        report.update(format="nbsr-lab-evidence-v1", config_sha256=config_digest,
                      receipt_authenticity_verified=False, checks=checks)
    return report


def access(root, action, config, session):
    """Rehearse two explicit actions with synthetic authority on Windows only."""
    import re

    port, alias, config_digest = selections([config])[0]
    config = offline.local_input_path(str(config))
    session = session.absolute()
    if session.parent != config.parent or not re.fullmatch(r"lab-[a-z0-9-]{1,48}", session.name):
        raise offline.ConfigError("session must be a lab-* directory beside the configuration")
    if action in {"status", "export"}:
        return recorded_status(session, config_digest, alias, export=action == "export")
    if os.name != "nt":
        raise RuntimeError("protected lab enrollment storage is Windows-only")
    if sha256((root / _REGISTRY).read_bytes()).hexdigest() != _REGISTRY_SHA256:
        raise RuntimeError("development registry pin differs")

    if action == "enroll":
        session.mkdir(exist_ok=False)
        expected = None
    else:
        with offline.local_input_path(str(session / "enroll.json")).open("rb") as receipt:
            saved = json.loads(receipt.read(8193))
        if (not isinstance(saved, dict) or saved.get("status") != "LAB_ENROLLED"
                or saved.get("config_sha256") != config_digest
                or not re.fullmatch(r"[0-9a-f]{64}", str(saved.get("device_sha256")))):
            raise offline.ConfigError("enrollment receipt does not match this lab configuration")
        expected = saved["device_sha256"]
        if action == "rehearse-revoke":
            with offline.local_input_path(str(session / "grant.json")).open("rb") as receipt:
                granted = json.loads(receipt.read(8193))
            if (not isinstance(granted, dict) or granted.get("status") != "LAB_GRANT_VERIFIED"
                    or granted.get("device_sha256") != expected or granted.get("config_sha256") != config_digest):
                raise offline.ConfigError("a successful grant rehearsal for this device and configuration is required")

    env = {k: v for k, v in os.environ.items() if not k.upper().startswith(("GO", "NBSR_PERSISTED_DEVICE_TEST_"))}
    env.update(GOOS="windows", GOARCH="amd64", CGO_ENABLED="0", GOWORK="off",
               GOPROXY="off", GOSUMDB="off", GOTOOLCHAIN="local",
               NBSR_PERSISTED_DEVICE_TEST_ACTION=action,
               NBSR_PERSISTED_DEVICE_TEST_ROOT=str(session / "NBSR" / "GoClient" / "Enrollment"),
               NBSR_PERSISTED_DEVICE_TEST_APP_PORT=str(port),
               NBSR_PERSISTED_DEVICE_TEST_EXPECTED=expected or "")
    # Exclusive result creation prevents concurrent or repeated grants in one lab session.
    with (session / f"{action}.json").open("x", encoding="utf-8") as receipt:
        output = subprocess.run(
            ["go", "test", "-p=2", "-mod=readonly", "-modfile=roadmap-join.mod",
             "-tags=roadmap_fixture,roadmap_join,connector_development,stage6_quic,stage11_quic",
             "-run=^TestRoadmapPersistedDeviceWorker$", "-count=1", "-timeout=20s", "-v", "./internal/authority"],
            cwd=root / "client/nbsr-go-client", env=env, stdin=subprocess.DEVNULL,
            capture_output=True, text=True, timeout=90, check=True).stdout
        app_hits = 0 if action == "enroll" else 1
        revoke = action == "rehearse-revoke"
        counts = "target_before=1 target_after=0 control_before=1 control_after=1 reset=true fresh_denied=true"
        fields = counts if revoke else f"app={app_hits}"
        pattern = rf"NBSR_PERSISTED {action} device=([0-9a-f]{{64}}) {fields}$"
        digests = [m.group(1) for line in output.splitlines() if (m := re.search(pattern, line))]
        if len(digests) != 1 or (expected is not None and digests[0] != expected):
            raise RuntimeError("persisted device receipt missing or mismatched")
        result = dict(passed=True, ready=False, pilot_authorized=False, mode="development-lab-windows",
                      status={"enroll": "LAB_ENROLLED", "grant": "LAB_GRANT_VERIFIED", "rehearse-revoke": "LAB_SELECTIVE_REVOCATION_VERIFIED"}[action],
                      config_sha256=config_digest, device_sha256=digests[0], effective_app=alias,
                      )
        if revoke:
            result.update(target_before=1, target_after=0, target_reset=True, target_fresh_denied=True,
                          control_before=1, control_after=1, control_same_stream=True,
                          uses_fresh_fixture_grants=True)
        else:
            result["application_requests"] = app_hits
        json.dump(result, receipt, indent=2)
    return result


def terminal(root):
    if os.name != "nt":
        raise RuntimeError("the protected local lab terminal currently requires Windows")
    if sha256((root / _REGISTRY).read_bytes()).hexdigest() != _REGISTRY_SHA256:
        raise RuntimeError("development registry pin differs")
    env = {k: v for k, v in os.environ.items()
           if not k.upper().startswith(("GO", "NBSR_", "DOCKER_", "COMPOSE_"))}
    env.update(GOOS="windows", GOARCH="amd64", CGO_ENABLED="0", GOWORK="off",
               GOPROXY="off", GOSUMDB="off", GOTOOLCHAIN="local")
    cwd = root / "client/nbsr-go-client"
    with tempfile.TemporaryDirectory(prefix="nbsr-operator-terminal-") as tmp:
        worker = Path(tmp) / "fixture.exe"
        subprocess.run(
            ["go", "test", "-c", "-p=2", "-mod=readonly", "-modfile=roadmap-join.mod",
             "-tags=roadmap_fixture,roadmap_join,connector_development,stage6_quic,stage11_quic",
             "-o", str(worker), "./internal/authority"], cwd=cwd, env=env, stdin=subprocess.DEVNULL,
            capture_output=True, timeout=60, check=True,
        )
        env["NBSR_OPERATOR_TERMINAL_WORKER"] = "1"
        subprocess.run([str(worker), "-test.run=^TestRoadmapOperatorTerminalWorker$", "-test.timeout=70s"],
                       cwd=cwd, env=env, timeout=73, check=True)


def live_enrollment_terminal(root):
    """Run one build-tagged loopback fixture; never attaches to an installation."""
    if sha256((root / _REGISTRY).read_bytes()).hexdigest() != _REGISTRY_SHA256:
        raise RuntimeError("development registry pin differs")
    env = {k: v for k, v in os.environ.items()
           if not k.upper().startswith(("GO", "NBSR_", "DOCKER_", "COMPOSE_"))}
    env.update(GOWORK="off", GOPROXY="off", GOSUMDB="off", GOTOOLCHAIN="local", GOMAXPROCS="2")
    cwd = root / "interop/nbsr-go-peer"
    tags = "connector_development,stage6_quic,stage11_quic,roadmap_join,roadmap_fixture,nbsr_live_enrollment_lab"
    with tempfile.TemporaryDirectory(prefix="nbsr-live-enrollment-lab-") as tmp:
        worker = Path(tmp) / ("lab.exe" if os.name == "nt" else "lab")
        build = subprocess.run(
            ["go", "test", "-c", "-p=2", "-mod=readonly", "-tags=" + tags,
             "-o", str(worker), "./wirepeer"],
            cwd=cwd, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=75, check=False,
        )
        if build.returncode:
            print("The offline live enrollment fixture did not build.", file=sys.stderr)
            raise RuntimeError("offline fixture build failed")
        env["NBSR_LIVE_ENROLLMENT_LAB_WORKER"] = "1"
        subprocess.run(
            [str(worker), "-test.run=^TestLiveEnrollmentTerminalWorker$", "-test.timeout=160s"],
            cwd=cwd, env=env, timeout=165, check=True,
        )


def signed_start_quic(root):
    """Run only the synthetic, loopback signed-start/QUIC test, never start."""
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith(("GO", "NBSR_", "DOCKER_", "COMPOSE_"))}
    env.update(GOWORK="off", GOPROXY="off", GOSUMDB="off", GOTOOLCHAIN="local", GOMAXPROCS="2")
    report = subprocess.run(
        ["go", "test", "-p=2", "-mod=readonly", "-modfile=roadmap-join.mod",
         "-tags=roadmap_fixture,roadmap_join,connector_development,stage6_quic,stage11_quic",
         "-run=^TestRoadmapSignedStartupWithQUIC$", "-count=1", "-timeout=25s", "-v", "./internal/authority"],
        cwd=root / "client/nbsr-go-client", env=env, stdin=subprocess.DEVNULL,
        capture_output=True, text=True, timeout=80, check=True,
    ).stdout
    lines = report.splitlines()
    marker = "NBSR_LOCAL_SIGNED_QUIC before=1,1 after=0,1 stale=no_bind cleanup=confirmed"
    if (sum(line.strip().endswith(": " + marker) for line in lines) != 1
            or sum(line.startswith("--- PASS: TestRoadmapSignedStartupWithQUIC (") for line in lines) != 1):
        raise RuntimeError("signed-start QUIC receipt missing")
    return dict(passed=True, mode="isolated-signed-start-quic", ready=False, pilot_authorized=False,
                before={"A": 1, "B": 1}, after={"A": 0, "B": 1}, stale_policy_rejected_before_bind=True,
                cleanup_confirmed=True)


def restart(root):
    """Verify the synthetic lab's separate gateway processes and origin counts."""

    env = {k: v for k, v in os.environ.items() if not k.upper().startswith(("GO", "NBSR_", "DOCKER_", "COMPOSE_"))}
    env.update(GOWORK="off", GOPROXY="off", GOSUMDB="off", GOTOOLCHAIN="local")
    output = subprocess.run(
        ["go", "test", "-mod=readonly", "-p=2", "-count=1", "-timeout=45s", "-v",
         "-tags=connector_development,stage6_quic,stage11_quic,roadmap_join,roadmap_restart_lab",
         "-run=^TestRoadmapLabRestart", "./wirepeer"],
        cwd=root / "interop/nbsr-go-peer", env=env, stdin=subprocess.DEVNULL,
        capture_output=True, text=True, timeout=85, check=True,
    ).stdout
    return restart_receipt(output)


def restart_receipt(output):
    import re

    marker = r"NBSR_LAB_RESTART first_pid=([1-9][0-9]*) second_pid=([1-9][0-9]*) before=1,1 after=0,1 A=denied unavailable=listeners_closed stale=listeners_closed authority_pid=([1-9][0-9]*) recovered_authority_pid=([1-9][0-9]*)$"
    matches = [m.groups() for line in output.splitlines() if (m := re.search(marker, line))]
    if len(matches) != 1 or len(set(matches[0])) != 4:
        raise RuntimeError("lab restart receipt missing")
    return dict(passed=True, mode="isolated-restart-rehearsal", ready=False, pilot_authorized=False,
                lab_restart_verified=True, lab_authority_process_restart_verified=True, authority_restart_verified=False,
                before=dict(A=1, B=1), after=dict(A=0, B=1), explicit_revocation=True,
                unavailable_authority_kept_listeners_closed=True, stale_authority_kept_listeners_closed=True)


def restart_docker(root):
    """Run enrollment and restart against the same synthetic grant in local Docker."""
    import re

    registry = root / _REGISTRY
    if sha256(registry.read_bytes()).hexdigest() != _REGISTRY_SHA256:
        raise RuntimeError("development registry pin differs")
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith(("GO", "NBSR_", "DOCKER_", "COMPOSE_"))}
    env.update(GOOS="linux", GOARCH="amd64", CGO_ENABLED="0", GOWORK="off", GOPROXY="off",
               GOSUMDB="off", GOTOOLCHAIN="local")
    context = "desktop-linux" if os.name == "nt" else "default"
    cli = ["docker", "--context", context]

    def run(args, *, cwd=root, timeout=15):
        return subprocess.run(args, env=env, cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True,
                              text=True, timeout=timeout, check=True).stdout

    endpoint = run([*cli, "context", "inspect", context, "--format", "{{.Endpoints.docker.Host}}"]).strip()
    if not endpoint.startswith("npipe:////./pipe/" if os.name == "nt" else "unix:///"):
        raise RuntimeError("local Docker engine required")
    name = "nbsr-lab-restart-" + uuid.uuid4().hex
    label = "nbsr.operator.restart=" + name
    with tempfile.TemporaryDirectory(prefix="nbsr-enrolled-restart-") as temp:
        binary = Path(temp) / "operator.test"
        run(["go", "test", "-c", "-p=2", "-mod=readonly", "-modfile=roadmap-join.mod",
             f"-gcflags=all=-trimpath={root}=>/fixture",
             "-tags=roadmap_fixture,roadmap_join,connector_development,stage6_quic,stage11_quic,roadmap_restart_lab",
             "-o", str(binary), "./internal/authority"], cwd=root / "client/nbsr-go-client", timeout=120)
        try:
            output = run([*cli, "run", "--rm", "--name", name, "--label", label, "--pull", "never",
                          "--network", "none", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                          "--user", "65534:65534", "--pids-limit", "64", "--cpus", "1", "--memory", "256m",
                          "--env", "HOME=/tmp", "--tmpfs", "/tmp:rw,exec,nosuid,nodev,size=32m,mode=1777",
                          "--mount", f"type=bind,source={binary},target=/operator.test,readonly",
                          "--mount", f"type=bind,source={registry},target=/fixture/{_REGISTRY},readonly",
                          "--entrypoint", "/operator.test", _IMAGE, "-test.run=^TestRoadmapDockerRegisteredGrantRestart$",
                          "-test.timeout=45s", "-test.v"], timeout=65)
        finally:
            containers = [*cli, "ps", "-aq", "--filter", "label=" + label]
            if run(containers).strip():
                run([*cli, "rm", "-f", name])
            if run(containers).strip():
                raise RuntimeError("owned lab Docker container cleanup unconfirmed")

    report = restart_receipt(output)
    enroll = re.findall(r"acquired a signed authority RouteGrant; grant_sha256=([0-9a-f]{64}) payload_bytes=", output)
    restart_hash = re.findall(r"NBSR_DOCKER_ENROLLED_RESTART same_grant=([0-9a-f]{64})\b", output)
    if len(enroll) != 1 or enroll != restart_hash:
        raise RuntimeError("enrollment/restart grant binding not proven")
    return dict(report, environment="local-docker-no-external-network", same_enrolled_grant=True,
                enrolled_grant_sha256=enroll[0], cleanup_confirmed=True)
