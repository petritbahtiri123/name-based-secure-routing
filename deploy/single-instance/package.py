"""One supervised local development trial. No VM launcher or deployment mode."""
import argparse
from hashlib import sha256
from ipaddress import ip_network
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import uuid

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
CONNECTOR = ROOT / "interop/nbsr-go-peer/connector"
sys.path[:0] = [str(ROOT), str(HERE), str(CONNECTOR)]

import validate_config as offline  # noqa: E402
import vm_pair_stage5 as pair  # noqa: E402

IMAGE = "nbsr-stage7-development@sha256:e4389520dce8fbce90b9e515ff1b2865b6bd2206c6571df6df4f7bfd6d64b194"
COMPOSE_SHA = "7afb3946d4b9c9760ea27eb3cf99f4e8b274b5bdf306652c93b0954cc9c736dc"
WORKER = "stage5_local.py"
ROLES = {
    "origin": ("origin", [WORKER]),
    "connector": ("client", pair.FILES["client"]),
    "gateway": ("server", [*pair.FILES["server"], pair.DESTINATION]),
    "application": ("application", [WORKER, "go-stage6", "nbsr-client", "nbsr-operator",
                                    *(Path(name).name for name in pair.fixture.CLIENT_INPUTS)]),
}


def require(ok):
    if not ok:
        raise ValueError("development package check failed")


def read_input(path, limit=64 << 20):
    path = offline.local_input_path(str(path))
    require(0 < path.stat().st_size <= limit)
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    require(0 < len(data) <= limit)
    return data


def stage8_pins(previous):
    # Preserve the Stage 6/7 inventories. Only the development connector changed.
    require(previous["go-connector"] == "afafa25c7ec4c1da372ffd7af49f8839162dc189e0c725420dbfcebecc11897c")
    return {**previous, "go-connector": "2c1a022ce4e1b1e246fff25a589fd8a17faa7582ad34c12e0f318e628b2fe866"}


def stage11_pins(previous):
    # Only the opt-in ingress worker and its two hash-bound launchers differ.
    return {**stage8_pins(previous),
            "go-stage6": "9f3a5379bebdc581363eaa904758765bca1eed448f197c3a50627fed5fb1e46e",
            "nbsr-client": "bdaf041b11fec09be51423cd2cbf4f516d61888ef722012f4511cc2fb0b19451",
            "nbsr-operator": "54ada0c8de932afe0965e2affcbde96e3ceb17d4f61a39d2904bd990d34b6a6b"}


def prepare(artifacts, root, stage8=False, *, stage11=False):
    # Only the reviewed executable/public input inventory crosses into the sandbox.
    record = json.loads(read_input(ROOT / "docs/reviews/2026-12-12-stage6-live.json"))
    pins = stage8_pins(record["artifacts"]) if stage8 else record["artifacts"]
    if stage11:
        pins = stage11_pins(record["artifacts"])
    require(record["profile"] == pair.LIVE and set(pins) == {f for _, names in ROLES.values() for f in names})
    hashes = {}
    for role, (_, files) in ROLES.items():
        folder = root / role
        folder.mkdir(mode=0o755)
        if os.name != "nt":
            folder.chmod(0o755)
        for name in files:
            source = CONNECTOR / name if name == WORKER else artifacts / name
            raw = read_input(source)
            actual = sha256(raw).hexdigest()
            if name != WORKER:
                require(actual == pins[name])
            require(hashes.setdefault(name, actual) == actual)
            target = folder / name
            target.write_bytes(raw)
            if os.name != "nt":
                target.chmod(0o555 if name in ("go-connector", "origin-connector", "go-stage6",
                                              "nbsr-client", "nbsr-operator", "rust-stage3-live") else 0o444)
    generator = "scripts/stage6_local_current.py"
    require(sha256(read_input(ROOT / generator).replace(b"\r\n", b"\n")).hexdigest() == record["sources"][generator])
    rows = json.loads(read_input(ROOT / "crates/nbsr-transport/tests/fixtures/connector_registered_r2_native.json"))
    require([row["mode"] for row in rows["rows"]] == [1, 2, 3])
    pair.fixture.check_public_fixture(root / "application")
    pair.check_destination(root / "gateway")
    spec = read_input(HERE / "compose.yaml", 65536).replace(b"\r\n", b"\n")
    require(sha256(spec).hexdigest() == COMPOSE_SHA)
    (root / "compose.yaml").write_bytes(spec)
    return hashes


def check_pools(spec, existing):
    planned = [ip_network(config["subnet"]) for net in spec["networks"].values()
               for config in net["ipam"]["config"]]
    require(len(planned) == 2 and not planned[0].overlaps(planned[1]))
    for config in existing:
        if config.get("Subnet"):
            require(not any(pool.overlaps(ip_network(config["Subnet"])) for pool in planned))


# These are fixture shutdown bounds, never a change to protocol lease/grace.
STOP_SECONDS = 15
DRAIN_SECONDS = 5
CHILDREN = {"operator": "application", "client": "application", "adapter": "connector"}

# Runs only inside a container identified by this trial's immutable ID.
# A pidfd ties both the signal and the exit observation to the same process.
INTERRUPT_CHILD = """
import os, select, signal, sys
from pathlib import Path
name = sys.argv[1]
target = {'operator': b'-test.run=^TestStage6DevelopmentOperator$',
          'client': b'-test.run=^TestStage6PairRelay$', 'adapter': b'./origin-connector'}[name]
matches = []
for path in Path('/proc').glob('[0-9]*/cmdline'):
    try:
        fd = os.pidfd_open(int(path.parent.name))
        args = path.read_bytes().split(b'\\0')
        if (args[0] == target if name == 'adapter' else target in args):
            matches.append(fd)
        else:
            os.close(fd)
    except (ProcessLookupError, FileNotFoundError):
        continue
fd, = matches
signal.pidfd_send_signal(fd, signal.SIGKILL)
if not select.select([fd], [], [], 2)[0]:
    raise SystemExit(2)
print('child-exited')
"""


class StartupInterrupted(Exception):
    """The isolated origin started, but no producer was launched."""


def verify_client_failure(queue):
    # Require EOF and complete capture. A timed-out reader is not proof of denial.
    for line in pair.vm.each(queue, 2):
        require(not line.startswith((b"S7_CLIENT status=200", b"S6_CLIENT_PASS")))


class InterruptionVerified(Exception):
    pass


class Lifecycle:
    def __init__(self, report, workers, ids, docker, fault):
        self.report, self.workers, self.ids = report, workers, ids
        self.docker, self.fault = docker, fault
        self.origin, self.queue = workers["origin"]
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self.watch = None
        report.update(readiness=[], interruption=fault)
        self.transition(False, "startup")

    def transition(self, ready, reason):
        self.report["ready"] = ready
        self.report["readiness"].append(dict(ready=ready, reason=reason))
        pair.vm.emit(("READY " if ready else "NOT_READY ") + reason)

    def begin(self, label):
        require(not self.report["ready"])
        if self.watch:
            self.watch.join(timeout=1)
            require(not self.watch.is_alive())
        require(pair.s4.next_receipt(self.queue) == f"S7_LISTEN {label}".encode())

    def monitor(self, epoch, until):
        while not self.stop.wait(0.02):
            if not 0 <= time.time() - epoch < 24 or time.monotonic() >= until:
                self.withdraw("expired")
            elif any(p.poll() is not None for p, _ in self.workers.values()):
                self.withdraw("role_exit")

    def withdraw(self, reason):
        with self.lock:
            self.stop.set()
            if self.report["ready"]:
                self.transition(False, reason)

    def admitted(self, label, epoch):
        # Invoked only after persisted freshness, second registration,
        # verified grant and native guarded stream admission in this case.
        remaining = epoch + 24 - time.time()
        require(0 < remaining <= 24 and not self.report["ready"])
        require(all(p.poll() is None for p, _ in self.workers.values()))
        self.stop.clear()
        self.transition(True, "authenticated_stream")
        self.watch = threading.Thread(target=self.monitor, args=(epoch, time.monotonic() + remaining), daemon=True)
        self.watch.start()
        if label == "allow":
            require(pair.s4.next_receipt(self.queue) == b"S7_PENDING")
            require(self.report["ready"])
            if self.fault:
                self.interrupt()
            pair.vm.write(self.origin, b"reply\n")

    def sink(self):
        require(not self.report["ready"])
        pair.vm.write(self.origin, b"end\n")
        return pair.s4.next_receipt(self.queue)

    def interrupt(self):
        self.started = time.monotonic()
        self.report["pending_request"] = True
        target = self.fault
        if target in CHILDREN:
            role = CHILDREN[target]
            result = self.docker("exec", self.ids[role], "python3", "-I", "-c", INTERRUPT_CHILD, target)
            require(result == "child-exited")
            self.withdraw("child_exit")
        elif target == "silent":
            # Do not answer or inject a process fault. Wait for the peer deadline.
            require(self.stop.wait(DRAIN_SECONDS))
            require(self.origin.poll() is None)
            require(self.report["readiness"][-1]["reason"] == "role_exit")
            failed = [k for k, (p, _) in self.workers.items() if p.poll() not in (None, 0)]
            require(failed)
            self.report["failed_while_silent"] = failed
        elif target == "tunnel":
            network = self.report["project"] + "_transport"
            self.docker("network", "disconnect", network, self.ids["connector"])
            attached = self.docker("inspect", "--format", "{{json .NetworkSettings.Networks}}",
                                   self.ids["connector"])
            require(set(json.loads(attached)) == {self.report["project"] + "_origin"})
            self.report["connector_transport_detached"] = True
            self.withdraw("transport_detached")
        elif target == "stop":
            self.withdraw("stop_requested")
        else:
            require(self.docker("kill", "--signal=KILL", self.ids[target]) == self.ids[target])
            require(self.workers[target][0].wait(timeout=2) != 0)
            require(self.stop.wait(1))
        require(not self.report["ready"] and self.report["readiness"][-1]["reason"] in
                ("role_exit", "child_exit", "stop_requested", "transport_detached"))
        self.report["withdraw_seconds"] = time.monotonic() - self.started
        require(self.report["withdraw_seconds"] <= DRAIN_SECONDS)
        # Stop producers before reading final sink counters. Never replay.
        roles = [name for name in self.ids if name != target and name != "origin"]
        self.docker("stop", "--timeout", str(DRAIN_SECONDS), *(self.ids[r] for r in roles))
        for name in roles:
            self.workers[name][0].wait(timeout=2)
        self.report["producers_stopped_seconds"] = time.monotonic() - self.started
        if target in ("silent", "tunnel", "gateway"):
            verify_client_failure(self.workers["application"][1])
            self.report["client_success"] = False
        if target != "origin":
            pair.vm.write(self.origin, b"cancel\n")
            require(self.sink() == f"S5_SINK allow 1 1 {pair.fixture.PORT}".encode())
            self.report["final_origin_requests"] = 1
            self.docker("stop", "--timeout", str(DRAIN_SECONDS), self.ids["origin"])
            self.origin.wait(timeout=2)
        require(all(p.poll() is not None for p, _ in self.workers.values()))
        raise InterruptionVerified

    def check_deadline(self):
        self.report["joined_seconds"] = time.monotonic() - self.started
        require(self.report["joined_seconds"] <= STOP_SECONDS)
        require(self.report["producers_stopped_seconds"] <= DRAIN_SECONDS)


def execute(artifacts, trial, report, fault=None, *, before_create=None, check8=False, stage11=False, project_observer=None):
    from scripts.stage6_local_current import render

    vm = pair.vm
    start = time.monotonic()
    vm.WORK_END, vm.TOTAL_END, vm.CLEANING = start + 95, start + 119, False
    require(not vm.processes)
    project = "nbsr-s7-" + uuid.uuid4().hex[:12]
    report.update(project=project, image=IMAGE, profile=pair.LIVE, mode="compose", cases=[], ready=False)
    with tempfile.TemporaryDirectory(prefix="nbsr-s7-") as tmp:
        root = Path(tmp).resolve()
        env = {k: v for k, v in os.environ.items() if not k.startswith(("COMPOSE_", "DOCKER_"))}
        env.update(NBSR_TRIAL_ROOT=root.as_posix(), COMPOSE_DISABLE_ENV_FILE="1")
        cli = ["docker", "--context", "desktop-linux" if os.name == "nt" else "default"]
        compose = ["compose", "-p", project, "-f", "compose.yaml"]

        def docker(*args):
            result = subprocess.run([*cli, *args], cwd=root, env=env, capture_output=True,
                                    stdin=subprocess.DEVNULL, timeout=vm.remaining(18), check=True)
            return result.stdout.decode().strip()

        def inventory():
            label = "label=com.docker.compose.project=" + project
            if before_create:
                require(not docker("volume", "ls", "-q", "--filter", label))
            return dict(containers=len(docker("ps", "-aq", "--filter", label).splitlines()),
                        networks=len(docker("network", "ls", "-q", "--filter", label).splitlines()))

        report["phase"] = "inputs"
        if stage11:
            require(trial and fault in (None, *FAULTS) and not before_create and not check8)
            report["ingress"] = []
            pins = prepare(artifacts, root, stage11=True)
        else:
            pins = prepare(artifacts, root, check8 or before_create is not None)
        supervisor = sha256(read_input(HERE / "supervisor.py").replace(b"\r\n", b"\n")).hexdigest()
        report.update(sha256=pins, compose_sha256=COMPOSE_SHA, supervisor_sha256=supervisor)
        report["phase"] = "preflight"
        endpoint = docker("context", "inspect", cli[-1], "--format", "{{.Endpoints.docker.Host}}")
        require(endpoint.startswith(("npipe:////./pipe/", "unix:///")))
        image, = json.loads(docker("image", "inspect", IMAGE))
        require(IMAGE in image["RepoDigests"] and image["Os"] == "linux" and image["Architecture"] == "amd64")
        spec = json.loads(docker(*compose, "config", "--format", "json"))
        require(set(spec["services"]) == set(ROLES) and set(spec["networks"]) == {"transport", "origin"})
        for role, service in spec["services"].items():
            mount, = service["volumes"]
            require(service["image"] == IMAGE and service["pull_policy"] == "never" and
                    service["read_only"] and service["user"] == "65532:65532" and not service.get("ports")
                    and mount["read_only"] and Path(mount["source"]) == root / role)
        report["phase"] = "network_preflight"
        networks = docker("network", "ls", "-q").splitlines()
        if networks:
            pools = docker("network", "inspect", "--format", "{{json .IPAM.Config}}", *networks)
            check_pools(spec, [item for line in pools.splitlines() for item in (json.loads(line) or [])])
        require(not any(inventory().values()))
        report["phase"] = "preflight_passed"
        if not trial:
            return
        if before_create:
            before_create(report)
        try:
            report["phase"] = "startup"
            docker(*compose, "create", "--no-build", "--pull", "never")
            ids = {}
            for role in ROLES:
                cid = docker(*compose, "ps", "-aq", role)
                require(len(cid) == 64)
                info, = json.loads(docker("inspect", "--type=container", cid))
                labels = info["Config"]["Labels"]
                require(info["Id"] == cid and labels["com.docker.compose.project"] == project and
                        labels["com.docker.compose.service"] == role)
                require(info["Image"] == image["Id"] and info["State"]["Status"] == "created" and
                        info["HostConfig"]["ReadonlyRootfs"] and not info["HostConfig"]["PortBindings"] and
                        info["Config"]["User"] == "65532:65532")
                expected = set() if role == "origin" else {project + "_transport"}
                if role in ("origin", "connector"):
                    expected.add(project + "_origin")
                require(set(info["NetworkSettings"]["Networks"]) == expected)
                ids[role] = cid
            for network in spec["networks"].values():
                require(docker("network", "inspect", network["name"], "--format", "{{.Internal}}") == "true")
            if project_observer is not None:
                project_observer(project)
            report["phase"] = "matrix"

            def launch(role):
                cmd = [*cli, "start", "-ai", ids[role]]
                return vm.observe(subprocess.Popen(cmd, cwd=root, env=env, stdin=subprocess.PIPE,
                                                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL))

            pair.s4.vm = vm
            ports = {k: set() for k in ("server", "client", "tcp")}

            def supply():
                # Workers have reported ready for the first input.
                # This is an integrity check, never application readiness.
                if not report.get("mounted_inputs_verified"):
                    for role, (_, files) in ROLES.items():
                        observed = docker("exec", ids[role], "sha256sum", "/opt/supervisor.py", *files)
                        expected = [supervisor + "  /opt/supervisor.py", *(pins[f] + "  " + f for f in files)]
                        require(observed.splitlines() == expected)
                    report["mounted_inputs_verified"] = True
                    if before_create or stage11:
                        # Lifecycle.begin has already consumed S7_LISTEN. The following
                        # allowed request must reach this same listener via the Connector.
                        report["direct_origin"] = check_origin_isolation(docker, ids["application"])
                return render(int(time.time()))

            if fault == "startup":
                origin, queue = launch("origin")
                require(pair.s4.next_receipt(queue) == b"S7_LISTEN allow")
                require(origin.poll() is None and not report["ready"])
                for role in ("application", "gateway", "connector"):
                    require(docker("inspect", "--format", "{{.State.Status}}", ids[role]) == "created")
                report.update(interruption=fault, started_roles=["origin"], phase="startup_interrupted")
                raise StartupInterrupted
            workers = {role: launch(role) for role in ROLES}
            lifecycle = Lifecycle(report, workers, ids, docker, fault)
            try:
                pair.run_signed(workers["connector"], workers["gateway"], workers["application"],
                                report, ports, supply, lifecycle=lifecycle)
                require(fault is None)
                pair.finish(workers["origin"])
            except InterruptionVerified:
                require(fault is not None)
            finally:
                lifecycle.withdraw("stopped")
                if lifecycle.watch:
                    lifecycle.watch.join(timeout=1)
                    require(not lifecycle.watch.is_alive())
            report["exit_codes"] = {}
            report["exit_pids"] = {}
            for role, cid in ids.items():
                state = json.loads(docker("inspect", "--format", "{{json .State}}", cid))
                report["exit_pids"][role] = state["Pid"]
                report["exit_codes"][role] = state["ExitCode"]
                require(state["Status"] == "exited" and not state["OOMKilled"] and state["Pid"] == 0)
                if not fault or fault == "stop":
                    require(state["ExitCode"] == 0)
                elif role == fault:
                    require(state["ExitCode"] == 137)
                else:
                    require(state["ExitCode"] != 137)
            report.update(workers_exit_zero=not any(report["exit_codes"].values()),
                          phase="interruption_verified" if fault else "matrix_passed")
            if fault:
                lifecycle.check_deadline()
        except StartupInterrupted:
            require(fault == "startup")
        finally:
            vm.CLEANING = True
            # Even a failed attach must not prevent teardown of the owned project.
            try:
                docker(*compose, "down", "--timeout", "3")
                if before_create:
                    require(not any(inventory().values()))
                    docker(*compose, "down", "--timeout", "3")
                    report["repeat_down"] = True
            finally:
                for child in vm.processes:
                    if child.poll() is None:
                        child.kill()
                        child.wait(timeout=vm.remaining(2))
                report["remaining"] = inventory()
            report["remaining"]["attach_clients"] = sum(p.poll() is None for p in vm.processes)
            require(not any(report["remaining"].values()))
    require(not root.exists())
    report.update(cleanup_confirmed=True, seconds=round(time.monotonic() - start, 3))


def check_origin_isolation(docker, application):
    # Only the pinned development endpoint, from the verified application namespace.
    code = """
import errno, socket, sys
with socket.socket() as sock:
    sock.settimeout(2)
    result = sock.connect_ex((sys.argv[1], int(sys.argv[2])))
    print(errno.errorcode.get(result, "unexpected"))
"""
    outcome = docker("exec", application, "python3", "-I", "-c", code,
                     pair.fixture.ORIGIN, str(pair.fixture.PORT))
    require(outcome == "ENETUNREACH")
    return outcome


def cycle_inputs(config):
    raw = read_input(config, offline.MAX_CONFIG_BYTES)
    offline.validate_bytes(raw)
    sources = [
        Path(__file__), HERE / "validate_config.py", HERE / "supervisor.py",
        CONNECTOR / WORKER, CONNECTOR / "vm_pair.py", CONNECTOR / "vm_pair_stage4.py",
        CONNECTOR / "vm_pair_stage5.py", ROOT / "scripts/stage6_local_current.py",
        ROOT / "docs/reviews/2026-12-12-stage6-live.json",
        ROOT / "docs/reviews/2026-12-12-stage7-closure.json",
        ROOT / "crates/nbsr-transport/tests/fixtures/connector_registered_r2_native.json",
    ]
    return dict(offline_config_sha256=sha256(raw).hexdigest(),
                sources_sha256={p.relative_to(ROOT).as_posix(): sha256(read_input(p)).hexdigest()
                                for p in sources})


FAULTS = ("startup", "silent", "tunnel", "gateway")


def verify_interruption(report, fault):
    require(report["interruption"] == fault and not report["ready"])
    if fault == "startup":
        require(report["phase"] == "startup_interrupted" and report["started_roles"] == ["origin"])
        require(not report["cases"] and not report.get("readiness") and not report.get("epochs"))
        return
    require(report["phase"] == "interruption_verified" and report["pending_request"] is True)
    require(report["final_origin_requests"] == 1 and report["client_success"] is False)
    require(0 <= report["withdraw_seconds"] <= report["producers_stopped_seconds"] <= DRAIN_SECONDS)
    require(report["producers_stopped_seconds"] <= report["joined_seconds"] <= STOP_SECONDS)
    require(len(report["epochs"]) == 1 and report["epochs"][0]["case"] == "allow")
    reason = "transport_detached" if fault == "tunnel" else "role_exit"
    require(report["readiness"] == [dict(ready=False, reason="startup"),
                                    dict(ready=True, reason="authenticated_stream"),
                                    dict(ready=False, reason=reason)])
    if fault == "tunnel":
        require(report["connector_transport_detached"] is True)
    if fault == "gateway":
        require(report["exit_codes"]["gateway"] == 137)
    if fault == "silent":
        require(any(report["exit_codes"][name] != 0 for name in report["failed_while_silent"]))


class PilotFixture:
    """Scripted responsibilities only. No OS identities or customer authorization."""

    owners = {"bind": "nbsr_operator", "install": "admin", "exercise": "customer",
              "rollback": "admin", "review": "observer"}

    def __init__(self, report):
        self.report = report
        self.steps = []

    def perform(self, role, action, operation):
        if self.owners.get(action) != role or action not in self.owners:
            raise PermissionError("fixture role denied")
        require(len(self.steps) < len(self.owners) and list(self.owners)[len(self.steps)] == action)
        result = operation()
        self.steps.append(action)
        self.report["events"].append(dict(role=role, action=action))
        return result

    def rollback(self, installed):
        # Exercise the actual local file replacement while all workers are down.
        # No invalid file is ever handed to Docker.
        client = installed / "nbsr-client"
        backup = installed / "previous"
        candidate = installed / "candidate"
        expected = self.pins[client.name]
        require(sha256(read_input(client)).hexdigest() == expected)
        candidate.write_bytes(b"stage10-incompatible-fixture")
        client.rename(backup)
        try:
            candidate.replace(client)
            self.report["candidate_sha256"] = sha256(read_input(client)).hexdigest()
            require(self.report["candidate_sha256"] != expected)
            require(self.mismatches(installed) == {client.name})
            self.report["candidate_rejected"] = True
        finally:
            backup.replace(client)
        require(not self.mismatches(installed))
        self.report["restored_sha256"] = expected

    def mismatches(self, installed):
        return {name for name, digest in self.pins.items()
                if sha256(read_input(installed / name)).hexdigest() != digest}

    def install(self, artifacts, installed):
        for name, digest in self.pins.items():
            data = read_input(CONNECTOR / name if name == WORKER else artifacts / name)
            require(sha256(data).hexdigest() == digest)
            (installed / name).write_bytes(data)
        require(not self.mismatches(installed))


def simulate10(artifacts, config, output):
    output.mkdir(mode=0o700)
    report = dict(profile="stage10-local-fixture", passed=False, ready=False,
                  pilot_authorized=False, events=[], installation_removed=False)
    roles = PilotFixture(report)
    installed = None
    with (output / "simulation.json").open("x", encoding="utf-8") as receipt:
        try:
            def bind():
                record = json.loads(read_input(ROOT / "docs/reviews/2026-12-12-stage7-closure.json"))
                pins = stage8_pins(record["artifacts_sha256"])
                require(set(pins) == {name for _, files in ROLES.values() for name in files})
                report["config_sha256"] = cycle_inputs(config)["offline_config_sha256"]
                require(report["config_sha256"] ==
                        json.loads(read_input(ROOT / "docs/reviews/2026-12-12-stage8-kvm.json"))["config_sha256"])
                return pins

            roles.pins = roles.perform("nbsr_operator", "bind", bind)
            with tempfile.TemporaryDirectory(prefix="nbsr-s10-") as tmp:
                installed = Path(tmp).resolve()
                roles.perform("admin", "install", lambda: roles.install(artifacts, installed))
                try:
                    roles.perform("customer", "rollback", lambda: None)
                except PermissionError:
                    report["customer_rollback_denied"] = True
                else:
                    raise ValueError("customer had admin permissions")
                request = roles.perform("customer", "exercise", lambda: cycle_inputs(config))
                require(request["offline_config_sha256"] == report["config_sha256"])

                def restore_client():
                    roles.perform("admin", "rollback", lambda: roles.rollback(installed))

                validated = cycles(installed, config, output / "accept", faults=True,
                                   expected_inputs=request, before_repeat=restore_client)
            require(not installed.exists())

            def review():
                projects = set()
                for row in (1, *FAULTS, 2):
                    root = output / "accept"
                    owner = json.loads(read_input(root / f"owner-{row}.json"))
                    result = json.loads(read_input(root / f"cycle-{row}.json"))
                    require(owner["project"] == result["project"] and owner["artifacts"] == roles.pins)
                    require(result["project"] not in projects and
                            json.dumps(result, sort_keys=True) == validated[row])
                    projects.add(result["project"])
                    require(result["passed"] is True and result["cleanup_confirmed"] is True and
                            result["ready"] is False and result["repeat_down"] is True)
                require(report["candidate_rejected"] is True and
                        report["restored_sha256"] == roles.pins["nbsr-client"])

            roles.perform("observer", "review", review)
            report["passed"] = True
        except Exception as exc:
            report["error"] = type(exc).__name__
            raise
        finally:
            report["installation_removed"] = installed is not None and not installed.exists()
            json.dump(report, receipt, indent=2)


def cycles(artifacts, config, output, *, faults=False, before_repeat=None, expected_inputs=None):
    """Run two disposable matrices, optionally with interruption trials between them."""
    output.mkdir(mode=0o700)
    inputs = cycle_inputs(config)
    require(expected_inputs is None or inputs == expected_inputs)
    record = json.loads(read_input(ROOT / "docs/reviews/2026-12-12-stage7-closure.json"))
    require(record["image"] == IMAGE and record["profile"] == pair.LIVE)
    projects, grants = set(), set()

    def before_create(report):
        require(cycle_inputs(config) == inputs)
        require(report["sha256"] == stage8_pins(record["artifacts_sha256"]))
        require(report["compose_sha256"] == record["sources_sha256"]["deploy/single-instance/compose.yaml"])
        require(report["supervisor_sha256"] == record["sources_sha256"]["deploy/single-instance/supervisor.py"])
        require(report["project"] not in projects)
        projects.add(report["project"])
        with (output / f"owner-{index}.json").open("x", encoding="utf-8") as owner:
            json.dump(dict(project=report["project"], roles=sorted(ROLES), networks=["transport", "origin"],
                           image=IMAGE, compose_sha256=COMPOSE_SHA, artifacts=report["sha256"], **inputs), owner,
                      indent=2)
            owner.flush()
            os.fsync(owner.fileno())

    validated = {}
    plan = (1, *FAULTS, 2) if faults else (1, 2)
    for number, index in enumerate(plan, 1):
        fault = index if index in FAULTS else None
        report = dict(phase="inputs", passed=False, ready=False)
        with (output / f"cycle-{index}.json").open("x", encoding="utf-8") as receipt:
            try:
                if index == 2 and before_repeat is not None:
                    before_repeat()
                execute(artifacts, True, report, fault=fault, before_create=before_create)
                require(len(projects) == number and report["project"] in projects)
                require(not report["ready"] and report["cleanup_confirmed"] and report["repeat_down"])
                require(report["remaining"] == dict(containers=0, networks=0, attach_clients=0))
                if fault != "startup":
                    require(report["mounted_inputs_verified"] and report["direct_origin"] == "ENETUNREACH")
                if fault:
                    verify_interruption(report, fault)
                else:
                    require(report["phase"] == "matrix_passed" and report["workers_exit_zero"])
                    pair.check_matrix(report)
                    reasons = ["startup", "authenticated_stream", "released"] + ["authenticated_stream", "revoked"] * 3
                    require(report["readiness"] == [dict(reason=k, ready=k == "authenticated_stream") for k in reasons])
                for entry in report.get("epochs", []):
                    require(entry["grant_sha256"] not in grants)
                    grants.add(entry["grant_sha256"])
                require(cycle_inputs(config) == inputs)
                require(all(p.poll() is not None for p in pair.vm.processes))
                pair.vm.processes.clear()
                report["passed"] = True
                validated[index] = json.dumps(report, sort_keys=True)
            except Exception as exc:
                report["error"] = type(exc).__name__
                raise
            finally:
                json.dump(report, receipt, indent=2)
    return validated


def lab_app_cli(argv):
    import lab_app

    parser = argparse.ArgumentParser(prog="package.py lab-app", allow_abbrev=False)
    parser.add_argument("--config", type=Path, action="append", required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        result = lab_app.run(ROOT, args.config, args.evidence)
    except (offline.ConfigError, OSError, RuntimeError, subprocess.SubprocessError) as exc:
        print(json.dumps(dict(passed=False, ready=False, pilot_authorized=False, error=type(exc).__name__)))
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0 if result["passed"] else 2


def lab_access_cli(argv):
    import lab_app

    parser = argparse.ArgumentParser(prog="package.py lab-access", allow_abbrev=False)
    parser.add_argument("step", choices=("enroll", "grant", "rehearse-revoke", "status", "export"))
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--session", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        result = lab_app.access(ROOT, args.step, args.config, args.session)
    except (offline.ConfigError, OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
        print(json.dumps(dict(passed=False, ready=False, pilot_authorized=False, error=type(exc).__name__)))
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


def main():
    if sys.argv[1:2] == ["lab-restart"]:
        import lab_app

        parser = argparse.ArgumentParser(prog="package.py lab-restart", description="Isolated synthetic restart proof.")
        modes = parser.add_mutually_exclusive_group()
        modes.add_argument("--docker", action="store_true")
        modes.add_argument("--signed-start-quic", action="store_true")
        args = parser.parse_args(sys.argv[2:])
        try:
            if args.signed_start_quic:
                result = lab_app.signed_start_quic(ROOT)
            else:
                result = lab_app.restart_docker(ROOT) if args.docker else lab_app.restart(ROOT)
        except (OSError, RuntimeError, subprocess.SubprocessError):
            print(json.dumps(dict(passed=False, ready=False, pilot_authorized=False, lab_restart_verified=False)))
            return 2
        print(json.dumps(result, sort_keys=True))
        return 0
    if sys.argv[1:2] == ["lab-live"]:
        import lab_app

        argparse.ArgumentParser(prog="package.py lab-live", description="Isolated, loopback-only live enrollment.").parse_args(sys.argv[2:])
        try:
            lab_app.live_enrollment_terminal(ROOT)
        except (OSError, RuntimeError, KeyboardInterrupt, subprocess.SubprocessError):
            print("Local live enrollment lab did not finish.", file=sys.stderr)
            return 2
        return 0
    if sys.argv[1:2] == ["lab-terminal"]:
        import lab_app

        argparse.ArgumentParser(prog="package.py lab-terminal", description="Bounded local synthetic operator terminal.").parse_args(sys.argv[2:])
        try:
            lab_app.terminal(ROOT)
        except (OSError, RuntimeError, KeyboardInterrupt, subprocess.SubprocessError):
            print("Local operator lab did not finish.", file=sys.stderr)
            return 2
        return 0
    if sys.argv[1:2] == ["lab-access"]:
        return lab_access_cli(sys.argv[2:])
    if sys.argv[1:2] == ["lab-app"]:
        return lab_app_cli(sys.argv[2:])
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("action", choices=("check", "check8", "stage11", "trial", "cycles", "accept", "simulate10"))
    parser.add_argument("--config", type=Path)
    parser.add_argument("--interrupt", choices=tuple(dict.fromkeys((*ROLES, *CHILDREN, "stop", *FAULTS))))
    parser.add_argument("--announce-project", action="store_true", help="Print the verified local Stage 11 project ID to stderr.")
    parser.add_argument("--artifacts", type=Path, required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    args = parser.parse_args()
    if args.announce_project and args.action != "stage11":
        parser.error("--announce-project requires stage11")
    if args.interrupt and not (
        (args.action == "trial" and args.interrupt in (*ROLES, *CHILDREN, "stop"))
        or (args.action == "stage11" and args.interrupt in FAULTS)
    ):
        parser.error("interrupt requires a disposable trial")
    if (args.action in ("cycles", "accept", "simulate10")) != (args.config is not None):
        parser.error("--config is required for cycles, accept and simulate10")
    if args.action == "simulate10":
        try:
            simulate10(args.artifacts.absolute(), args.config.absolute(), args.evidence.absolute())
        except Exception as exc:
            print(json.dumps(dict(passed=False, ready=False, pilot_authorized=False, error=type(exc).__name__)))
            return 2
        print(json.dumps(dict(passed=True, ready=False, pilot_authorized=False)))
        return 0
    if args.action in ("cycles", "accept"):
        try:
            cycles(args.artifacts.absolute(), args.config.absolute(), args.evidence.absolute(),
                   faults=args.action == "accept")
        except Exception as exc:
            print(json.dumps(dict(passed=False, ready=False, error=type(exc).__name__)))
            return 2
        print(json.dumps(dict(passed=True, ready=False, completed_cycles=2,
                              interruptions=list(FAULTS) if args.action == "accept" else [])))
        return 0
    report = dict(phase="input", passed=False, ready=False)
    with args.evidence.open("x", encoding="utf-8") as output:
        try:
            observer = {"project_observer": lambda project: print(f"NBSR_LOCAL_PROJECT {project}", file=sys.stderr, flush=True)}
            execute(args.artifacts.absolute(), args.action in ("trial", "stage11"), report, args.interrupt,
                    check8=args.action == "check8", stage11=args.action == "stage11", **(observer if args.announce_project else {}))
            if args.action == "stage11" and args.interrupt:
                verify_interruption(report, args.interrupt)
                require(report["ingress"] == ([] if args.interrupt == "startup" else ["allow"]))
            report["passed"] = True
        except Exception as exc:
            report["error"] = type(exc).__name__
        finally:
            json.dump(report, output, indent=2)
    print(json.dumps({k: report[k] for k in ("phase", "passed", "ready")}))
    return 0 if report["passed"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
