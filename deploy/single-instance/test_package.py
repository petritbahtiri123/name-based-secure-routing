"""No Docker, network or worker execution in these tests."""
import importlib.util
import json
from pathlib import Path
import subprocess
import sys

import pytest


@pytest.fixture
def package(monkeypatch):
    file = Path(__file__).with_name("package.py")
    spec = importlib.util.spec_from_file_location("stage7_package", file)
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setattr(sys, "path", sys.path.copy())
    spec.loader.exec_module(module)
    return module


def test_package_rejects_conflicting_network_before_start(package):
    spec = {"networks": {key: {"ipam": {"config": [{"subnet": net}]}}
                         for key, net in (("origin", "10.2.3.0/29"), ("transport", "10.3.3.0/29"))}}
    package.check_pools(spec, [{"Subnet": "10.2.4.0/24"}])
    for net in ("10.2.0.0/16", "10.3.3.0/29", "10.2.3.0/30"):
        with pytest.raises(ValueError):
            package.check_pools(spec, [{"Subnet": net}])


def test_only_required_role_material(package):
    roles = package.ROLES
    assert roles["origin"][1] == ["stage5_local.py"]
    assert set(roles["connector"][1]) == {"go-connector", "origin-connector", "stage5_local.py"}
    assert set(roles["gateway"][1]) == {"rust-stage3-live", "stage5_local.py", package.pair.DESTINATION}
    assert "origin-connector" not in roles["application"][1]
    assert all("test-only-route-grant-ed25519-seed.hex" not in names for _, names in roles.values())


@pytest.mark.parametrize("failure", ["missing", "changed", "image"])
def test_partial_or_unverified_inputs_never_start(package, tmp_path, monkeypatch, capsys, failure):
    root = tmp_path.resolve()
    evidence = root / "result.json"
    marker = "untrusted-sensitive-input"
    if failure == "changed":
        (root / "go-connector").write_text(marker)
    calls = []

    def docker(cmd, **kwargs):
        calls.append(cmd)
        if "context" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout=b"unix:///local")
        raise subprocess.CalledProcessError(1, cmd, stderr=marker.encode())

    if failure == "image":
        monkeypatch.setattr(package, "prepare", lambda *_: {})
    monkeypatch.setattr(subprocess, "run", docker)
    monkeypatch.setattr(sys, "argv", ["package", "trial", "--artifacts", str(root),
                                     "--evidence", str(evidence)])
    assert package.main() == 2
    report = json.loads(evidence.read_bytes())
    assert report["ready"] is False and report["passed"] is False
    assert report["phase"] == ("preflight" if failure == "image" else "inputs")
    assert len(calls) == (2 if failure == "image" else 0)
    assert marker not in evidence.read_text() + capsys.readouterr().out


def test_split_address_guard_precedes_origin_lookup(package, monkeypatch):
    worker = package.pair.fixture
    monkeypatch.setattr(worker.socket, "gethostbyname", lambda *_: pytest.fail("unexpected lookup"))
    with pytest.raises(ValueError, match="scope"):
        worker.exercise("allow", "10.77.0.3", "vm", stage6=True, compose=True)


@pytest.mark.parametrize("delta", [-1, 24, 25])
def test_bad_epoch_cannot_become_ready(package, monkeypatch, delta):
    state = {}
    life = package.Lifecycle(state, {"origin": (None, None)}, {}, None, None)
    monkeypatch.setattr(package.time, "time", lambda: 100 + delta)
    with pytest.raises(ValueError):
        life.admitted("allow", 100)
    assert not state["ready"] and life.watch is None


@pytest.mark.parametrize("reason", ["expired", "role_exit"])
def test_monitor_withdraws_without_a_new_request(package, monkeypatch, reason):
    from unittest.mock import Mock

    worker = Mock()
    worker.poll.side_effect = [None, 1]
    state = {}
    life = package.Lifecycle(state, {"origin": (worker, None)}, {}, None, None)
    monkeypatch.setattr(package.time, "time", Mock(side_effect=[100, 124 if reason == "expired" else 101]))
    life.admitted("controller", 100)
    life.watch.join(timeout=1)
    assert not life.watch.is_alive()
    life.withdraw("stopped")
    assert [row["reason"] for row in state["readiness"]] == ["startup", "authenticated_stream", reason]
    assert not state["ready"]


@pytest.mark.parametrize("drain,joined", [(5.001, 6), (5, 15.001)])
def test_deadline_overrun_rejects_clean_exit(package, monkeypatch, drain, joined):
    report = {"producers_stopped_seconds": drain}
    life = package.Lifecycle(report, {"origin": (None, None)}, {}, None, "stop")
    life.started = 0
    monkeypatch.setattr(package.time, "monotonic", lambda: joined)
    with pytest.raises(ValueError):
        life.check_deadline()


def test_cycles_refuse_existing_evidence_and_invalid_config(package, tmp_path, monkeypatch):
    root = tmp_path.resolve()
    config = root / "invalid.json"
    config.write_text("{}")
    monkeypatch.setattr(package, "execute", lambda *a, **kw: pytest.fail("unexpected execution"))
    with pytest.raises(FileExistsError):
        package.cycles(root, config, root)
    with pytest.raises(package.offline.ConfigError):
        package.cycles(root, config, root / "run")


@pytest.mark.parametrize("failure", [None, "config", "legacy", "artifacts", "reuse", "cleanup", "startup", "project"])
def test_two_cycles_bind_ownership_and_inputs(package, tmp_path, monkeypatch, failure):
    root = tmp_path.resolve()
    config, out = root / "config.json", root / "run"
    config.write_bytes((package.HERE / "config.example.json").read_bytes())
    record = json.loads((package.ROOT / "docs/reviews/2026-12-12-stage7-closure.json").read_bytes())
    starts = []

    def run(artifacts, trial, report, *, fault, before_create):
        assert fault is None
        index = len(starts) + 1
        pins = package.stage8_pins(record["artifacts_sha256"])
        if index == 2 and failure == "legacy":
            pins = record["artifacts_sha256"]
        if index == 2 and failure == "artifacts":
            pins[package.WORKER] = "0" * 64
        report.update(project=f"project-{1 if failure == 'project' else index}", profile=package.pair.LIVE,
                      sha256=pins, compose_sha256=package.COMPOSE_SHA,
                      supervisor_sha256=record["sources_sha256"]["deploy/single-instance/supervisor.py"])
        if index == 2 and failure == "config":
            config.write_bytes(config.read_bytes() + b" ")
        before_create(report)
        assert json.loads((out / f"owner-{index}.json").read_bytes())["project"] == report["project"]
        starts.append(index)
        if index == 2 and failure == "startup":
            raise ValueError("do not log this")
        epochs = []
        for i, case in enumerate(package.pair.fixture.MATRIX):
            key = i + (0 if failure == "reuse" else index * 4)
            entry = dict(case=case, epoch=100 + key, sha256="a" * 64, grant_sha256=f"{key:064x}",
                         persisted_start=True, dynamic_issue=True)
            if case != "allow":
                entry.update(revoked_restart_denied=True, r2_sha256="b" * 64)
            epochs.append(entry)
        reasons = ["startup", "authenticated_stream", "released"] + ["authenticated_stream", "revoked"] * 3
        report.update(phase="matrix_passed", mounted_inputs_verified=True, workers_exit_zero=True,
                      direct_origin="ENETUNREACH", repeat_down=True,
                      cases=package.pair.expected_matrix(), epochs=epochs, cleanup_confirmed=True,
                      readiness=[dict(reason=k, ready=k == "authenticated_stream") for k in reasons],
                      remaining=dict(containers=int(failure == "cleanup"), networks=0, attach_clients=0))

    monkeypatch.setattr(package, "execute", run)
    monkeypatch.setattr(package.pair.vm, "processes", [])
    monkeypatch.setattr(sys, "argv", ["package", "cycles", "--artifacts", str(root), "--config", str(config),
                                     "--evidence", str(out)])
    assert package.main() == (2 if failure else 0)
    assert starts == ([1] if failure in ("config", "legacy", "artifacts", "cleanup", "project") else [1, 2])
    first = json.loads((out / "cycle-1.json").read_bytes())
    assert first["passed"] is (failure != "cleanup")
    second = out / "cycle-2.json"
    if failure == "cleanup":
        assert not second.exists()
    else:
        assert json.loads(second.read_bytes())["passed"] is (failure is None)
        assert "do not log this" not in second.read_text()


@pytest.mark.parametrize("outcome", ["connected", "ECONNREFUSED", "timeout", "", "ENETUNREACH"])
def test_direct_origin_requires_network_isolation(package, outcome):
    def docker(*args):
        assert args[:5] == ("exec", "app-id", "python3", "-I", "-c")
        assert args[-2:] == (package.pair.fixture.ORIGIN, str(package.pair.fixture.PORT))
        return outcome

    if outcome == "ENETUNREACH":
        assert package.check_origin_isolation(docker, "app-id") == outcome
    else:
        with pytest.raises(ValueError):
            package.check_origin_isolation(docker, "app-id")


@pytest.mark.parametrize("fault", ["silent", "gateway", "tunnel"])
def test_interruption_requires_complete_failure_evidence(package, fault):
    reason = "transport_detached" if fault == "tunnel" else "role_exit"
    report = dict(interruption=fault, ready=False, pending_request=True, phase="interruption_verified",
                  final_origin_requests=1, client_success=False, withdraw_seconds=1, producers_stopped_seconds=2,
                  joined_seconds=3, epochs=[dict(case="allow")], connector_transport_detached=True,
                  exit_codes=dict(gateway=137 if fault == "gateway" else 1), failed_while_silent=["gateway"],
                  readiness=[dict(ready=False, reason="startup"), dict(ready=True, reason="authenticated_stream"),
                             dict(ready=False, reason=reason)])
    package.verify_interruption(report, fault)
    wrong = {"silent": ("failed_while_silent", []), "tunnel": ("connector_transport_detached", False),
             "gateway": ("exit_codes", {"gateway": 0})}
    for field, value in (wrong[fault], ("ready", True), ("client_success", True), ("final_origin_requests", 2),
                         ("pending_request", False), ("joined_seconds", 16), ("readiness", [])):
        with pytest.raises(ValueError):
            package.verify_interruption({**report, field: value}, fault)


def test_startup_interrupt_must_precede_admission(package):
    report = dict(interruption="startup", ready=False, phase="startup_interrupted", started_roles=["origin"], cases=[])
    package.verify_interruption(report, "startup")
    for field in ("cases", "readiness", "epochs", "started_roles"):
        with pytest.raises(ValueError):
            package.verify_interruption({**report, field: ["application"]}, "startup")


@pytest.mark.parametrize("marker", [b"S7_CLIENT status=200 mode=allow", b"S6_CLIENT_PASS restart_denied=true"])
def test_success_before_abort_is_not_a_failed_request(package, monkeypatch, marker):
    monkeypatch.setattr(package.pair.vm, "each", lambda q, seconds: iter(q))
    with pytest.raises(ValueError):
        package.verify_client_failure([b"", marker])


def test_stage10_permissions_and_order(package):
    roles = package.PilotFixture({"events": []})
    for action, allowed in roles.owners.items():
        for role in ("customer", "admin", "nbsr_operator", "observer", "unknown"):
            if role != allowed:
                with pytest.raises(PermissionError):
                    roles.perform(role, action, lambda: pytest.fail("unauthorized action ran"))
    with pytest.raises(ValueError):
        roles.perform("observer", "review", lambda: pytest.fail("early acceptance"))
    assert not roles.report["events"]


@pytest.mark.parametrize("failure", [None, "missing", "tampered", "cleanup", "rejected", "owner", "duplicate", "edited"])
def test_stage10_local_rollback(package, tmp_path, monkeypatch, failure):
    from hashlib import sha256

    source = tmp_path / "artifacts"
    source.mkdir()
    pins = {}
    for _, names in package.ROLES.values():
        for name in names:
            if name == package.WORKER:
                data = (package.CONNECTOR / name).read_bytes()
            else:
                data = name.encode()
                (source / name).write_bytes(data)
            pins[name] = sha256(data).hexdigest()
    monkeypatch.setattr(package, "stage8_pins", lambda previous: pins)
    config = package.HERE / "config.example.json"
    monkeypatch.setattr(package, "cycle_inputs", lambda path: {
        "offline_config_sha256": json.loads((package.ROOT / "docs/reviews/2026-12-12-stage8-kvm.json")
                                             .read_bytes())["config_sha256"]})
    target = source / "nbsr-client"
    if failure == "tampered":
        target.write_bytes(b"changed")
    initial = target.read_bytes()
    seen = []

    def cycles(installed, cfg, out, *, faults, before_repeat, expected_inputs):
        assert faults and cfg == config and installed != source
        seen.append(installed)
        out.mkdir()
        if failure == "rejected":
            monkeypatch.setattr(package.PilotFixture, "mismatches", lambda self, path: set())
        before_repeat()
        assert (installed / target.name).read_bytes() == initial
        validated = {}
        for row in (1, *package.FAULTS, 2):
            project = 1 if failure == "duplicate" else row
            (out / f"owner-{row}.json").write_text(json.dumps(dict(project=project, artifacts=pins)))
            if failure == "missing" and row == 2:
                continue
            result = dict(project="other" if failure == "owner" else project, passed=True, ready=False,
                          repeat_down=True, cleanup_confirmed=failure != "cleanup")
            validated[row] = json.dumps(result, sort_keys=True)
            if failure == "edited":
                result["remaining"] = {"containers": 1}
            (out / f"cycle-{row}.json").write_text(json.dumps(result))
        return validated

    monkeypatch.setattr(package, "cycles", cycles)
    out = tmp_path / "result"
    monkeypatch.setattr(sys, "argv", ["package", "simulate10", "--artifacts", str(source),
                                     "--config", str(config), "--evidence", str(out)])
    assert package.main() == (2 if failure else 0)
    report = json.loads((out / "simulation.json").read_bytes())
    assert report["passed"] is (failure is None)
    assert report["ready"] is report["pilot_authorized"] is False
    assert report["installation_removed"] and all(not path.exists() for path in seen)
    assert target.read_bytes() == initial
    assert bool(seen) is (failure != "tampered")
    if not failure:
        assert report["customer_rollback_denied"] and report["candidate_rejected"]
        assert report["restored_sha256"] == pins[target.name]
        assert [item["role"] for item in report["events"]] == [
            "nbsr_operator", "admin", "customer", "admin", "observer"]
    assert package.main() == 2
    assert report == json.loads((out / "simulation.json").read_bytes())


def test_stage11_inherits_all_other_stage8_pins(package):
    record = json.loads((package.ROOT / "docs/reviews/2026-12-12-stage6-live.json").read_bytes())
    old = package.stage8_pins(record["artifacts"])
    new = package.stage11_pins(record["artifacts"])
    assert old.keys() == new.keys()
    assert {k for k in old if old[k] != new[k]} == {"go-stage6", "nbsr-client", "nbsr-operator"}
    assert all(len(bytes.fromhex(value)) == 32 for value in new.values())


@pytest.mark.parametrize("action,fault", [("trial", "tunnel"), ("stage11", "operator"), ("check8", "gateway")])
def test_interrupt_requires_matching_profile(package, monkeypatch, tmp_path, action, fault):
    evidence = tmp_path / "never.json"
    monkeypatch.setattr(sys, "argv", ["package.py", action, "--interrupt", fault,
                                     "--artifacts", str(tmp_path), "--evidence", str(evidence)])
    with pytest.raises(SystemExit) as failure:
        package.main()
    assert failure.value.code == 2 and not evidence.exists()


def test_lab_app_selects_from_full_config_after_validation(package, tmp_path):
    import lab_app

    example = (package.HERE / "config.example.json").read_text()
    paths = []
    for port in (18761, 18762):
        obj = json.loads(example)
        obj["origin"]["services"][0]["target"].update(host="127.0.0.1", port=port)
        path = tmp_path / f"{port}.json"
        path.write_text(json.dumps(obj), encoding="utf-8")
        paths.append(path)
    rows = lab_app.selections(paths)
    assert [(port, alias) for port, alias, _ in rows] == [(18761, "A"), (18762, "B")]
    assert rows[0][2] != rows[1][2]


@pytest.mark.parametrize("change", ["unknown_port", "wrong_binding", "hostname"])
def test_lab_app_rejects_before_build_or_start(package, tmp_path, monkeypatch, change):
    import lab_app

    obj = json.loads((package.HERE / "config.example.json").read_text())
    target = obj["origin"]["services"][0]["target"]
    target.update(host="127.0.0.1", port=18761)
    if change == "unknown_port":
        target["port"] = 18763
    elif change == "hostname":
        target["host"] = "private-origin.example.test"
    else:
        obj["client"]["gateway_id"] = "gateway.other"
    path = tmp_path / "invalid.json"
    path.write_text(json.dumps(obj), encoding="utf-8")
    evidence = tmp_path / "receipt.json"

    def must_not_start(*args, **kwargs):
        pytest.fail("invalid configuration must not run a subprocess")

    monkeypatch.setattr(lab_app.subprocess, "run", must_not_start)
    with pytest.raises(package.offline.ConfigError):
        lab_app.run(package.ROOT, [path], evidence)
    assert not evidence.exists()

@pytest.mark.parametrize("case", ["bad-config", "missing-session"])
def test_lab_access_rejects_before_build(package, tmp_path, monkeypatch, case):
    import lab_app

    obj = json.loads((package.HERE / "config.example.json").read_bytes())
    obj["origin"]["services"][0]["target"].update(host="127.0.0.1", port=18763 if case == "bad-config" else 18761)
    config = tmp_path / "lab.json"
    config.write_text(json.dumps(obj), encoding="utf-8")
    session = tmp_path / "lab-new-session"
    monkeypatch.setattr(lab_app.subprocess, "run", lambda *a, **kw: pytest.fail("invalid input started subprocess"))
    monkeypatch.setattr(sys, "argv", ["package.py", "lab-access", "enroll" if case == "bad-config" else "grant",
                                     "--config", str(config), "--session", str(session)])
    assert package.main() == 2
    assert not session.exists()

def test_lab_access_revocation_requires_successful_grant(package, tmp_path, monkeypatch):
    import lab_app

    obj = json.loads((package.HERE / "config.example.json").read_bytes())
    obj["origin"]["services"][0]["target"].update(host="127.0.0.1", port=18761)
    config = tmp_path / "lab.json"
    config.write_text(json.dumps(obj), encoding="utf-8")
    session = tmp_path / "lab-revoke"
    session.mkdir()
    (session / "enroll.json").write_text(json.dumps(dict(status="LAB_ENROLLED",
        config_sha256=lab_app.selections([config])[0][2], device_sha256="a"*64)), encoding="utf-8")
    monkeypatch.setattr(lab_app.subprocess, "run", lambda *a, **kw: pytest.fail("no grant, no runtime"))
    monkeypatch.setattr(sys, "argv", ["package.py", "lab-access", "rehearse-revoke",
                                     "--config", str(config), "--session", str(session)])
    assert package.main() == 2
    assert not (session / "rehearse-revoke.json").exists()


def test_operator_status_reports_only_recorded_milestones(package, tmp_path, monkeypatch, capsys):
    import lab_app

    obj = json.loads((package.HERE / "config.example.json").read_bytes())
    obj["origin"]["services"][0]["target"].update(host="127.0.0.1", port=18761)
    config = tmp_path / "app.json"
    config.write_text(json.dumps(obj), encoding="utf-8")
    session = tmp_path / "lab-status"
    digest = lab_app.selections([config])[0][2]
    monkeypatch.setattr(lab_app.subprocess, "run", lambda *a, **kw: pytest.fail("status must not start a subprocess"))
    monkeypatch.setattr(sys, "argv", ["package.py", "lab-access", "status", "--config", str(config), "--session", str(session)])

    def run(code=0):
        assert package.main() == code
        result = json.loads(capsys.readouterr().out)
        assert result["ready"] is result["pilot_authorized"] is False
        return result

    assert run()["recorded_stage"] == "NOT_STARTED"
    assert not session.exists()
    session.mkdir()
    row = dict(passed=True, ready=False, pilot_authorized=False, mode="development-lab-windows",
               config_sha256=digest, device_sha256="a"*64, effective_app="A")
    enroll = session / "enroll.json"
    grant = session / "grant.json"
    revoke = session / "rehearse-revoke.json"
    enroll.write_text(json.dumps(dict(row, status="LAB_ENROLLED", application_requests=0)), encoding="utf-8")
    assert run()["recorded_stage"] == "ENROLLED"
    grant.write_text(json.dumps(dict(row, status="LAB_GRANT_VERIFIED", application_requests=1)), encoding="utf-8")
    assert run()["recorded_stage"] == "GRANT_REHEARSED"
    proof = dict(row, status="LAB_SELECTIVE_REVOCATION_VERIFIED", target_before=1, target_after=0,
                 control_before=1, control_after=1, control_same_stream=True, target_reset=True,
                 target_fresh_denied=True, uses_fresh_fixture_grants=True)
    revoke.write_text(json.dumps(proof), encoding="utf-8")
    assert run()["recorded_stage"] == "SELECTIVE_REVOCATION_REHEARSED"
    monkeypatch.setattr(sys, "argv", ["package.py", "lab-access", "export", "--config", str(config), "--session", str(session)])
    report = run()
    assert report["receipt_authenticity_verified"] is report["restart_verified"] is False
    assert report["checks"]["rehearse-revoke"]["target_after"] == 0
    assert row["device_sha256"] not in json.dumps(report)
    revoke.write_text('{"passed":false,' + json.dumps(proof)[1:], encoding="utf-8")
    run(2)
    proof["device_sha256"] = "b"*64
    revoke.write_text(json.dumps(proof), encoding="utf-8")
    run(2)
    revoke.write_text("{}", encoding="utf-8")
    run(2)
    revoke.write_text(" " * 8193, encoding="utf-8")
    run(2)
    enroll.unlink()
    run(2)


def test_stage11_can_announce_project_without_changing_result_json(package, monkeypatch, tmp_path, capsys):
    project = "nbsr-s7-0123456789ab"
    evidence = tmp_path / "evidence.json"

    def execute(artifacts, trial, report, fault, *, check8, stage11, project_observer):
        assert trial and stage11 and not check8 and fault is None
        project_observer(project)
        report.update(project=project, phase="cleanup_complete")

    monkeypatch.setattr(package, "execute", execute)
    monkeypatch.setattr(sys, "argv", ["package.py", "stage11", "--announce-project",
                                     "--artifacts", str(tmp_path), "--evidence", str(evidence)])
    assert package.main() == 0
    out, err = capsys.readouterr()
    assert err == f"NBSR_LOCAL_PROJECT {project}\n"
    assert json.loads(out)["phase"] == "cleanup_complete"
    assert json.loads(evidence.read_bytes())["project"] == project


def test_announce_project_needs_stage11(package, monkeypatch, tmp_path):
    evidence = tmp_path / "absent.json"
    monkeypatch.setattr(sys, "argv", ["package.py", "check", "--announce-project",
                                     "--artifacts", str(tmp_path), "--evidence", str(evidence)])
    with pytest.raises(SystemExit) as failure:
        package.main()
    assert failure.value.code == 2 and not evidence.exists()



def test_lab_restart_receipt_requires_stale_authority_control(package):
    import lab_app

    marker = (
        "    NBSR_LAB_RESTART first_pid=10 second_pid=11 before=1,1 after=0,1 "
        "A=denied unavailable=listeners_closed"
    )
    with pytest.raises(RuntimeError, match="receipt missing"):
        lab_app.restart_receipt(marker)
    report = lab_app.restart_receipt(marker + " stale=listeners_closed authority_pid=21 recovered_authority_pid=22")
    assert report["stale_authority_kept_listeners_closed"] is True
    assert report["authority_restart_verified"] is report["ready"] is report["pilot_authorized"] is False



def test_lab_restart_receipt_requires_authority_process_replacement(package):
    import lab_app

    marker = (
        "    NBSR_LAB_RESTART first_pid=10 second_pid=11 before=1,1 after=0,1 "
        "A=denied unavailable=listeners_closed stale=listeners_closed"
    )
    for suffix in ("", " authority_pid=22 recovered_authority_pid=22"):
        with pytest.raises(RuntimeError, match="receipt missing"):
            lab_app.restart_receipt(marker + suffix)
    report = lab_app.restart_receipt(marker + " authority_pid=21 recovered_authority_pid=22")
    assert report["lab_authority_process_restart_verified"] is True
    assert report["authority_restart_verified"] is report["ready"] is report["pilot_authorized"] is False
