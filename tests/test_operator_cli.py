import io
import json
import subprocess

import pytest

from nbsr import operator_cli


PROJECT = "nbsr-s7-0123456789ab"


def snapshot(*states):
    return "\n".join(json.dumps(dict(project=PROJECT, component=role, state=state))
                     for role, state in states)


def test_terminal_reads_live_state_twice_and_never_executes_unknown_commands(monkeypatch, capsys):
    rows = iter([snapshot(("gateway", "running")), snapshot(("gateway", "exited"))])
    monkeypatch.setattr(operator_cli, "docker_snapshot", lambda project: next(rows) if project == PROJECT else pytest.fail("wrong project"))
    monkeypatch.setattr("sys.stdin", io.StringIO("get components\nwhoami\nget components\nexit\n"))
    assert operator_cli.main(["--project", PROJECT, "shell"]) == 0
    out, err = capsys.readouterr()
    assert "nbsr>" in out and "gateway\trunning" in out and "gateway\texited" in out
    assert "origin\tmissing" in out and "authorization readiness not checked" in out
    assert "Unknown command" in err


@pytest.mark.parametrize("rows", [
    snapshot(("gateway", "running"), ("gateway", "exited")),
    snapshot(("gateway", "unexpected")),
    snapshot(("unknown", "running")),
    json.dumps(dict(project="other", component="gateway", state="running")),
])
def test_ambiguous_live_observations_are_rejected(monkeypatch, capsys, rows):
    monkeypatch.setattr(operator_cli, "docker_snapshot", lambda project: rows)
    assert operator_cli.main(["--project", PROJECT, "get", "components"]) == 2
    assert "running" not in capsys.readouterr().out


def test_one_shot_is_project_scoped_and_disallows_remote_context(monkeypatch, capsys):
    flags = []
    def run(args, **kwargs):
        flags.append(args)
        return subprocess.CompletedProcess(args, 0, stdout="tcp://remote.example:2376\n")
    monkeypatch.setattr(operator_cli.subprocess, "run", run)
    assert operator_cli.main(["--project", PROJECT, "get", "components"]) == 2
    assert len(flags) == 1 and flags[0][3:5] == ["context", "inspect"]
    assert "local Docker" in capsys.readouterr().err
    with pytest.raises(SystemExit):
        operator_cli.main(["--project", "other-project", "get", "components"])
    assert len(flags) == 1


def test_nbsrctl_exposes_lab_from_the_same_entry_point(monkeypatch, capsys):
    invoked = []
    monkeypatch.setattr(operator_cli, "run_lab", lambda: invoked.append(True) or 0, raising=False)
    assert operator_cli.main(["lab"]) == 0
    tty = io.StringIO("get clients\nlab\nget clients\nexit\n")
    monkeypatch.setattr(tty, "isatty", lambda: True)
    monkeypatch.setattr("sys.stdin", tty)
    assert operator_cli.main(["shell"]) == 0
    assert invoked == [True, True]
    out = capsys.readouterr().out
    assert "Lab ended; back at nbsr>. Type lab to start a fresh run." in out
    assert out.count("get clients works only at nbsr-lab>. Type lab to start a fresh run.") == 2


def test_access_actions_use_nbsrctl_without_a_second_operator_cli(monkeypatch):
    calls = []
    monkeypatch.setattr(operator_cli, "run_fixture", lambda *args: calls.append(args) or 0, raising=False)
    for step in ("enroll", "grant", "rehearse-revoke", "status", "export"):
        assert operator_cli.main(["lab-access", step, "--config", "test app.json", "--session", "lab-test"]) == 0
    assert calls == [("lab-access", step, "--config", "test app.json", "--session", "lab-test")
                     for step in ("enroll", "grant", "rehearse-revoke", "status", "export")]


def test_restart_rehearsal_uses_same_cli_and_cannot_target_a_project(monkeypatch):
    calls = []
    monkeypatch.setattr(operator_cli, "run_fixture", lambda *args: calls.append(args) or 0)
    assert operator_cli.main(["lab-restart"]) == 0
    with pytest.raises(SystemExit):
        operator_cli.main(["--project", PROJECT, "lab-restart"])
    assert calls == [("lab-restart",)]


def test_restart_rehearsal_can_select_isolated_docker(monkeypatch):
    calls = []
    monkeypatch.setattr(operator_cli, "run_fixture", lambda *args: calls.append(args) or 0)
    assert operator_cli.main(["lab-restart", "--docker"]) == 0
    assert calls == [("lab-restart", "--docker")]


def test_start_refuses_offline_config_without_operational_authority(capsys):
    from pathlib import Path

    example = Path(__file__).resolve().parents[1] / "deploy/single-instance/config.example.json"
    assert operator_cli.main(["start", "--config", str(example)]) == 1
    assert json.loads(capsys.readouterr().out) == {
        "status": "START_BLOCKED", "reason": "operator_authority_unavailable",
        "ready": False, "references_verified": False,
    }


def test_start_rejects_invalid_input_before_readiness(tmp_path, capsys):
    config = tmp_path / "invalid.json"
    config.write_text('{"unknown":"never-print-this"}', encoding="utf-8")
    assert operator_cli.main(["start", "--config", str(config)]) == 2
    result = capsys.readouterr().out
    assert json.loads(result) == {
        "status": "START_BLOCKED", "reason": "config_invalid",
        "ready": False, "references_verified": False,
    }
    assert "never-print-this" not in result


@pytest.mark.parametrize("validator_result", [
    (0, '{"status":"READY","ready":true}'),
    (0, '{"status":"CONFIG_VALID_OFFLINE","ready":true,"references_verified":false,"service_count":1}'),
    (1, '{"status":"CONFIG_VALID_OFFLINE","ready":false,"references_verified":false,"service_count":1}'),
    (0, "not JSON"),
    None,
])
def test_start_refuses_unusable_validator_without_launching_a_runtime(
    monkeypatch, capsys, validator_result
):
    calls = []

    def run(args, **kwargs):
        calls.append(args)
        assert len(calls) == 1
        assert args[2].endswith("validate_config.py")
        assert args[3:] == ["--json", "offline.json"]
        assert kwargs["timeout"] == 5
        if validator_result is None:
            raise subprocess.TimeoutExpired(args, 5)
        code, stdout = validator_result
        return subprocess.CompletedProcess(args, code, stdout=stdout)

    monkeypatch.setattr(operator_cli.subprocess, "run", run)
    assert operator_cli.main(["start", "--config", "offline.json"]) == 2
    assert len(calls) == 1
    assert json.loads(capsys.readouterr().out) == {
        "status": "START_BLOCKED", "reason": "config_check_unavailable",
        "ready": False, "references_verified": False,
    }


def test_start_refusal_from_real_cli_leaves_local_ports_and_origin_untouched(tmp_path):
    import socket
    import sys
    from pathlib import Path

    checkout = Path(__file__).resolve().parents[1]
    base = checkout / "deploy/single-instance/config.example.json"
    config = json.loads(base.read_text(encoding="utf-8"))
    with (
        socket.socket(socket.AF_INET, socket.SOCK_STREAM) as origin,
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as gateway,
        socket.socket(socket.AF_INET, socket.SOCK_STREAM) as proxy,
    ):
        origin.bind(("127.0.0.1", 0))
        origin.listen()
        origin.setblocking(False)
        gateway.bind(("127.0.0.1", 0))
        proxy.bind(("127.0.0.1", 0))
        gateway_address, proxy_address = gateway.getsockname(), proxy.getsockname()
        gateway.close()
        proxy.close()
        config["gateway"]["endpoint"] = dict(zip(("host", "port"), gateway_address, strict=True))
        config["client"]["proxy"] = dict(zip(("host", "port"), proxy_address, strict=True))
        target = config["origin"]["services"][0]["target"]
        target["host"], target["port"] = origin.getsockname()
        path = tmp_path / "startup check.json"
        path.write_text(json.dumps(config), encoding="utf-8")

        result = subprocess.run(
            [sys.executable, "-B", "-m", "nbsr.operator_cli", "start", "--config", str(path)],
            cwd=checkout, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=8, check=False,
        )
        assert result.returncode == 1, (result.stdout, result.stderr)
        assert json.loads(result.stdout) == {
            "status": "START_BLOCKED", "reason": "operator_authority_unavailable",
            "ready": False, "references_verified": False,
        }
        with pytest.raises(BlockingIOError):
            origin.accept()
        with (
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as free_gateway,
            socket.socket(socket.AF_INET, socket.SOCK_STREAM) as free_proxy,
        ):
            if sys.platform == "win32":
                free_gateway.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                free_proxy.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            free_gateway.bind(gateway_address)
            free_proxy.bind(proxy_address)

@pytest.mark.parametrize("failure", [None, "gateway", "origin", "proxy", "collision"])
def test_real_local_start_checks_every_endpoint(tmp_path, failure):
    import sys
    from pathlib import Path

    checkout = Path(__file__).resolve().parents[1]
    base = checkout / "deploy/single-instance/config.example.json"
    config = json.loads(base.read_text(encoding="utf-8"))
    gateway = config["gateway"]["endpoint"]
    proxy = config["client"]["proxy"]
    origin = config["origin"]["services"][0]["target"]
    gateway["host"], proxy["host"], origin["host"] = "127.0.0.1", "127.0.0.1", "127.0.0.1"
    if failure == "gateway":
        gateway["host"] = "gateway.example.test"
    if failure == "origin":
        origin["host"] = "192.168.2.9"
    if failure == "proxy":
        proxy["host"] = "::1"
    if failure == "collision":
        origin["port"] = proxy["port"]
    cfg = tmp_path / "operator local.json"
    cfg.write_text(json.dumps(config), encoding="utf-8")
    cmd = [sys.executable, "-B", "-m", "nbsr.operator_cli", "start", "--profile", "local", "--config", str(cfg)]
    result = subprocess.run(cmd, cwd=checkout, capture_output=True, text=True, timeout=8, check=False)
    assert result.returncode == (2 if failure else 1), (result.stdout, result.stderr)
    assert json.loads(result.stdout) == {
        "status": "START_BLOCKED", "reason": "config_invalid" if failure else "operator_authority_unavailable",
        "ready": False, "references_verified": False,
    }

def test_signed_start_quic_stays_in_the_existing_lab(monkeypatch):
    calls = []
    monkeypatch.setattr(operator_cli, "run_fixture", lambda *args: calls.append(args) or 0)
    assert operator_cli.main(["lab-restart", "--signed-start-quic"]) == 0
    with pytest.raises(SystemExit):
        operator_cli.main(["lab-restart", "--signed-start-quic", "--docker"])
    with pytest.raises(SystemExit):
        operator_cli.main(["--project", PROJECT, "lab-restart", "--signed-start-quic"])
    assert calls == [("lab-restart", "--signed-start-quic")]

def test_operational_local_start_uses_explicit_native_gateway(monkeypatch, tmp_path):
    flags = ["gateway-exe", "policy", "retained-state", "tls-cert", "tls-key", "authority-state", "authority-key"]
    config = tmp_path / "my-app.json"
    config.touch()
    argv = ["start", "--profile", "local", "--config", str(config), "--run-seconds", "2"]
    files = {}
    for flag in flags:
        path = tmp_path / flag
        path.touch()
        files[flag] = str(path.resolve())
        argv.extend(("--" + flag, str(path)))
    calls = []

    def invoke(command, **kwargs):
        calls.append((command, kwargs))
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(operator_cli.subprocess, "run", invoke)
    assert operator_cli.main(argv) == 0
    command, call = calls[0]
    assert command[0] == files["gateway-exe"]
    assert command[1:3] == ["--config", str(config.resolve())]
    assert command[-2:] == ["--run-seconds", "2"]
    assert call == {"stdin": subprocess.DEVNULL, "check": False}
    with pytest.raises(SystemExit):
        operator_cli.main(argv[:-2])
    with pytest.raises(SystemExit):
        operator_cli.main(argv + ["--authority-exe", files["gateway-exe"]])
    assert len(calls) == 1

def test_first_run_shell_guides_a_fresh_lab_and_exports_safe_evidence(monkeypatch, capsys, tmp_path):
    monkeypatch.setattr(operator_cli, "_WINDOWS_LAB", True, raising=False)
    monkeypatch.setattr(operator_cli.shutil if hasattr(operator_cli, "shutil") else __import__("shutil"),
                        "which", lambda _: "go")
    monkeypatch.setattr(__import__("tempfile"), "tempdir", str(tmp_path))
    calls = []
    def report(*args):
        calls.append(args)
        step = args[1]
        return 0, {"passed": True, "ready": False, "pilot_authorized": False,
                   "recorded_stage": "SELECTIVE_REVOCATION_REHEARSED",
                   "format": "nbsr-lab-evidence-v1", "receipt_authenticity_verified": False,
                   "restart_verified": False, "effective_app": "A", "config_sha256": "a" * 64,
                   "mode": "development-lab-receipts-only", "checks": {}, "device_sha256": "must-not-leak"}
    monkeypatch.setattr(operator_cli, "_fixture_report", report, raising=False)
    monkeypatch.setattr("sys.stdin", io.StringIO(
        "enroll\nquickstart\nquickstart\nenroll\ngrant\nrehearse-revoke\nstatus\nlogs\nexport\nexit\n"))
    assert operator_cli.main(["shell"]) == 0
    out, err = capsys.readouterr()
    assert "Type quickstart" in err
    assert "already active" in err
    assert "must-not-leak" not in out + err
    assert [call[1] for call in calls] == ["enroll", "grant", "rehearse-revoke", "status", "export"]
    lab, = tmp_path.iterdir()
    cfg = json.loads((lab / "app.json").read_bytes())
    assert cfg["origin"]["services"][0]["target"]["host"] == "127.0.0.1"
    assert cfg["origin"]["services"][0]["target"]["port"] == 18761
    assert all(call[3] == str(lab / "app.json") and call[5] == str(lab / "lab-first") for call in calls)
    log = (lab / "operator.jsonl").read_text(encoding="utf-8")
    assert "rehearse-revoke" in log and "must-not-leak" not in log
    assert "device_sha256" not in json.loads((lab / "evidence.json").read_bytes())


def test_shell_quickstart_cannot_use_a_selected_project(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO("quickstart\nexit\n"))
    assert operator_cli.main(["--project", PROJECT, "shell"]) == 0
    assert "without --project" in capsys.readouterr().err


def test_resolver_rehearsal_uses_same_cli_and_cannot_target_a_project(monkeypatch, capsys):
    calls = []
    monkeypatch.setattr(operator_cli, "run_resolver_lab", lambda: calls.append(True) or 0, raising=False)
    assert operator_cli.main(["lab-resolve"]) == 0
    monkeypatch.setattr("sys.stdin", io.StringIO("help\nlab-resolve\nexit\n"))
    assert operator_cli.main(["shell"]) == 0
    output = capsys.readouterr().out
    assert "lab-resolve" in output and calls == [True, True]
    with pytest.raises(SystemExit):
        operator_cli.main(["--project", PROJECT, "lab-resolve"])
    assert calls == [True, True]

def test_named_resolver_rehearsal_routes_the_selected_service_in_the_same_shell(monkeypatch, capsys):
    calls = []
    monkeypatch.setattr(operator_cli, "run_named_resolver_lab", lambda name: calls.append(name) or 0, raising=False)
    assert operator_cli.main(["lab-resolve", "--service", "orders.nbsr.test"]) == 0
    monkeypatch.setattr("sys.stdin", io.StringIO("lab-resolve --service inventory.nbsr.test\nlab-resolve --service example.com\nexit\n"))
    assert operator_cli.main(["shell"]) == 0
    assert calls == ["orders.nbsr.test", "inventory.nbsr.test"]
    assert "local .test" in capsys.readouterr().err
    with pytest.raises(SystemExit):
        operator_cli.main(["lab-resolve", "--service", "https://orders.nbsr.test"])

def test_named_resolver_rehearsal_can_select_private_inventory_app(monkeypatch):
    calls = []
    monkeypatch.setattr(operator_cli, "run_named_resolver_lab", lambda name, app: calls.append((name, app)) or 0)
    assert operator_cli.main(["lab-resolve", "--service", "inventory.nbsr.test", "--app", "inventory"]) == 0
    monkeypatch.setattr("sys.stdin", io.StringIO("lab-resolve --service inventory.nbsr.test --app inventory\nexit\n"))
    assert operator_cli.main(["shell"]) == 0
    assert calls == [("inventory.nbsr.test", "inventory")] * 2
    with pytest.raises(SystemExit):
        operator_cli.main(["lab-resolve", "--app", "inventory"])


def test_detailed_shell_help_is_read_only_for_every_command(monkeypatch, capsys):
    topics = ('help', 'quickstart', 'enroll', 'grant', 'rehearse-revoke', 'status', 'logs',
              'export', 'get components', 'get clients', 'lab', 'lab-live', 'lab-restart', 'lab-resolve', 'exit')
    def unexpected(*args, **kwargs):
        pytest.fail('help must not start or modify anything')
    for name in ('_quickstart', '_guided_action', 'get_components', 'run_lab', 'run_fixture', 'run_resolver_lab', 'run_named_resolver_lab'):
        monkeypatch.setattr(operator_cli, name, unexpected)
    commands = '\n'.join(line for topic in topics for line in (f'help {topic}', f'{topic} --help'))
    monkeypatch.setattr('sys.stdin', io.StringIO(commands + '\nexit\n'))
    assert operator_cli.main(['shell']) == 0
    out, err = capsys.readouterr()
    assert not err
    assert out.count('Usage:') == 2 * len(topics)
    assert out.count('Purpose:') == 2 * len(topics)
    assert out.count('Example:') == 2 * len(topics)
    assert '--app inventory' in out and '--signed-start-quic' in out
