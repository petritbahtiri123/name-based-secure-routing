"""Opt-in Windows loopback integration; never talks to an installed system."""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys

import pytest

HERE = Path(__file__).resolve().parent
pytestmark = pytest.mark.skipif(
    sys.platform != "win32" or os.getenv("NBSR_RUN_WINDOWS_OPERATOR_LAB") != "1",
    reason="explicit opt-in to Windows loopback fixture integration required",
)


@pytest.mark.parametrize("port,alias", [(18761, "A"), (18762, "B")])
def test_operator_cli_selective_revocation(tmp_path, port, alias):
    example = json.loads((HERE / "config.example.json").read_bytes())
    target = example["origin"]["services"][0]["target"]
    target.update(host="127.0.0.1", port=port)
    cfg = tmp_path / "app.json"
    cfg.write_text(json.dumps(example), encoding="utf-8")
    target["port"] = 18762 if port == 18761 else 18761
    other = tmp_path / "other.json"
    other.write_text(json.dumps(example), encoding="utf-8")
    session = tmp_path / "lab-check"

    def step(action, code=0, config=cfg):
        result = subprocess.run(
            [sys.executable, "-B", "-m", "nbsr.operator_cli", "lab-access", action,
             "--config", str(config), "--session", str(session)],
            capture_output=True, text=True, timeout=100, check=False,
        )
        assert result.returncode == code, result.stdout + result.stderr
        record = json.loads(result.stdout)
        assert record["passed"] is (code == 0)
        assert record["ready"] is record["pilot_authorized"] is False
        return record

    assert step("status")["recorded_stage"] == "NOT_STARTED"
    step("export", 2)
    step("grant", 2)
    enrolled = step("enroll")
    assert step("status")["recorded_stage"] == "ENROLLED"
    step("rehearse-revoke", 2)
    granted = step("grant")
    assert step("status")["recorded_stage"] == "GRANT_REHEARSED"
    step("rehearse-revoke", 2, other)
    revoked = step("rehearse-revoke")
    status = step("status")
    assert status["recorded_stage"] == "SELECTIVE_REVOCATION_REHEARSED"
    assert status["restart_verified"] is False
    report = step("export")
    assert report["format"] == "nbsr-lab-evidence-v1"
    assert report["receipt_authenticity_verified"] is False
    assert report["restart_verified"] is False
    assert report["config_sha256"] == revoked["config_sha256"]
    assert report["effective_app"] == alias
    assert report["checks"]["enroll"] == {"application_requests": 0}
    assert report["checks"]["grant"] == {"application_requests": 1}
    assert report["checks"]["rehearse-revoke"] == {
        "target_before": 1, "target_after": 0, "control_before": 1, "control_after": 1,
        "control_same_stream": True, "target_reset": True, "target_fresh_denied": True,
        "uses_fresh_fixture_grants": True,
    }
    assert revoked["device_sha256"] not in json.dumps(report)
    assert str(session) not in json.dumps(report)
    step("export", 2, other)
    step("rehearse-revoke", 2)
    assert revoked == json.loads((session / "rehearse-revoke.json").read_bytes())
    assert enrolled["device_sha256"] == granted["device_sha256"] == revoked["device_sha256"]
    assert enrolled["application_requests"] == 0 and granted["application_requests"] == 1
    assert revoked["effective_app"] == alias
    assert revoked["target_before"] == 1 and revoked["target_after"] == 0
    assert revoked["control_before"] == revoked["control_after"] == 1
    assert revoked["target_reset"] and revoked["target_fresh_denied"] and revoked["control_same_stream"]
    assert revoked["uses_fresh_fixture_grants"]
    with socket.socket() as endpoint:
        endpoint.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        endpoint.bind(("127.0.0.1", port))


@pytest.mark.parametrize("command,expected", [
    ("get clients\n\nrevoke B\nrevoke A\n", "LAB_REVOKED A active=0 fresh=denied B=same-stream"),
    ("get client\nget clients\nexit\n", "LAB_CANCELLED no revocation applied"),
    ("get clients\n", "LAB_CANCELLED no revocation applied"),
])
def test_terminal_requires_operator_decision(command, expected):
    result = subprocess.run([sys.executable, "-B", "-m", "nbsr.operator_cli", "lab"],
                            input=command, capture_output=True, text=True, timeout=145, check=False)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "nbsr-lab>" in result.stdout and "A=1 B=1" in result.stdout
    assert expected in result.stdout
    if command.startswith("get client\n"):
        assert "Did you mean get clients?" in result.stdout
    if "revoke B" in command:
        assert result.stdout.count("Unknown command") == 1
    else:
        assert "LAB_REVOKED" not in result.stdout


def test_terminal_allows_human_pause_before_revoke():
    import time

    with subprocess.Popen([sys.executable, "-B", "-m", "nbsr.operator_cli", "lab"],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True) as process:
        greeting = process.stdout.readline()
        assert greeting.startswith("Local synthetic lab."), greeting
        time.sleep(36)
        stdout, _ = process.communicate("get clients\nrevoke A\n", timeout=35)
        assert process.returncode == 0, greeting + stdout
        assert "LAB_REVOKED A active=0 fresh=denied B=same-stream" in stdout


def test_fresh_windows_guided_shell_real_lab(tmp_path):
    env = dict(os.environ, TEMP=str(tmp_path), TMP=str(tmp_path))
    result = subprocess.run(
        [sys.executable, "-B", "-m", "nbsr.operator_cli", "shell"],
        input="quickstart\nstatus\nenroll\ngrant\nrehearse-revoke\nlogs\nexport\nexit\n",
        capture_output=True, encoding="utf-8", timeout=310, env=env, check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "FAILED:" not in result.stdout, result.stdout + result.stderr
    assert "PASS: NOT_STARTED" in result.stdout
    lab, = tmp_path.glob("nbsr-quickstart-*")
    report = json.loads((lab / "evidence.json").read_bytes())
    assert report["checks"]["enroll"]["application_requests"] == 0
    assert report["checks"]["grant"]["application_requests"] == 1
    assert report["checks"]["rehearse-revoke"]["control_same_stream"] is True
    assert report["checks"]["rehearse-revoke"]["target_fresh_denied"] is True
    assert report["ready"] is report["pilot_authorized"] is False
    assert "device_sha256" not in json.dumps(report)
    actions = [json.loads(line)["action"] for line in (lab / "operator.jsonl").read_text().splitlines()]
    assert actions == ["status", "enroll", "grant", "rehearse-revoke", "export"]
    with socket.socket() as endpoint:
        endpoint.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        endpoint.bind(("127.0.0.1", 18761))
