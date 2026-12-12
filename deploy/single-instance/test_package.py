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
