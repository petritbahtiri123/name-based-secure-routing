from unittest.mock import Mock

import pytest

from scripts import run_performance_validation as runner


def test_live_peer_timeout_returns_to_owner(tmp_path, monkeypatch):
    server = Mock()
    server.poll.return_value = None
    server.stderr.read.side_effect = AssertionError("live pipe read")
    clock = Mock()
    clock.monotonic.side_effect = [0, 10]
    monkeypatch.setattr(runner, "time", clock)
    monkeypatch.setattr(runner.subprocess, "Popen", Mock(return_value=server))

    with pytest.raises(RuntimeError, match="peer readiness timeout"):
        runner.direct_samples(tmp_path / "peer", tmp_path, 1, 1, "cold", tmp_path)
    server.stderr.read.assert_not_called()
    server.terminate.assert_called_once_with()
    server.wait.assert_called_once_with(10)


def test_exited_peer_preserves_diagnostics(tmp_path):
    server = Mock()
    server.poll.return_value = 1
    server.stderr.read.return_value = "peer startup failed"
    with pytest.raises(RuntimeError, match="peer startup failed"):
        runner.wait_ready(tmp_path / "ready", server)
