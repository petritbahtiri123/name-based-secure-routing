import io
import pytest
from nbsr import operator_cli

def test_live_enrollment_uses_existing_shell_and_rejects_project_scope(monkeypatch):
    calls = []
    monkeypatch.setattr(operator_cli, "run_fixture", lambda *args: calls.append(args) or 0)
    assert operator_cli.main(["lab-live"]) == 0
    with pytest.raises(SystemExit):
        operator_cli.main(["--project", "nbsr-s7-0123456789ab", "lab-live"])
    tty = io.StringIO("lab-live\nexit\n")
    monkeypatch.setattr(tty, "isatty", lambda: True)
    monkeypatch.setattr("sys.stdin", tty)
    assert operator_cli.main(["shell"]) == 0
    assert calls == [("lab-live",), ("lab-live",)]
