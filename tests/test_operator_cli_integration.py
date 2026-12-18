import os
import subprocess
import sys
import uuid

import pytest

pytestmark = pytest.mark.skipif(
    sys.platform != "win32" or os.getenv("NBSR_RUN_WINDOWS_OPERATOR_LAB") != "1",
    reason="opt-in test of the local Windows Docker Desktop engine",
)
_IMAGE = "docker.io/library/alpine@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f"


def test_interactive_cli_observes_a_local_container_stop():
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith(("DOCKER_", "COMPOSE_"))}
    docker = ["docker", "--context", "desktop-linux"]
    project = "nbsr-s7-" + uuid.uuid4().hex[:12]

    def call(args, **kw):
        return subprocess.run(args, env=env, capture_output=True, text=True, timeout=20, check=True, **kw).stdout

    assert call([*docker, "context", "inspect", "desktop-linux", "--format", "{{.Endpoints.docker.Host}}"]).strip().startswith(
        "npipe:////./pipe/"
    )
    ctl = [sys.executable, "-B", "-m", "nbsr.operator_cli", "--project", project]
    assert "gateway\tmissing" in call([*ctl, "get", "components"])
    cid = call([
        *docker, "create", "--name", project + "-gateway-cli-test", "--label", "com.docker.compose.project=" + project,
        "--label", "com.docker.compose.service=gateway", "--pull", "never", "--network", "none", "--read-only",
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--user", "65534:65534",
        "--memory", "32m", "--pids-limit", "8", _IMAGE, "sleep", "60",
    ]).strip()
    try:
        assert "gateway\tcreated" in call([*ctl, "get", "components"])
        call([*docker, "start", cid])
        out = call([*ctl, "shell"], input="get components\nexit\n")
        assert "nbsr>" in out and "gateway\trunning" in out and "origin\tmissing" in out
        call([*docker, "stop", "--time", "1", cid])
        assert "gateway\texited" in call([*ctl, "get", "components"])
    finally:
        call([*docker, "rm", "-f", cid])
    assert "gateway\tmissing" in call([*ctl, "get", "components"])
