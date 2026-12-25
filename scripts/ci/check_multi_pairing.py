"""Build and run the opt-in multi-client HTTPS/backend integration on loopback."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
TAGS = "connector_development,stage6_quic,stage11_quic,roadmap_join,roadmap_fixture,nbsr_live_enrollment_lab"


def native_suite_passed(returncode, output):
    return (returncode == 0 and "Ran 2 tests" in output and "skipped" not in output
            and "test_shared_gateway_two_independent_https_clients" in output
            and "test_renewable_controller_check_open_hold" in output)


def main():
    env = {k:v for k,v in os.environ.items() if not k.upper().startswith(("NBSR_", "S11_HOME_", "GOWORK"))}
    env.update(GOWORK="off",GOENV="off",GOTELEMETRY="off",GOTOOLCHAIN="local",GOPROXY="off",GOSUMDB="off",GOMAXPROCS="2",CGO_ENABLED="0")
    with tempfile.TemporaryDirectory(prefix="nbsr-multi-https-ci-") as directory:
        binary = Path(directory)/("nbsr-multi-worker.exe" if os.name == "nt" else "nbsr-multi-worker")
        result = subprocess.run(["go","test","-mod=readonly","-p=2",f"-tags={TAGS}","-c","-o",str(binary),"./wirepeer"],
                                cwd=ROOT/"interop/nbsr-go-peer",env=env,timeout=120,check=False)
        if result.returncode or not binary.is_file():
            return 1
        env["NBSR_MULTI_TEST_BINARY"] = str(binary)
        check = subprocess.run([sys.executable,"-B","scripts/lab/test_multi_pair_shell.py","-v"],cwd=ROOT,env=env,
                               timeout=90,check=False,capture_output=True,text=True)
        output=check.stdout+check.stderr
        print(output,end="")
        return 0 if native_suite_passed(check.returncode, output) else 1


if __name__ == "__main__":
    raise SystemExit(main())
