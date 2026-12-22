"""Private owner-console bridge to the actual Go desktop control lab.

No admin HTTP/RPC listener; the GUI is handed only pair/check callbacks. The
existing SO_PEERCRED operator service can instead authorize the local shell.
Grant verification is not an application receipt in this stage.
"""
from pathlib import Path
import json
import os
import queue
import re
import subprocess
import threading

from pairing_https import unique_json

_STATES = frozenset({"not_enrolled", "pending", "policy_denied", "grant_verified", "revoked", "unverified", "application_proved", "application_unverified"})


class DesktopControlBackend:
    def __init__(self, binary, gateway_binary=None):
        path = Path(binary).absolute()
        expected = "nbsr-demo-client.exe" if os.name == "nt" else "nbsr-demo-client"
        if path.name != expected or path.is_symlink() or path.resolve(strict=True) != path or not path.is_file():
            raise ValueError("explicit canonical NBSR demo client lab executable required")
        args = [str(path), "--internal-desktop-control"]
        if gateway_binary is not None:
            gateway = Path(gateway_binary).absolute()
            expected_gateway = "nbsr-local-gateway.exe" if os.name == "nt" else "nbsr-local-gateway"
            if gateway.name != expected_gateway or gateway.is_symlink() or gateway.resolve(strict=True) != gateway or not gateway.is_file():
                raise ValueError("explicit canonical signed local gateway lab executable required")
            args.extend(["--gateway-binary", str(gateway)])
        self.application_enabled = gateway_binary is not None
        self.lock = threading.RLock()
        self.responses = queue.Queue(maxsize=2)
        self.closed = False
        env = dict(os.environ, NBSR_DESKTOP_CONTROL_PRIVATE="1")
        self.process = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        stderr=subprocess.DEVNULL, env=env, shell=False,
                                        creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()
        try:
            ready = self._response()
            if set(ready) != {"status", "state", "service"} or ready["status"] != "ok" or ready["state"] != ("desktop-application-proof" if self.application_enabled else "desktop-control-only") or not re.fullmatch(r"[a-z0-9][a-z0-9.\-]{0,79}", ready["service"]):
                raise ValueError("invalid desktop control backend")
            self.service = ready["service"]
        except Exception:
            self.close()
            raise

    def _read(self):
        try:
            while True:
                raw = self.process.stdout.readline(4097)
                if not raw or len(raw) > 4096 or not raw.endswith(b"\n"):
                    break
                self.responses.put_nowait(unique_json(raw))
        except (OSError, ValueError, UnicodeError, queue.Full):
            pass
        finally:
            try:
                self.responses.put_nowait(None)
            except queue.Full:
                pass

    def _response(self, timeout=12):
        value = self.responses.get(timeout=timeout)
        if type(value) is not dict or value.get("status") not in ("ok", "denied", "error"):
            raise ValueError("desktop response not verified")
        return value

    def _call(self, action, words=None):
        with self.lock:
            if self.closed:
                raise RuntimeError("desktop control lab closed")
            message = {"action": action}
            if words is not None:
                message["words"] = words
            raw = (json.dumps(message, separators=(",", ":")) + "\n").encode()
            if len(raw) > 1024:
                raise ValueError("desktop command too large")
            try:
                self.process.stdin.write(raw)
                self.process.stdin.flush()
                return self._response(timeout=30 if action == "application" else 12)
            except Exception:
                self.close()
                raise

    def pair(self):
        response = self._call("pair")
        if response.get("status") != "ok" or set(response) != {"status", "receipt"} or type(response["receipt"]) is not dict:
            return None
        return response["receipt"]

    def check(self):
        response = self._call("check")
        state = response.get("state")
        if set(response) != {"status", "state"} or response["status"] != "ok" or type(state) is not str or state not in _STATES:
            state = "unverified"
        return {"state": state}

    def prove_application(self):
        if not self.application_enabled:
            return None
        response = self._call("application")
        if response.get("status") != "ok" or set(response) != {"status", "application"}:
            return None
        receipt = response["application"]
        if (type(receipt) is not dict or set(receipt) != {"http_status", "origin_hits", "body_sha256", "cleanup_confirmed"}
                or type(receipt["http_status"]) is not int or receipt["http_status"] != 200
                or type(receipt["origin_hits"]) is not int or receipt["origin_hits"] != 1
                or type(receipt["body_sha256"]) is not str or not re.fullmatch(r"[0-9a-f]{64}", receipt["body_sha256"])
                or receipt["cleanup_confirmed"] is not True):
            return None
        return receipt

    def owner_command(self, words):
        # Only the private owner console or the authenticated operator socket
        # may call this method. Never pass it to the GUI callbacks.
        from operator_access import command_action
        if command_action(words, fingerprint_service=self.service) is None:
            raise ValueError("operator command rejected")
        response = self._call("operator", words)
        if set(response) != {"status", "message"} or response["status"] != "ok" or type(response["message"]) is not str:
            raise ValueError("operator command rejected")
        return response["message"]

    def close(self):
        with self.lock:
            if self.closed:
                return
            self.closed = True
            try:
                if self.process.poll() is None:
                    self.process.stdin.write(b'{"action":"quit"}\n')
                    self.process.stdin.flush()
                    self.process.stdin.close()
                    self.process.wait(timeout=4)
            except (OSError, subprocess.TimeoutExpired):
                if self.process.poll() is None:
                    self.process.kill()
                    self.process.wait(timeout=4)
            finally:
                if not self.process.stdin.closed:
                    self.process.stdin.close()
                self.process.stdout.close()
                self.reader.join(timeout=2)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


def run_desktop_control(binary, policy_path=None, gateway_binary=None):
    from contextlib import nullcontext
    from desktop_client import run_desktop
    from operator_access import load_policy, serve_operator

    stop = threading.Event()
    with DesktopControlBackend(binary, gateway_binary) as backend:
        if policy_path is not None:
            policy_path = Path(policy_path).absolute()
            policy = load_policy(policy_path, policy_path.parent)
            operator = serve_operator(policy, backend.owner_command, fingerprint_service=backend.service)
            print("NBSR control-only RBAC lab. Use authenticated operator shell. Owner: exit.", flush=True)
        else:
            operator = nullcontext()
            print("NBSR private control-only owner console. Type help or exit.", flush=True)

        def console():
            while not stop.is_set():
                try:
                    words = input("nbsr> ").split()
                except EOFError:
                    stop.set()
                    break
                if words == ["exit"]:
                    stop.set()
                    break
                if words and policy_path is None:
                    try:
                        print(backend.owner_command(words), flush=True)
                    except Exception:
                        print("Operator action denied or unverified.", flush=True)
                elif words:
                    print("Use authenticated operator socket.", flush=True)

        with operator:
            threading.Thread(target=console, daemon=True).start()
            run_desktop(None, backend.pair, backend.check, require_fingerprint=True, control_only=True, stop_requested=stop.is_set, prove=backend.prove_application if backend.application_enabled else None)
            stop.set()
    return 0


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("binary")
    parser.add_argument("--rbac-policy")
    parser.add_argument("--gateway-binary")
    args = parser.parse_args()
    try:
        raise SystemExit(run_desktop_control(args.binary, args.rbac_policy, args.gateway_binary))
    except (OSError, RuntimeError, ValueError):
        print("Isolated desktop control lab unavailable.", file=__import__("sys").stderr)
        raise SystemExit(2)
