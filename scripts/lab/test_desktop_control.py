import contextlib
import hashlib
import json
import queue
import shutil
import subprocess
import threading
import os
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

from desktop_client import ViewState
from desktop_control import DesktopControlBackend
from nbsr import operator_cli
from operator_access import DurableOperatorAudit, OperatorAccess


class DesktopControlViewTest(unittest.TestCase):
    def test_grant_is_not_an_origin_receipt(self):
        state = ViewState(require_fingerprint=True, control_only=True)
        state.checked({"state": "grant_verified"})
        self.assertFalse(state.may_open)
        self.assertIn("application not verified", state.status)
        state.checked(200)
        self.assertFalse(state.may_open)
        state.checked({"state": "revoked"})
        self.assertFalse(state.may_open)
        self.assertIn("gateway not verified", state.status)

    def test_existing_shell_selects_private_control_mode(self):
        with patch.object(operator_cli, "run_desktop_control", return_value=0) as run:
            self.assertEqual(operator_cli.main(["shell", "--desktop-control-binary", "fixture.exe"]), 0)
            run.assert_called_once_with("fixture.exe", None)
        with self.assertRaises(SystemExit):
            operator_cli.main(["shell", "--desktop-control-binary", "fixture.exe", "--lab-profile", "x"])

    def test_one_shot_application_receipt_is_not_a_browser_session(self):
        state = ViewState(require_fingerprint=True, control_only=True)
        state.checked({"state": "grant_verified"})
        self.assertTrue(state.can_prove)
        state.application_result({"http_status": 200, "origin_hits": 0, "body_sha256": "a" * 64, "cleanup_confirmed": True})
        self.assertIsNone(state.application_receipt)
        self.assertFalse(state.may_open)
        state.application_result({"http_status": 200, "origin_hits": 1, "body_sha256": "a" * 64, "cleanup_confirmed": True})
        self.assertIn("HTTP 200", state.status)
        self.assertFalse(state.can_prove)
        self.assertFalse(state.may_open)

    def test_signed_gateway_requires_control_binary(self):
        with self.assertRaises(SystemExit):
            operator_cli.main(["shell", "--desktop-gateway-binary", "gateway.exe"])
        with patch.object(operator_cli, "run_desktop_control", return_value=0) as run:
            self.assertEqual(operator_cli.main(["shell", "--desktop-control-binary", "client.exe", "--desktop-gateway-binary", "gateway.exe"]), 0)
            run.assert_called_once_with("client.exe", None, "gateway.exe")


@unittest.skipUnless(os.environ.get("NBSR_TEST_DESKTOP_CONTROL_BINARY"), "explicit lab build required")
class DesktopControlActualProcessTest(unittest.TestCase):
    def test_owner_command_and_client_callbacks_share_actual_backend(self):
        path = Path(os.environ["NBSR_TEST_DESKTOP_CONTROL_BINARY"]).resolve(strict=True)
        state = ViewState(require_fingerprint=True, control_only=True)
        with DesktopControlBackend(path) as backend:
            self.assertEqual(backend.check(), {"state": "not_enrolled"})
            receipt = backend.pair()
            state.pair_result(receipt)
            self.assertTrue(state.code and state.fingerprint)
            self.assertEqual(backend.check(), {"state": "pending"})
            with self.assertRaises(ValueError):
                backend.owner_command(["approve", "C", state.code])
            backend.owner_command(["approve", "C", state.code, state.fingerprint])
            state.checked(backend.check())
            self.assertIn("denied", state.status)
            backend.owner_command(["grant", "C", backend.service])
            state.checked(backend.check())
            self.assertIn("Grant verified", state.status)
            self.assertFalse(state.may_open)
            backend.owner_command(["revoke", "C"])
            state.checked(backend.check())
            self.assertIn("New access denied", state.status)
            self.assertFalse(state.may_open)
            self.assertIn("pending", backend.owner_command(["status"]))
            self.assertNotIn(receipt["code"], str(state.diagnostics()))
            self.assertNotIn(receipt["fingerprint"], str(state.diagnostics()))
        self.assertIsNotNone(backend.process.poll())


@unittest.skipUnless(os.environ.get("NBSR_TEST_DESKTOP_CONTROL_BINARY") and os.environ.get("NBSR_TEST_DESKTOP_GATEWAY_BINARY"), "explicit signed desktop lab builds required")
class DesktopActualApplicationProcessTest(unittest.TestCase):
    def test_recovery_quorum_uses_actual_authority_and_signed_gateway(self):
        client = Path(os.environ["NBSR_TEST_DESKTOP_CONTROL_BINARY"]).resolve(strict=True)
        gateway = Path(os.environ["NBSR_TEST_DESKTOP_GATEWAY_BINARY"]).resolve(strict=True)
        # These numbers model independently authenticated UID inputs at the
        # backend boundary; this is not a real Linux two-UID socket test.
        with tempfile.TemporaryFile("w+b") as audit, DesktopControlBackend(client, gateway) as backend:
            access = OperatorAccess({1001: "admin", 1002: "auditor", 1003: "admin", 1004: "recovery", 1005: "recovery"},
                                    backend.owner_command, fingerprint_service=backend.service, journal=DurableOperatorAudit(audit))
            def command(uid, words):
                return access.handle(uid, {"command": words})
            def recover(words):
                requested = command(1004, ["recover", "request", *words])
                self.assertEqual(requested["status"], "ok")
                token = requested["message"].split()[2]
                self.assertEqual(command(1004, ["recover", "execute", token])["status"], "denied")
                self.assertEqual(command(1004, ["recover", "approve", token])["status"], "denied")
                self.assertEqual(command(1005, ["recover", "approve", token])["status"], "ok")
                self.assertEqual(command(1004, ["recover", "execute", token])["status"], "ok")
                self.assertEqual(command(1004, ["recover", "execute", token])["status"], "denied")
            receipt = backend.pair()
            self.assertEqual(backend.check(), {"state": "pending"})
            self.assertEqual(command(1003, ["approve", "C", receipt["code"], receipt["fingerprint"]])["status"], "ok")
            self.assertEqual(backend.check(), {"state": "policy_denied"})
            self.assertEqual(command(1002, ["grant", "C", backend.service])["status"], "denied")
            recover(["grant", "C", backend.service])
            self.assertEqual(backend.check(), {"state": "grant_verified"})
            application = backend.prove_application()
            self.assertEqual(application["http_status"], 200)
            self.assertEqual(application["origin_hits"], 1)
            self.assertTrue(application["cleanup_confirmed"])
            recover(["revoke", "C"])
            self.assertEqual(backend.check(), {"state": "revoked"})
            self.assertIsNone(backend.prove_application())
            audit.seek(0)
            raw = audit.read()
            self.assertNotIn(receipt["code"].encode(), raw)
            self.assertNotIn(receipt["fingerprint"].encode(), raw)
        self.assertIsNotNone(backend.process.poll())

    def test_real_origin_receipt_from_private_child_and_signed_gateway(self):
        client_path = Path(os.environ["NBSR_TEST_DESKTOP_CONTROL_BINARY"]).resolve(strict=True)
        gateway_path = Path(os.environ["NBSR_TEST_DESKTOP_GATEWAY_BINARY"]).resolve(strict=True)
        state = ViewState(require_fingerprint=True, control_only=True)
        with DesktopControlBackend(client_path, gateway_path) as backend:
            state.pair_result(backend.pair())
            backend.owner_command(["approve", "C", state.code, state.fingerprint])
            self.assertEqual(backend.check(), {"state": "policy_denied"})
            backend.owner_command(["grant", "C", backend.service])
            state.checked(backend.check())
            self.assertTrue(state.can_prove)
            receipt = backend.prove_application()
            self.assertIsNotNone(receipt)
            state.application_result(receipt)
            self.assertEqual(receipt["http_status"], 200)
            self.assertEqual(receipt["origin_hits"], 1)
            self.assertTrue(receipt["cleanup_confirmed"])
            self.assertFalse(state.may_open)
            self.assertIsNone(backend.prove_application())
            self.assertEqual(backend.check(), {"state": "application_proved"})
            backend.owner_command(["revoke", "C"])
            self.assertEqual(backend.check(), {"state": "revoked"})
        self.assertIsNotNone(backend.process.poll())

@contextlib.contextmanager
def protected_worker(binary, cwd, mode, profile_dir, trusted=None):
    """Test-only private parent; retain public commissioning outside profile."""
    responses = queue.Queue(maxsize=2)
    env = dict(os.environ, NBSR_DESKTOP_CONTROL_PRIVATE="1")
    process = subprocess.Popen(
        [str(binary), "--internal-desktop-profile", mode, str(profile_dir)],
        cwd=cwd, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, shell=False,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )

    def reader():
        try:
            while True:
                line = process.stdout.readline(16385)
                if not line or len(line) > 16384 or not line.endswith(b"\n"):
                    break
                responses.put_nowait(json.loads(line))
        except (OSError, ValueError, queue.Full):
            pass
        finally:
            try:
                responses.put_nowait(None)
            except queue.Full:
                pass

    thread = threading.Thread(target=reader, daemon=True)
    thread.start()

    def raw_send(value):
        process.stdin.write((json.dumps(value, separators=(",", ":")) + "\n").encode())
        process.stdin.flush()

    def read():
        value = responses.get(timeout=12)
        if type(value) is not dict or value.get("status") not in ("ok", "denied", "error"):
            raise ValueError("worker reply missing or invalid")
        return value

    def call(action, words=None):
        value = {"action": action}
        if words is not None:
            value["words"] = words
        raw_send(value)
        return read()

    try:
        if trusted is not None:
            raw_send(trusted)
        ready = read()
        if ready.get("state") != "desktop-protected-profile" or ready.get("status") != "ok":
            raise ValueError("protected profile startup not verified")
        yield call, process.pid
        if call("quit").get("status") != "ok" or process.wait(timeout=12) != 0:
            raise ValueError("protected profile did not exit cleanly")
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=5)
        process.stdin.close()
        process.stdout.close()
        thread.join(timeout=2)


@unittest.skipUnless(os.name == "nt" and os.environ.get("NBSR_TEST_DESKTOP_CONTROL_BINARY"),
                     "explicit Windows protected lab worker required")
class DesktopProtectedBinaryRestartTest(unittest.TestCase):
    def test_binary_only_explicit_profile_restart(self):
        path = Path(os.environ["NBSR_TEST_DESKTOP_CONTROL_BINARY"]).resolve(strict=True)
        with tempfile.TemporaryDirectory(prefix="nbsr-protected-binary-only-") as temp:
            base = Path(temp).resolve(strict=True)
            self.assertFalse((base / ".git").exists())
            binary = base / path.name
            shutil.copyfile(path, binary)
            self.assertEqual(hashlib.sha256(path.read_bytes()).digest(),
                             hashlib.sha256(binary.read_bytes()).digest())
            profile_dir = base / "owned-profile"
            with protected_worker(binary, base, "provision", profile_dir) as (call, first_pid):
                receipt = call("pair")["receipt"]
                self.assertEqual(call("operator", ["approve", "C", receipt["code"], receipt["fingerprint"]])["status"], "ok")
                self.assertEqual(call("check")["state"], "policy_denied")
                self.assertEqual(call("operator", ["grant", "C", "nbsr-demo-service-a-v1"])["status"], "ok")
                self.assertEqual(call("check")["state"], "grant_verified")
                trusted = call("profile")["profile"]
            with protected_worker(binary, base, "open", profile_dir, trusted) as (call, second_pid):
                self.assertNotEqual(first_pid, second_pid)
                self.assertEqual(call("pair")["status"], "error")
                self.assertEqual(call("check")["state"], "policy_denied")
                self.assertEqual(call("operator", ["status"])["message"], "C gateway revocation pending; new grants denied.")
            self.assertFalse((profile_dir / "acp-key.pem").exists())
