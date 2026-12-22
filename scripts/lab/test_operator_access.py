import json
import os
from pathlib import Path
import socket
import tempfile
import unittest
from unittest.mock import patch

from nbsr import operator_cli
from operator_access import OperatorAccess, load_policy, serve_operator, request_operator


class OperatorAccessTest(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self.access = OperatorAccess({1001: "admin", 1002: "auditor"}, self.dispatch)

    def dispatch(self, words):
        self.calls.append(words)
        return "verified fixture response"

    def test_roles_and_exact_commands(self):
        for command in (["pending"], ["approve", "C", "12345678"], ["grant", "C", "service.example"], ["revoke", "C"]):
            self.assertEqual(self.access.handle(1001, {"command": command})["status"], "ok")
            self.assertEqual(self.access.handle(1002, {"command": command})["status"], "denied")
            self.assertEqual(self.access.handle(1003, {"command": command})["status"], "denied")
        for command in (["help"], ["status"], ["receipts"], ["logs"]):
            self.assertEqual(self.access.handle(1002, {"command": command})["status"], "ok")
        self.assertEqual(len(self.calls), 8)
        self.assertNotIn("12345678", json.dumps(self.access.audit))

    def test_default_deny_spoofed_identity_and_command_args(self):
        for message in (
            {"command": ["grant", "C", "service.example"], "uid": 1001},
            {"command": ["grant", "C", "service.example"], "role": "admin"},
            {"command": ["grant", "C", "other.example"]},
            {"command": ["grant", "C", "service.example", "extra"]},
            {"command": ["approve", "C", "abc"]},
            {"command": ["exit"]},
            {"command": ["help", "extra"]},
            {"command": "grant C service.example"},
            {"command": []},
            None,
        ):
            self.assertEqual(self.access.handle(1001, message)["status"], "denied")
        self.assertEqual(self.access.handle(0, {"command": ["grant", "C", "service.example"]})["status"], "denied")
        self.assertEqual(self.calls, [])

    def test_bounded_audit_does_not_dispatch_when_full(self):
        access = OperatorAccess({1001: "admin"}, self.dispatch, max_audit=1)
        self.assertEqual(access.handle(1001, {"command": ["grant", "C", "service.example"]})["status"], "ok")
        self.assertEqual(access.handle(1001, {"command": ["revoke", "C"]})["status"], "denied")
        self.assertEqual(len(self.calls), 1)

    def test_dispatch_failure_is_generic_and_logged(self):
        def failed(_):
            raise RuntimeError("private fixture detail")

        access = OperatorAccess({1001: "admin"}, failed)
        result = access.handle(1001, {"command": ["approve", "C", "12345678"]})
        self.assertEqual(result["status"], "error")
        self.assertNotIn("private fixture detail", json.dumps(result) + json.dumps(access.audit))
        self.assertNotIn("12345678", json.dumps(access.audit))


@unittest.skipUnless(hasattr(socket, "SO_PEERCRED") and hasattr(os, "getuid"), "Linux peer credentials required")
class OperatorSocketTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.state = self.root / "state"
        self.state.mkdir(mode=0o700)
        self.sockdir = self.root / "socket"
        self.sockdir.mkdir(mode=0o711)
        self.sockdir.chmod(0o711)
        self.path = self.state / "operator-rbac.json"

    def write_policy(self, roles):
        self.path.write_text(json.dumps({"socket_dir": str(self.sockdir), "uids": roles}))
        self.path.chmod(0o600)

    def test_explicit_uid_and_socket_cleanup(self):
        self.write_policy({str(os.getuid()): "auditor"})
        policy = load_policy(self.path, self.state)
        calls = []

        def dispatch(words):
            calls.append(words)
            return "fixture"

        with serve_operator(policy, dispatch) as access:
            self.assertEqual(request_operator(policy.socket_path, ["help"], expected_uid=os.getuid())["status"], "ok")
            self.assertEqual(
                request_operator(policy.socket_path, ["grant", "C", "service.example"], expected_uid=os.getuid())["status"], "denied"
            )
            self.assertEqual(len(calls), 1)
            with self.assertRaises(ValueError):
                request_operator(policy.socket_path, ["help"], expected_uid=os.getuid() + 1)
            self.assertEqual(len(calls), 1)
            self.assertTrue(all(x["uid"] == os.getuid() for x in access.audit))
        self.assertFalse(policy.socket_path.exists())

    def test_policy_owner_and_socket_dir_reject_insecure_placement(self):
        self.write_policy({str(os.getuid()): "admin"})
        self.path.chmod(0o644)
        with self.assertRaises(ValueError):
            load_policy(self.path, self.state)
        self.path.chmod(0o600)
        self.sockdir.chmod(0o777)
        with self.assertRaises(ValueError):
            load_policy(self.path, self.state)

    def test_no_implicit_owner_role_and_existing_socket_refused(self):
        self.write_policy({str(os.getuid() + 1): "admin"})
        policy = load_policy(self.path, self.state)
        with serve_operator(policy, lambda _: "must not dispatch"):
            self.assertEqual(request_operator(policy.socket_path, ["help"], expected_uid=os.getuid())["status"], "denied")
        policy.socket_path.write_text("do not replace")
        with self.assertRaises((ValueError, OSError)):
            with serve_operator(policy, lambda _: ""):
                pass
        self.assertEqual(policy.socket_path.read_text(), "do not replace")


class OperatorShellEntryTest(unittest.TestCase):
    def test_shell_explicit_rbac_service_and_client(self):
        with patch.object(operator_cli, "run_split_admin", return_value=0) as run:
            self.assertEqual(operator_cli.main(["shell", "--lab-profile", "admin.json", "--rbac-policy", "operator-rbac.json"]), 0)
            run.assert_called_once_with("admin.json", "operator-rbac.json")
        with patch.object(operator_cli, "run_operator_socket", return_value=0, create=True) as run:
            self.assertEqual(operator_cli.main(["shell", "--operator-socket", "/tmp/lab/operator.sock", "--operator-uid", "1001"]), 0)
            run.assert_called_once_with("/tmp/lab/operator.sock", 1001)
        with self.assertRaises(SystemExit):
            operator_cli.main(["shell", "--rbac-policy", "operator-rbac.json"])
        with self.assertRaises(SystemExit):
            operator_cli.main(["shell", "--lab-profile", "admin.json", "--operator-socket", "/tmp/lab/operator.sock"])
