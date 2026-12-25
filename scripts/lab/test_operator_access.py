import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from nbsr import operator_cli
from operator_access import OperatorAccess, DurableOperatorAudit, load_policy, open_operator_audit, serve_operator, request_operator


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

    def test_fingerprint_operator_path_does_not_fall_back_to_code_only(self):
        access = OperatorAccess({1001: "admin", 1002: "auditor"}, self.dispatch,
                                fingerprint_service="service.internal")
        code, fp = "12345678", "a" * 64
        for words in (["approve", "C", code], ["approve", "C", code, "bad"],
                      ["grant", "C", "service.example"]):
            self.assertEqual(access.handle(1001, {"command": words})["status"], "denied")
        self.assertEqual(access.handle(1002, {"command": ["approve", "C", code, fp]})["status"], "denied")
        self.assertEqual(self.calls, [])
        self.assertEqual(access.handle(1001, {"command": ["approve", "C", code, fp]})["status"], "ok")
        self.assertEqual(access.handle(1001, {"command": ["grant", "C", "service.internal"]})["status"], "ok")
        self.assertNotIn(code, str(access.audit))
        self.assertNotIn(fp, str(access.audit))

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


class DurableOperatorAuditTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "operator-audit.jsonl"
        self.path.write_bytes(b"")

    def test_backup_admin_audit_precedes_same_dispatch_and_survives_reopen(self):
        calls = []

        def dispatch(words):
            records = [json.loads(line) for line in self.path.read_bytes().splitlines()]
            self.assertEqual(records[-1]["decision"], "allowed")
            self.assertEqual(records[-1]["uid"], 1003)
            self.assertEqual(records[-1]["action"], words[0])
            calls.append(words)
            return "verified fixture response"

        roles = {1001: "admin", 1002: "auditor", 1003: "admin"}
        with self.path.open("r+b") as f:
            access = OperatorAccess(roles, dispatch, journal=DurableOperatorAudit(f))
            # The primary admin is absent. The second independently configured
            # UID uses exactly the same policy dispatch, not a bypass.
            code, fp = "12345678", "a" * 64
            access.fingerprint_service = "service.example"
            for command in (["approve", "C", code, fp], ["grant", "C", "service.example"], ["revoke", "C"]):
                self.assertEqual(access.handle(1002, {"command": command})["status"], "denied")
                self.assertEqual(access.handle(1003, {"command": command})["status"], "ok")
            self.assertEqual(len(calls), 3)
            self.assertNotIn(code, self.path.read_text())
            self.assertNotIn(fp, self.path.read_text())
        with self.path.open("r+b") as f:
            reopened = OperatorAccess(roles, dispatch, journal=DurableOperatorAudit(f))
            self.assertEqual(len(reopened.audit), 6)
            self.assertEqual([r["uid"] for r in reopened.audit if r["decision"] == "allowed"], [1003] * 3)
            # A revoked/reprovisioned-away backup UID cannot dispatch on restart.
            revoked = OperatorAccess({1001: "admin", 1002: "auditor"}, dispatch, journal=DurableOperatorAudit(f))
            self.assertEqual(revoked.handle(1003, {"command": ["grant", "C", "service.example"]})["status"], "denied")
            self.assertEqual(len(calls), 3)

    def test_audit_write_failure_never_dispatches(self):
        calls = []
        with self.path.open("r+b") as f:
            access = OperatorAccess({1001: "admin"}, lambda words: calls.append(words), journal=DurableOperatorAudit(f))
            with patch("operator_access.os.fsync", side_effect=OSError("fixture disk failure")):
                self.assertEqual(access.handle(1001, {"command": ["grant", "C", "service.example"]})["status"], "error")
            self.assertEqual(access.handle(1001, {"command": ["grant", "C", "service.example"]})["status"], "denied")
            self.assertEqual(calls, [])

    def test_audit_failure_after_dispatch_is_ambiguous_and_blocks_further_actions(self):
        calls = []
        with self.path.open("r+b") as f:
            access = OperatorAccess({1001: "admin"}, lambda words: calls.append(words) or "ok", journal=DurableOperatorAudit(f))
            with patch("operator_access.os.fsync", side_effect=[None, OSError("fixture disk failure")]):
                self.assertEqual(access.handle(1001, {"command": ["grant", "C", "service.example"]})["status"], "error")
            self.assertEqual(access.handle(1001, {"command": ["grant", "C", "service.example"]})["status"], "denied")
            self.assertEqual(calls, [["grant", "C", "service.example"]])

    def test_pending_intent_on_restart_is_terminal_until_reconciliation(self):
        with self.path.open("r+b") as f:
            journal = DurableOperatorAudit(f)
            journal.begin({"uid": 1001, "action": "grant", "decision": "allowed"})
        with self.path.open("r+b") as f:
            with self.assertRaises(ValueError):
                DurableOperatorAudit(f)
        self.assertIn('"decision":"allowed"', self.path.read_text())

    def test_corrupt_audit_refuses_startup(self):
        self.path.write_bytes(b'{"sequence":1,"uid":1,"action":"grant","decision":"allowed"}\n{bad')
        with self.path.open("r+b") as f:
            with self.assertRaises(ValueError):
                DurableOperatorAudit(f)


class RecoveryOperatorTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "operator-audit.jsonl"
        self.path.write_bytes(b"")
        self.file = self.path.open("r+b")
        self.addCleanup(self.file.close)
        self.now = 100
        self.calls = []
        self.roles = {1001: "admin", 1002: "auditor", 1003: "admin", 1004: "recovery", 1005: "recovery"}
        self.access = OperatorAccess(self.roles, self.dispatch, journal=DurableOperatorAudit(self.file), recovery_clock=lambda: self.now)

    def dispatch(self, words):
        records = [json.loads(line) for line in self.path.read_bytes().splitlines()]
        self.assertEqual(records[-1]["action"], "recovery_execute")
        self.assertEqual(records[-1]["decision"], "allowed")
        self.calls.append(words)
        return "authority accepted scoped operation"

    def action(self, uid, words):
        return self.access.handle(uid, {"command": words})

    def request(self, *words):
        result = self.action(1004, ["recover", "request", *words])
        self.assertEqual(result["status"], "ok")
        return result["message"].split()[2]

    def test_two_recovery_uids_same_policy_dispatch_no_replay(self):
        for uid in (1002, 1004, 1005, 9999):
            self.assertEqual(self.action(uid, ["grant", "C", "service.example"])["status"], "denied")
        self.assertEqual(self.action(1004, ["recover", "request", "grant", "C", "other.example"])["status"], "denied")
        self.assertEqual(self.action(1002, ["recover", "request", "grant", "C", "service.example"])["status"], "denied")
        token = self.request("grant", "C", "service.example")
        self.assertEqual(self.action(1004, ["recover", "execute", token])["status"], "denied")
        self.assertEqual(self.action(1004, ["recover", "approve", token])["status"], "denied")
        self.assertEqual(self.action(1002, ["recover", "approve", token])["status"], "denied")
        self.assertEqual(self.action(1005, ["recover", "approve", token])["status"], "ok")
        self.assertEqual(self.action(1005, ["recover", "approve", token])["status"], "denied")
        self.assertEqual(self.action(1005, ["recover", "execute", token])["status"], "denied")
        self.assertEqual(self.action(1004, ["recover", "execute", token])["status"], "ok")
        self.assertEqual(self.action(1004, ["recover", "execute", token])["status"], "denied")
        self.assertEqual(self.calls, [["grant", "C", "service.example"]])
        self.assertNotIn(token, self.path.read_text())
        records = [json.loads(line) for line in self.path.read_bytes().splitlines()]
        allowed = [r for r in records if r.get("decision") == "allowed" and r.get("action", "").startswith("recovery_")]
        self.assertEqual(len({r["recovery_id_sha256"] for r in allowed}), 1)

    def test_expired_or_restarted_recovery_cannot_execute(self):
        token = self.request("revoke", "C")
        self.assertEqual(self.action(1005, ["recover", "approve", token])["status"], "ok")
        self.now = 161
        self.assertEqual(self.action(1004, ["recover", "execute", token])["status"], "denied")
        token = self.request("revoke", "C")
        self.assertEqual(self.action(1005, ["recover", "approve", token])["status"], "ok")
        self.now = 160  # clock rollback must not extend the grant
        self.assertEqual(self.action(1004, ["recover", "execute", token])["status"], "denied")
        self.access = OperatorAccess(self.roles, self.dispatch, journal=DurableOperatorAudit(self.file), recovery_clock=lambda: self.now)
        self.assertEqual(self.action(1004, ["recover", "execute", token])["status"], "denied")
        self.assertEqual(self.calls, [])

    def test_recovery_requires_durable_audit_and_two_distinct_uids(self):
        with self.assertRaises(ValueError):
            OperatorAccess(self.roles, self.dispatch)
        with self.assertRaises(ValueError):
            OperatorAccess({1001: "admin", 1004: "recovery"}, self.dispatch, journal=DurableOperatorAudit(self.file))

    def test_failed_dispatch_consumes_recovery(self):
        token = self.request("grant", "C", "service.example")
        self.assertEqual(self.action(1005, ["recover", "approve", token])["status"], "ok")
        self.access.dispatch = lambda _: (_ for _ in ()).throw(RuntimeError("private"))
        self.assertEqual(self.action(1004, ["recover", "execute", token])["status"], "error")
        self.assertEqual(self.action(1004, ["recover", "execute", token])["status"], "denied")
        self.assertNotIn("private", self.path.read_text())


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

    def write_policy(self, roles, *, durable=False):
        data = {"socket_dir": str(self.sockdir), "uids": roles}
        if durable:
            data["durable_audit"] = True
        self.path.write_text(json.dumps(data))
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

    def test_owned_audit_lock_reopen_without_socket(self):
        self.write_policy({str(os.getuid()): "admin"}, durable=True)
        path = self.state / "operator-audit.jsonl"
        path.touch(mode=0o600)
        policy = load_policy(self.path, self.state)
        calls = []
        with open_operator_audit(policy.audit_path) as journal:
            with self.assertRaises(BlockingIOError):
                with open_operator_audit(policy.audit_path):
                    pass
            op = OperatorAccess(policy.roles, lambda words: calls.append(words) or "ok", journal=journal)
            self.assertEqual(op.handle(os.getuid(), {"command": ["grant", "C", "service.example"]})["status"], "ok")
        with open_operator_audit(policy.audit_path) as journal:
            self.assertEqual(len(journal.records), 1)
            op = OperatorAccess(policy.roles, lambda words: calls.append(words) or "ok", journal=journal)
            self.assertEqual(op.handle(os.getuid(), {"command": ["revoke", "C"]})["status"], "ok")
            replacement = self.state / "replacement"
            replacement.touch(mode=0o600)
            os.replace(replacement, path)
            self.assertEqual(op.handle(os.getuid(), {"command": ["grant", "C", "service.example"]})["status"], "error")
            self.assertEqual(len(calls), 2)

    def test_existing_durable_audit_and_live_peer_reopen(self):
        self.write_policy({str(os.getuid()): "admin"}, durable=True)
        audit = self.state / "operator-audit.jsonl"
        with self.assertRaises(OSError):
            load_policy(self.path, self.state)
        audit.touch(mode=0o600)
        audit.chmod(0o644)
        with self.assertRaises(ValueError):
            load_policy(self.path, self.state)
        audit.chmod(0o600)
        policy = load_policy(self.path, self.state)
        calls = []
        with serve_operator(policy, lambda words: calls.append(words) or "ok") as access:
            self.assertEqual(request_operator(policy.socket_path, ["grant", "C", "service.example"], expected_uid=os.getuid())["status"], "ok")
            self.assertEqual(access.audit[0]["uid"], os.getuid())
        with serve_operator(policy, lambda words: calls.append(words) or "ok") as access:
            self.assertEqual(len(access.audit), 1)
            self.assertEqual(request_operator(policy.socket_path, ["revoke", "C"], expected_uid=os.getuid())["status"], "ok")
            # Replacing the audit pathname cannot move future authorized actions
            # onto an unlinked journal unnoticed.
            replacement = self.state / "replacement"
            replacement.touch(mode=0o600)
            os.replace(replacement, audit)
            self.assertEqual(request_operator(policy.socket_path, ["grant", "C", "service.example"], expected_uid=os.getuid())["status"], "error")
            self.assertEqual(len(calls), 2)

    @unittest.skipUnless(hasattr(os, "geteuid") and os.geteuid() == 0, "isolated root test can drop child privileges to distinct numeric UIDs")
    def test_two_distinct_kernel_peer_uids_recovery(self):
        # No users/groups or host privileges are changed: only fresh children
        # run with distinct numeric UIDs and no supplementary groups.
        self.root.chmod(0o711)
        self.write_policy({str(os.getuid()): "admin", "65533": "recovery", "65534": "recovery"}, durable=True)
        audit = self.state / "operator-audit.jsonl"
        audit.touch(mode=0o600)
        policy = load_policy(self.path, self.state)
        calls = []
        code = "import sys,socket; s=socket.socket(socket.AF_UNIX); s.settimeout(3); s.connect(sys.argv[1]); s.sendall(sys.stdin.buffer.read()); print(s.makefile('rb').readline().decode(),end='')"
        def child(uid, words):
            completed = subprocess.run([sys.executable, "-I", "-B", "-c", code, str(policy.socket_path)],
                                       input=(json.dumps({"command": words}) + "\n").encode(), capture_output=True,
                                       user=uid, group=uid, extra_groups=(), cwd="/tmp", timeout=8, check=True)
            return json.loads(completed.stdout)
        with serve_operator(policy, lambda words: calls.append(words) or "verified") as access:
            requested = child(65533, ["recover", "request", "grant", "C", "service.example"])
            self.assertEqual(requested["status"], "ok")
            token = requested["message"].split()[2]
            self.assertEqual(child(65533, ["recover", "approve", token])["status"], "denied")
            self.assertEqual(child(65534, ["recover", "approve", token])["status"], "ok")
            self.assertEqual(child(65533, ["recover", "execute", token])["status"], "ok")
            self.assertEqual(calls, [["grant", "C", "service.example"]])
            self.assertEqual({r["uid"] for r in access.audit}, {65533, 65534})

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

class MultiOperatorAccessTest(unittest.TestCase):
    def test_multidevice_commands_keep_backend_role_enforcement(self):
        calls=[]
        access=OperatorAccess({1001:'admin',1002:'auditor'},lambda words:calls.append(words) or 'verified',multi_client=True)
        for words in (['get','clients'],['status','B'],['status','C']):
            self.assertEqual(access.handle(1002,{'command':words})['status'],'ok')
        for words in (['approve','B','12345678','a'*64],['grant','C','service.example'],['revoke','B']):
            self.assertEqual(access.handle(1002,{'command':words})['status'],'denied')
            self.assertEqual(access.handle(1001,{'command':words})['status'],'ok')
        for words in (['grant','X','service.example'],['grant','B','other.example'],['status','../../'],['get','anything'],['revoke','B','C']):
            self.assertEqual(access.handle(1001,{'command':words})['status'],'denied')
        self.assertEqual(len(calls),6)
        self.assertEqual([r['device'] for r in access.audit if r['action']=='revoke'],['B','B'])
        self.assertNotIn('12345678',json.dumps(access.audit))
        legacy=OperatorAccess({1001:'admin'},lambda _: 'verified')
        self.assertEqual(legacy.handle(1001,{'command':['grant','B','service.example']})['status'],'denied')
        self.assertEqual(legacy.handle(1001,{'command':['get','clients']})['status'],'denied')

    def test_multidevice_recovery_remains_bound_to_requested_label(self):
        calls=[]
        with tempfile.TemporaryDirectory() as root:
            path=Path(root)/'audit.jsonl'
            with path.open('w+b') as f:
                journal=DurableOperatorAudit(f)
                access=OperatorAccess({1001:'admin',1002:'auditor',1004:'recovery',1005:'recovery'},lambda words:calls.append(words) or 'verified',journal=journal,multi_client=True)
                result=access.handle(1004,{'command':['recover','request','revoke','B']})
                self.assertEqual(result['status'],'ok')
                token=result['message'].split()[2]
                self.assertEqual(access.handle(1004,{'command':['recover','approve',token]})['status'],'denied')
                self.assertEqual(access.handle(1005,{'command':['recover','approve',token]})['status'],'ok')
                self.assertEqual(access.handle(1004,{'command':['recover','execute',token,'C']})['status'],'denied')
                self.assertEqual(access.handle(1004,{'command':['recover','execute',token]})['status'],'ok')
                self.assertEqual(calls,[['revoke','B']])
                self.assertEqual(access.handle(1004,{'command':['recover','execute',token]})['status'],'denied')
                self.assertNotIn(token,path.read_text())
            with path.open('r+b') as f:
                records=DurableOperatorAudit(f).records
                self.assertEqual([r['device'] for r in records if r['action']=='recovery_execute' and r['decision']=='allowed'],['B'])

class OperatorCommandHelpTest(unittest.TestCase):
    def test_detail_for_every_multi_admin_command_without_worker_mutation(self):
        from multi_pair_shell import MultiAdminController
        def unexpected(_):
            self.fail("help must never call the private worker")
        controller = MultiAdminController(unexpected, {"Op": "ready"})
        for topic in ("help", "pending", "get clients", "status", "approve", "grant", "revoke", "receipts", "logs", "pulse", "exit", "group assign", "get groups", "grant-group", "revoke-group"):
            with self.subTest(topic=topic):
                words = topic.split()
                detail = controller.dispatch(["help", *words])
                self.assertIn("Usage:", detail)
                self.assertIn("Purpose:", detail)
                self.assertIn("Example:", detail)
                self.assertEqual(detail, controller.dispatch([*words, "--help"]))
        with self.assertRaises(ValueError):
            controller.dispatch(["help", "unknown"])

    def test_rbac_help_does_not_execute_grant_or_bypass_role(self):
        from multi_pair_shell import MultiAdminController
        def unexpected(_):
            self.fail("help or denied grant must not call worker")
        controller = MultiAdminController(unexpected, {"Op": "ready"})
        access = OperatorAccess({1001: "admin", 1002: "auditor"}, controller.dispatch, multi_client=True)
        for uid in (1001, 1002):
            result = access.handle(uid, {"command": ["help", "grant"]})
            self.assertEqual(result["status"], "ok")
            self.assertIn("admin", result["message"].lower())
        self.assertEqual(access.handle(1002, {"command": ["grant", "B", "service.example"]})["status"], "denied")
        self.assertEqual(access.handle(9999, {"command": ["help", "grant"]})["status"], "denied")
        self.assertEqual(access.handle(1001, {"command": ["grant", "B", "--help"]})["status"], "denied")

    def test_recovery_help_names_each_step_without_creating_a_request(self):
        with tempfile.TemporaryFile(mode="w+b") as journal_file:
            access = OperatorAccess({1001: "admin", 1002: "recovery", 1003: "recovery"},
                                    lambda _: self.fail("help must not dispatch"), journal=DurableOperatorAudit(journal_file))
            for verb in ("request", "approve", "execute"):
                first = access.handle(1002, {"command": ["help", "recover", verb]})
                second = access.handle(1002, {"command": ["recover", verb, "--help"]})
                self.assertEqual(first["status"], "ok")
                self.assertEqual(first, second)
                self.assertIn(f"Usage: recover {verb}", first["message"])
            self.assertIsNone(access.recovery)
            self.assertNotEqual(access.handle(1001, {"command": ["help", "recover", "execute"]})["status"], "ok")
            self.assertTrue(all(row["action"] == "help" for row in access.audit))

    def test_legacy_fingerprint_help_shows_actual_contract(self):
        access = OperatorAccess({1001: "admin"}, lambda _: self.fail("detail must not dispatch"), fingerprint_service="service.internal")
        details = access.handle(1001, {"command": ["approve", "--help"]})
        self.assertEqual(details["status"], "ok")
        self.assertIn("FINGERPRINT", details["message"])
        grant = access.handle(1001, {"command": ["help", "grant"]})
        self.assertEqual(grant["status"], "ok")
        self.assertIn("service.internal", grant["message"])
        self.assertNotIn("service.example", grant["message"])

class MultiPairingIdentityHelpTest(unittest.TestCase):
    def test_multi_approval_requires_independent_full_fingerprint(self):
        calls = []
        access = OperatorAccess({1001: "admin", 1002: "auditor"}, lambda words: calls.append(words) or "verified", multi_client=True)
        code, fp = "12345678", "a" * 64
        for words in (["approve", "B", code], ["approve", "B", code, fp[:16]], ["approve", "B", code, "z" * 64]):
            self.assertEqual(access.handle(1001, {"command": words})["status"], "denied")
        self.assertEqual(access.handle(1002, {"command": ["approve", "B", code, fp]})["status"], "denied")
        self.assertEqual(access.handle(1001, {"command": ["approve", "B", code, fp]})["status"], "ok")
        self.assertEqual(calls, [["approve", "B", code, fp]])
        self.assertNotIn(fp, json.dumps(access.audit))
        self.assertNotIn(code, json.dumps(access.audit))

class MultiPairingClaimedMetadataTest(unittest.TestCase):
    def test_pending_metadata_is_bound_to_the_accepted_label_and_not_authorization(self):
        from multi_pair_shell import MultiAdminController
        calls = []
        fp = 'a' * 64
        def worker(message):
            calls.append(message)
            if message['Op'] == 'submit':
                return {'Op': 'pending', 'Device': 'B'}
            if message['Op'] == 'pending':
                return {'Op': 'clients', 'Clients': [{'Label': 'B', 'Fingerprint': fp[:16], 'State': 'pending'}]}
            if message['Op'] == 'status':
                return {'Op': 'clients', 'Clients': [{'Label': 'B', 'Fingerprint': fp[:16], 'FullFingerprint': fp, 'State': 'pending'}]}
            return {'Op': 'rejected'}
        controller = MultiAdminController(worker, {'Op': 'ready'})
        pair = {'Op': 'submit', 'Pair': {}, 'Capability': 'a' * 64}
        self.assertEqual(controller.remote(pair), {'Op': 'unavailable'})
        self.assertEqual(controller.remote(dict(pair, Metadata={'device': 'PC-023', 'user': 'alice'})), {'Op': 'pending', 'Device': 'B'})
        self.assertEqual(calls, [pair])
        pending = controller.dispatch(['pending'])
        self.assertIn('PC-023', pending)
        self.assertIn('alice', pending)
        self.assertIn('claimed', pending.lower())
        status = controller.dispatch(['status', 'B'])
        self.assertIn(fp, status)
        self.assertIn('PC-023', status)
        self.assertIn('alice', status)
        self.assertNotIn('grant', [c['Op'] for c in calls])
        self.assertEqual(controller.remote(dict(pair, Metadata={'device': '\x1b[2J', 'user': 'alice'})), {'Op': 'unavailable'})
        self.assertEqual(controller.remote(dict(pair, Metadata={'device': 'PC-other', 'user': 'bob'})), {'Op': 'unavailable'})
        self.assertIn('alice', controller.dispatch(['pending']))
        self.assertNotIn('bob', controller.dispatch(['pending']))

class MultiOperatorTTLTest(unittest.TestCase):
    def test_ttl_is_explicit_bounded_and_never_granted_by_auditor(self):
        from multi_pair_shell import MultiAdminController
        calls=[]
        def worker(message):
            calls.append(message)
            return {'Op':'grant_applied','Device':message['Device'],'Revision':3,'GrantExpires':1893456000}
        ctrl=MultiAdminController(worker, {'Op':'ready'})
        access=OperatorAccess({1001:'admin',1002:'auditor'}, ctrl.dispatch,multi_client=True)
        command=['grant','B','service.example','--ttl','30s']
        self.assertEqual(access.handle(1002,{'command':command})['status'],'denied')
        for ttl in ('0s','181s','8h','-1s','01s','1.5s','30','10000000s'):
            self.assertEqual(access.handle(1001,{'command':command[:-1]+[ttl]})['status'],'denied')
        self.assertEqual(calls,[])
        self.assertEqual(access.handle(1001,{'command':command})['status'],'ok')
        self.assertEqual(calls,[{'Op':'grant','Device':'B','Service':'service.example','TTLSeconds':'30'}])

class MultiOperatorCapacityTest(unittest.TestCase):
    def test_30_device_inventory_paginates_with_shell_safe_handles(self):
        from multi_pair_shell import MultiAdminController
        labels=[chr(ord('B')+i) if i<16 else f'D{i+1:03d}' for i in range(30)]
        rows=[{'Label':label,'Fingerprint':f'{i+1:016x}','State':'pending'} for i,label in enumerate(labels)]
        count=0
        def worker(message):
            nonlocal count
            if message['Op']=='submit':
                label=labels[count]
                count+=1
                return {'Op':'pending','Device':label}
            return {'Op':'clients','Clients':rows}
        ctrl=MultiAdminController(worker,{'Op':'ready'})
        for i,label in enumerate(labels):
            self.assertEqual(ctrl.remote({'Op':'submit','Pair':{},'Capability':f'{i+1:064x}', 'Metadata':{'device':'PC-duplicate','user':'synthetic'}})['Device'],label)
        access=OperatorAccess({1001:'admin',1002:'auditor'},ctrl.dispatch,multi_client=True)
        chunks=[]
        for page in (1,2,3):
            result=access.handle(1001,{'command':['pending',str(page)]})
            self.assertEqual(result['status'],'ok')
            self.assertLessEqual(len(result['message'].encode()),1024)
            chunks.append(result['message'])
        for label in ('D025','D026','D030'):
            self.assertIn(label,chunks[2])
        self.assertEqual(access.handle(1002,{'command':['get','clients','3']})['status'],'ok')
        self.assertEqual(access.handle(1002,{'command':['pending','3']})['status'],'denied')
        self.assertEqual(access.handle(1001,{'command':['approve','D030','12345678','a'*64]})['status'],'error')
        self.assertEqual(access.handle(1001,{'command':['approve','[','12345678','a'*64]})['status'],'denied')

class MultiOperatorGroupTest(unittest.TestCase):
    def test_group_commands_are_admin_only_and_use_one_backend_operation(self):
        from multi_pair_shell import MultiAdminController
        calls=[]
        def worker(msg):
            calls.append(msg)
            if msg['Op']=='assign_group':
                return {'Op':'group_assigned','Device':msg['Device'],'Group':msg['Group']}
            if msg['Op']=='grant_group':
                return {'Op':'group_grant_applied','Group':msg['Group'],'Revision':2,'Count':2,'GrantExpires':1893456000}
            if msg['Op']=='revoke_group':
                return {'Op':'group_revoked','Group':msg['Group'],'Revision':3,'Count':2}
            return {'Op':'unavailable'}
        ctrl=MultiAdminController(worker,{'Op':'ready'})
        access=OperatorAccess({1001:'admin',1002:'auditor'},ctrl.dispatch,multi_client=True)
        commands=[['group','assign','B','finance'],['grant-group','finance','service.example','--ttl','30s'],['revoke-group','finance']]
        for command in commands:
            self.assertEqual(access.handle(1002,{'command':command})['status'],'denied')
        self.assertEqual(calls,[])
        for command in commands:
            self.assertEqual(access.handle(1001,{'command':command})['status'],'ok')
        self.assertEqual([r['Op'] for r in calls],['assign_group','grant_group','revoke_group'])
        self.assertEqual(calls[1]['TTLSeconds'],'30')
        self.assertEqual(access.handle(1001,{'command':['grant-group','finance','wrong.example']})['status'],'denied')
        self.assertEqual(len(calls),3)


    def test_group_audit_is_durable_and_preserves_scope(self):
        with tempfile.TemporaryFile(mode="w+b") as file:
            journal=DurableOperatorAudit(file)
            access=OperatorAccess({1001:"admin",1002:"auditor"},lambda _:"verified",multi_client=True,journal=journal)
            self.assertEqual(access.handle(1001,{"command":["group","assign","D030","finance"]})["status"],"ok")
            self.assertEqual(access.handle(1002,{"command":["grant-group","finance","service.example"]})["status"],"denied")
            self.assertEqual(access.handle(1001,{"command":["revoke-group","finance"]})["status"],"ok")
            restored=DurableOperatorAudit(file).records
            self.assertEqual([r["group"] for r in restored],["finance"]*3)
            self.assertEqual(restored[0]["device"],"D030")
            self.assertEqual(restored[1]["decision"],"denied")
