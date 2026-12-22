"""Offline tests for the desktop presentation of the existing split lab."""
import unittest
from desktop_client import ViewState, lab_url

class DesktopStateTest(unittest.TestCase):
    def test_pair_only_after_pending(self):
        s = ViewState()
        s.pair_result("95778274")
        self.assertEqual(s.code, "95778274")
        self.assertFalse(s.may_open)
        self.assertNotIn("95778274", str(s.diagnostics()))
        s.pair_result("bad")
        self.assertEqual(s.code, "")
        self.assertFalse(s.may_open)

    def test_last_verified_result_and_fail_closed(self):
        s = ViewState()
        s.pair_result("95778274")
        s.checked(200)
        self.assertTrue(s.may_open)
        self.assertEqual(s.code, "")
        s.checked(403)
        self.assertFalse(s.may_open)
        self.assertEqual(s.status, "Access denied (last check)")
        s.checked(502)
        self.assertFalse(s.may_open)
        self.assertEqual(s.status, "Access not verified")
        s.checked(True)
        self.assertFalse(s.may_open)

    def test_pair_code_expires(self):
        s = ViewState()
        s.pair_result("95778274", now=100)
        s.expire_code(now=219.99)
        self.assertEqual(s.code, "95778274")
        s.expire_code(now=220)
        self.assertEqual(s.code, "")

    def test_disconnect_invalidates(self):
        s = ViewState()
        s.checked(200)
        s.disconnect()
        self.assertFalse(s.may_open)
        self.assertEqual(s.status, "Disconnected")
        self.assertFalse(s.diagnostics()["ready"])
        s.checked(200)
        self.assertFalse(s.may_open)

    def test_fixed_loopback_only(self):
        root = "http://127.0.0.1:12345/" + "a" * 32 + "/private-index"
        self.assertEqual(lab_url(root, "allowed"), root + "?step=allowed")
        for invalid in (root.replace("127.0.0.1", "example.com"), root+"?x=y",
                        root.replace(":12345", ":99999"), "https://127.0.0.1:12345/x"):
            with self.assertRaises(ValueError):
                lab_url(invalid, "allowed")
        with self.assertRaises(ValueError):
            lab_url(root, "anything")

class ExistingWorkerBoundaryTest(unittest.TestCase):
    def test_desktop_callbacks_use_existing_pair_and_application_checks(self):
        self._exercise(https=False)

    def test_https_callbacks_do_not_use_ssh(self):
        self._exercise(https=True)

    def _exercise(self, *, https):
        import base64
        import hashlib
        import io
        import json
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from types import SimpleNamespace
        from unittest.mock import patch
        import split_pair_shell

        body = b"synthetic private page"
        digest = hashlib.sha256(body).hexdigest()
        pending = False
        authorized = False
        granted = False
        operations = []

        class Worker:
            def __init__(self, _path, role):
                self.p = SimpleNamespace(stdin=io.StringIO())
                self.role = role

            def call(self, op, **_fields):
                nonlocal granted
                operations.append(op)
                if op == "pair":
                    return {"Op": "windows_code", "Code": "95778274", "Pair": {"fixture": True}}
                if op == "grant":
                    granted = True
                    return {"Op": "browser_ready"}
                if op == "browser":
                    if authorized and granted:
                        return {"Op": "page", "Body": base64.b64encode(body).decode()}
                    return {"Op": "denied"}
                raise AssertionError(op)

            def finish(self):
                operations.append("finish")

        def bridge(_args, **kwargs):
            nonlocal pending
            request = json.loads(kwargs["input"])
            op = request["op"]
            if op == "ready":
                result = {"Op": "ready", "PageDigest": digest}
            elif op == "submit":
                pending = True
                result = {"Op": "pending"}
            elif op == "take" and pending and authorized and not granted:
                result = {"Op": "grant", "Service": "service.example", "Grant": "fixture", "Epoch": 1}
            else:
                result = {"Op": "unavailable"}
            return SimpleNamespace(returncode=0, stdout=json.dumps(result))

        def desktop(home, pair, check):
            nonlocal authorized
            self.assertTrue(lab_url(home, "allowed").startswith("http://127.0.0.1:"))
            self.assertEqual(check(), 403)
            self.assertEqual(pair(), "95778274")
            self.assertTrue(pending)
            self.assertIsNone(pair())
            self.assertEqual(check(), 403)
            authorized = True
            self.assertEqual(check(), 200)
            authorized = False
            self.assertEqual(check(), 403)

        with TemporaryDirectory() as directory:
            with patch.object(split_pair_shell, "ROOT", Path(directory)),                  patch.object(split_pair_shell, "Worker", Worker),                  patch.object(split_pair_shell.subprocess, "run", bridge),                  patch("desktop_client.run_desktop", desktop):
                if https:
                    def transport(**message):
                        return json.loads(bridge([], input=json.dumps(message)).stdout)
                    with patch.object(split_pair_shell.subprocess, "run", side_effect=AssertionError("SSH forbidden")):
                        split_pair_shell.client(desktop=True, transport=transport)
                else:
                    split_pair_shell.client("/tmp/nbsr-split-lab.AbCd1234", ["ssh"], desktop=True)
            reports = list(Path(directory).glob("private-index-proof-*.json"))
            self.assertEqual(len(reports), 1)
            report = reports[0].read_text()
            self.assertNotIn("95778274", report)
            self.assertNotIn("fixture", report)
            self.assertEqual([x["http"] for x in json.loads(report)["events"] if "http" in x],
                             [403, 403, 200, 403])
        self.assertEqual(operations.count("pair"), 1)
        self.assertEqual(operations[-1], "finish")

if __name__ == "__main__":
    unittest.main()
