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

    def test_fingerprint_mode_requires_complete_receipt_and_redacts(self):
        s = ViewState(require_fingerprint=True)
        code, fp = "95778274", "a" * 64
        s.pair_result(code, now=100)
        self.assertEqual(s.code, "")
        for bad in ({"code": code, "fingerprint": "bad", "ttl_seconds": 25},
                    {"code": code, "fingerprint": fp, "ttl_seconds": 121},
                    {"code": code, "fingerprint": fp, "ttl_seconds": 25, "private": "no"}):
            s.pair_result(bad, now=100)
            self.assertEqual(s.code, "")
        s.pair_result({"code": code, "fingerprint": fp, "ttl_seconds": 25}, now=100)
        self.assertEqual(s.code, code)
        self.assertEqual(s.fingerprint, fp)
        self.assertFalse(s.may_open)
        self.assertNotIn(code, str(s.diagnostics()))
        self.assertNotIn(fp, str(s.diagnostics()))
        s.expire_code(now=125)
        self.assertEqual((s.code, s.fingerprint), ("", ""))
        s.pair_result({"code": code, "fingerprint": fp, "ttl_seconds": 25}, now=200)
        s.checked(200)
        self.assertEqual((s.code, s.fingerprint), ("", ""))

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

    def test_late_check_cannot_restore_access_after_newer_denial(self):
        a, b = ViewState(multi_client=True), ViewState(multi_client=True)
        a.stream_active = b.stream_active = True
        a.stream_proof, b.stream_proof = "a"*64, "b"*64
        old = a.begin_check()
        newer = a.begin_check()
        a.checked(403, generation=newer)
        a.checked(200, generation=old)
        self.assertFalse(a.may_open)
        self.assertEqual(a.status, "Access denied (last check)")
        a.stream_result("reset", {"stream_proof":"a"*64,"reset":True})
        a.checked(200, generation=newer)
        self.assertFalse(a.may_open)
        self.assertTrue(b.stream_active)
        self.assertEqual(b.stream_proof, "b"*64)
        a.disconnect()
        a.checked(200, generation=a.check_generation)
        self.assertFalse(a.may_open)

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

class MultiDesktopStateTest(unittest.TestCase):
    def test_verified_pairing_label_and_redacted_stream_state(self):
        state=ViewState(require_fingerprint=True,multi_client=True)
        code='12345678'
        fp='a'*64
        state.pair_result({'code':code,'fingerprint':fp,'ttl_seconds':120,'label':'B'},now=100)
        self.assertEqual(state.device,'B')
        self.assertFalse(state.may_open)
        state.checked(200)
        self.assertTrue(state.may_open)
        self.assertEqual(state.fingerprint,fp)
        state.stream_result('hold',{'request_id':'0'*31+'1','stream_proof':'b'*64})
        self.assertTrue(state.stream_active)
        state.stream_result('progress',{'stream_proof':'b'*64,'digest':'c'*64})
        self.assertFalse(state.stream_active)
        self.assertIn('verified',state.stream_status.lower())
        self.assertNotIn(code,str(state.diagnostics()))
        self.assertNotIn(fp,str(state.diagnostics()))
        state.checked(403)
        self.assertFalse(state.may_open)

    def test_controller_uses_fresh_worker_checks_and_independent_label(self):
        import base64
        import hashlib
        from multi_pair_shell import MultiClientController
        body=b'synthetic fixture'
        digest=hashlib.sha256(body).hexdigest()
        calls=[]
        granted=False
        revoked=False
        def worker(msg):
            nonlocal granted
            calls.append(msg['Op'])
            if msg['Op']=='ready':
                self.assertEqual(msg['Endpoint'],'10.0.0.2:44333')
                return {'Op':'client_ready'}
            if msg['Op']=='pair':
                return {'Op':'pair','Code':'12345678','Pair':{'Leaf':base64.b64encode(b'device').decode()}}
            if msg['Op']=='grant':
                granted=True
                return {'Op':'grant_loaded'}
            if msg['Op']=='fetch':
                if not granted or revoked:
                    return {'Op':'denied'}
                return {'Op':'page','Digest':digest,'Body':base64.b64encode(body).decode()}
            if msg['Op']=='hold':
                return {'Op':'held','StreamProof':'c'*64}
            if msg['Op']=='progress':
                return {'Op':'progress','StreamProof':'c'*64,'Digest':'d'*64}
            return {'Op':'unavailable'}
        def remote(**msg):
            if msg['op']=='ready':
                return {'Op':'ready','PageDigest':digest,'Instance':'e'*64,'Server':'fixture','Issuer':'fixture','Installation':[1]*16}
            if msg['op']=='submit':
                self.assertEqual(msg['metadata'],{'device':'PC-test','user':'synthetic'})
                return {'Op':'pending','Device':'B'}
            if msg['op']=='take':
                return {'Op':'grant','Device':'B','Service':'service.example','Grant':'fixture','Epoch':1}
            return {'Op':'unavailable'}
        ctrl=MultiClientController(worker,remote,'10.0.0.2:44333')
        self.assertEqual(ctrl.check(),403)
        self.assertIsNone(ctrl.pair('', 'synthetic'))
        self.assertEqual(ctrl.pair('PC-test','synthetic')['label'],'B')
        self.assertEqual(ctrl.fetch(),(200,body))
        held=ctrl.hold()
        self.assertEqual(held['stream_proof'],'c'*64)
        self.assertEqual(ctrl.progress()['digest'],'d'*64)
        revoked=True
        self.assertEqual(ctrl.check(),403)
        self.assertEqual(calls.count('grant'),1)
        self.assertEqual(calls.count('fetch'),3)
