import json
import unittest
from desktop_client import ViewState
from held_desktop_control import encode_held_frame, parse_held_response, pending_receipt

class HeldDesktopControlTest(unittest.TestCase):
    def test_private_frames_are_bound_and_no_operator_command(self):
        raw=b'{"Endpoint":"https://127.0.0.1:5555","TLS":"YWJj"}'
        msg=encode_held_frame(3,"bind",raw)
        self.assertEqual(msg,b'{"Seq":3,"Op":"bind","Body":'+raw+b'}\n')
        for bad in (b'{"x":1,"x":2}', b'[]', b'{"x":1}\n{"x":2}'):
            with self.assertRaises(ValueError):
                encode_held_frame(1,"pair",bad)
        with self.assertRaises(ValueError):
            encode_held_frame(2,"operator",b'{}')
        good={"Seq":3,"State":"enrolled_no_access","Public":None,"Pending":None,"Device":None}
        self.assertEqual(parse_held_response(json.dumps(good).encode()+b'\n',3),good)
        for bad in (dict(good,Seq=4),dict(good,State="application_proved"),dict(good,Grant="raw")):
            with self.assertRaises(ValueError):
                parse_held_response(json.dumps(bad).encode()+b'\n',3)

    def test_receipt_and_view_never_authorize_application(self):
        r=pending_receipt({"Code":"12345678","Fingerprint":[42]*32,"ExpiresUnix":120},now=100)
        self.assertEqual(r,{"code":"12345678","fingerprint":"2a"*32,"ttl_seconds":20})
        self.assertIsNone(pending_receipt({"Code":"12345678","Fingerprint":[42]*32,"ExpiresUnix":100},now=100))
        s=ViewState(require_fingerprint=True,control_only=True)
        s.pair_result(r,now=100)
        s.checked({"state":"enrolled_no_access"})
        self.assertFalse(s.may_open)
        self.assertFalse(s.can_prove)
        self.assertIn("Enrolled",s.status)
        s.checked({"state":"grant_verified_control_only"})
        self.assertFalse(s.may_open)
        self.assertFalse(s.can_prove)
        self.assertIn("application not verified",s.status)
        s.checked({"state":"policy_denied"})
        self.assertFalse(s.may_open)
        self.assertIn("denied",s.status)


class NativeHeldDesktopControlTest(unittest.TestCase):
    @unittest.skipUnless(__import__("os").name == "nt" and __import__("os").environ.get("NBSR_HELD_NATIVE_ROOT"), "Windows native worker required")
    def test_a_rejects_anonymous_and_shared_pipe(self):
        import os
        import subprocess
        from pathlib import Path
        from held_desktop_control import _windows_private_pipe
        root = Path(os.environ["NBSR_HELD_NATIVE_ROOT"])
        binary = Path(os.environ["NBSR_HELD_NATIVE_BINARY"])
        args = [str(binary), "client", "held-client-control-lab-v1"]
        self.assertFalse((root / "identity").exists())
        failed = subprocess.run(args, cwd=root, input=b"", capture_output=True,
                                timeout=4, creationflags=subprocess.CREATE_NO_WINDOW)
        self.assertEqual(failed.returncode, 1)
        self.assertEqual(failed.stdout, b"")
        writer, reader = _windows_private_pipe(True)
        try:
            failed = subprocess.run(args, cwd=root, stdin=reader, stdout=writer,
                                    stderr=subprocess.DEVNULL, timeout=4,
                                    creationflags=subprocess.CREATE_NO_WINDOW)
            self.assertEqual(failed.returncode, 1)
        finally:
            writer.close()
            reader.close()
        self.assertFalse((root / "identity").exists())

    @unittest.skipUnless(__import__("os").environ.get("NBSR_HELD_NATIVE_ROOT"), "explicit native test root and binary required")
    def test_packaged_worker_provisions_and_exits_without_network(self):
        import hashlib
        import os
        from pathlib import Path
        from held_desktop_control import HeldDesktopControlBackend
        root = Path(os.environ["NBSR_HELD_NATIVE_ROOT"])
        binary = Path(os.environ["NBSR_HELD_NATIVE_BINARY"])
        pin = os.environ["NBSR_HELD_NATIVE_SHA256"]
        with binary.open("rb") as fh:
            self.assertEqual(hashlib.file_digest(fh, "sha256").hexdigest(), pin)
        with HeldDesktopControlBackend(root, binary, pin, "lab-source", "held-smoke") as backend:
            self.assertEqual(backend.check(), {"state": "not_enrolled"})
            self.assertIsNone(backend.pair())
            self.assertEqual(set(backend.public), {"Key", "Public", "Proof"})
        self.assertEqual(backend.process.poll(), 0)


class HeldDesktopApplicationPublicTest(unittest.TestCase):
    def test_public_application_replies_strictly_bind_sequence_and_shape(self):
        from held_desktop_control import parse_held_application_response
        stream = {"Session": [1]*16, "Channel": [2]*16, "Stream": 4}
        base = {"Seq": 8, "Public": None, "Pending": None, "Device": None}
        def reply(state, **fields):
            return dict(base, State=state, **fields)
        def parse(value):
            return parse_held_application_response(json.dumps(value).encode()+b'\n', 8)
        for good in (reply("application_open", Stream=stream),
                     reply("application_data", Stream=stream, Marker="M"),
                     reply("application_data", Stream=stream, Marker="Q"),
                     reply("application_revoked", Stream=stream, Marker="remote_reset"),
                     reply("application_denied"),
                     reply("application_tls_denied"),
                     reply("application_additional", Stream=stream)):
            self.assertEqual(parse(good), good)
            with self.assertRaises(ValueError):
                parse_held_response(json.dumps(good).encode()+b'\n', 8)
        for bad in (reply("application_open"),
                    reply("application_open", Stream=stream, Grant="redacted-example"),
                    reply("application_open", Stream=dict(stream, Session=[0]*16)),
                    reply("application_open", Stream=dict(stream, Stream=True)),
                    reply("application_open", Stream=dict(stream, Stream=2**62)),
                    reply("application_data", Stream=stream, Marker="remote_reset"),
                    reply("application_revoked", Stream=stream, Marker="Q"),
                    reply("application_denied", Stream=stream),
                    dict(reply("application_denied"), Public={"Proof": "not a public UI receipt"}),
                    dict(reply("application_denied"), Seq=9),
                    reply("grant_verified_control_only")):
            with self.assertRaises(ValueError):
                parse(bad)


    def test_public_application_commands_cannot_carry_configuration(self):
        from held_desktop_control import encode_held_application_request
        for op in ("open", "read", "additional", "quit"):
            self.assertEqual(encode_held_application_request(1, op),
                             ('{"Seq":1,"Op":"'+op+'"}\n').encode())
        for bad in ("grant", "revoke", "app_open", "pair", "bind", "launch"):
            with self.assertRaises(ValueError):
                encode_held_application_request(1, bad)
        for bad_seq in (0, 257, True, "1"):
            with self.assertRaises(ValueError):
                encode_held_application_request(bad_seq, "open")
        with self.assertRaises(TypeError):
            encode_held_application_request(1, "open", {"Gateway": "untrusted"})


class LinuxHeldPublicBackendTest(unittest.TestCase):
    @unittest.skipUnless(__import__("sys").platform == "linux", "Linux inherited public pipes only")
    def test_public_backend_sends_only_operations_and_observes_disconnect(self):
        import os
        import threading
        from held_desktop_control import HeldApplicationPublicBackend
        server_reader, gui_writer = os.pipe()
        gui_reader, server_writer = os.pipe()
        errors = []
        def peer():
            try:
                with os.fdopen(server_reader, "rb") as incoming, os.fdopen(server_writer, "wb") as outgoing:
                    for seq, op in enumerate(("open", "read", "quit"), 1):
                        q = json.loads(incoming.readline())
                        if q != {"Seq": seq, "Op": op}:
                            raise AssertionError("unexpected public request")
                        response = {"Seq": seq, "Public": None, "Pending": None, "Device": None}
                        if op in ("open", "read"):
                            response["State"] = "application_open" if op == "open" else "application_data"
                            response["Stream"] = {"Session": [1]*16, "Channel": [2]*16, "Stream": 4}
                            if op == "read":
                                response["Marker"] = "M"
                        else:
                            response["State"] = "disconnected"
                        outgoing.write(json.dumps(response).encode()+b'\n')
                        outgoing.flush()
            except BaseException as err:
                errors.append(err)
        t = threading.Thread(target=peer)
        t.start()
        with HeldApplicationPublicBackend(os.fdopen(gui_reader,"rb",buffering=0),
                                          os.fdopen(gui_writer,"wb",buffering=0)) as ui:
            self.assertEqual(ui.open()["State"], "application_open")
            self.assertEqual(ui.read()["Marker"], "M")
        t.join(3)
        self.assertFalse(t.is_alive())
        self.assertFalse(errors)



class HeldApplicationViewStateTest(unittest.TestCase):
    def test_view_observes_stream_and_revocation_without_authorizing(self):
        from held_desktop_control import HeldApplicationViewState
        s = HeldApplicationViewState()
        ids = {"Session": [1]*16, "Channel": [2]*16, "Stream": 4}
        self.assertEqual(s.actions, ("open", "quit"))
        self.assertFalse(s.may_authorize)
        s.observe({"State": "application_open", "Stream": ids})
        self.assertEqual(s.actions, ("read", "quit"))
        self.assertIn("stream 4", s.detail)
        s.observe({"State": "application_data", "Stream": ids, "Marker": "M"})
        self.assertEqual(s.actions, ("read", "quit"))
        s.observe({"State": "application_revoked", "Stream": ids, "Marker": "remote_reset"})
        self.assertEqual(s.actions, ("quit",))
        self.assertIn("reset", s.status.lower())
        self.assertFalse(s.may_authorize)
        s.observe({"State": "disconnected"})
        self.assertEqual(s.actions, ())

    def test_unverified_response_cannot_enable_open_or_additional(self):
        from held_desktop_control import HeldApplicationViewState
        s = HeldApplicationViewState()
        s.observe({"State": "grant_verified_control_only"})
        self.assertEqual(s.actions, ("quit",))
        self.assertIn("unverified", s.status.lower())
        self.assertFalse(s.may_authorize)
