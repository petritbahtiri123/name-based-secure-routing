"""Lab bridge policy: no remote admin op, no grant delivery to another client."""
import unittest
from pairing_https import PairingBridge

TOKEN_A = "a" * 64
TOKEN_B = "b" * 64
PAIR = {"proof": "test-placeholder"}


class BridgeTest(unittest.TestCase):
    def setUp(self):
        self.calls = []
        def local(message):
            self.calls.append(message)
            return {"Op": {"ready":"ready", "submit":"pending", "take":"grant"}[message["op"]]}
        self.bridge = PairingBridge(local)

    def test_bootstrap_is_not_admin_or_access(self):
        self.assertEqual(self.bridge.handle({"op": "ready"})["Op"], "ready")
        self.assertEqual(self.bridge.handle({"op": "take", "token": TOKEN_A})["Op"], "unavailable")
        for op in ("approve", "grant", "revoke", "receipts", "exit"):
            self.assertEqual(self.bridge.handle({"op": op, "token": TOKEN_A})["Op"], "unavailable")
        self.assertEqual(self.calls, [{"op": "ready"}])

    def test_pending_bound_to_exact_bootstrap_capability(self):
        req = {"op": "submit", "token": TOKEN_A, "pair": PAIR}
        self.assertEqual(self.bridge.handle(req)["Op"], "pending")
        self.assertEqual(self.bridge.handle(req)["Op"], "unavailable")
        self.assertEqual(self.bridge.handle({"op": "take", "token": TOKEN_B})["Op"], "unavailable")
        self.assertEqual(self.bridge.handle({"op": "take", "token": TOKEN_A})["Op"], "grant")
        self.assertEqual(self.bridge.handle({"op": "take", "token": TOKEN_A})["Op"], "unavailable")
        self.assertEqual(self.calls, [{"op": "submit", "pair": PAIR}, {"op": "take"}])

    def test_unknown_fields_and_short_code_rejected(self):
        for req in ({"op":"ready", "token":TOKEN_A}, {"op":"submit", "token":"12345678", "pair":PAIR},
                    {"op":"submit", "token":TOKEN_A, "pair":PAIR, "admin":True},
                    {"op":"take","token":TOKEN_A,"pair":PAIR}, None, [], "ready"):
            self.assertEqual(self.bridge.handle(req)["Op"], "unavailable")
        self.assertEqual(self.calls, [])


class TLSLoopbackTest(unittest.TestCase):
    def test_private_source_policy(self):
        from pairing_https import private_v4
        for denied in ("0.0.0.0", "8.8.8.8", "169.254.1.1", "224.0.0.1", "::1", "localhost"):
            with self.assertRaises(ValueError):
                private_v4(denied)
        self.assertEqual(private_v4("10.234.20.6"), "10.234.20.6")

    def test_verified_tls_binding_and_no_admin_capability(self):
        from datetime import datetime, timedelta, timezone
        import ipaddress
        from pathlib import Path
        import ssl
        from tempfile import TemporaryDirectory
        import threading
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID
        from pairing_https import HttpsBridgeClient, PrivateServer, server_tls

        def write_cert(path, name, san):
            key = ec.generate_private_key(ec.SECP256R1())
            subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
            now = datetime.now(timezone.utc)
            cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
                    .public_key(key.public_key()).serial_number(x509.random_serial_number())
                    .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(minutes=5))
                    .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(san))]), False)
                    .add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
                    .sign(key, hashes.SHA256()))
            certfile, keyfile = path / (name + ".pem"), path / (name + ".key")
            certfile.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
            keyfile.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                               serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
            return certfile, keyfile

        calls = []
        def local(message):
            calls.append(message)
            return {"Op": {"ready":"ready", "submit":"pending", "take":"grant"}[message["op"]]}
        with TemporaryDirectory() as directory:
            path = Path(directory)
            certificate, key = write_cert(path, "lab", "127.0.0.1")
            unrelated, _ = write_cert(path, "wrong", "127.0.0.1")
            with PrivateServer(("127.0.0.1", 0), "127.0.0.1", server_tls(certificate, key),
                               PairingBridge(local)) as server:
                thread = threading.Thread(target=server.serve_forever)
                thread.start()
                try:
                    port = server.server_port
                    a = HttpsBridgeClient("127.0.0.1", port, certificate)
                    b = HttpsBridgeClient("127.0.0.1", port, certificate)
                    bad = HttpsBridgeClient("127.0.0.1", port, unrelated)
                    with self.assertRaises(ssl.SSLCertVerificationError):
                        bad(op="ready")
                    self.assertEqual(a(op="ready")["Op"], "ready")
                    self.assertEqual(a(op="take")["Op"], "unavailable")
                    self.assertEqual(a(op="submit", pair=PAIR)["Op"], "pending")
                    self.assertEqual(b(op="take")["Op"], "unavailable")
                    self.assertEqual(a(op="approve")["Op"], "unavailable")
                    self.assertEqual(a(op="take")["Op"], "grant")
                    self.assertEqual(a(op="take")["Op"], "unavailable")
                    self.assertEqual(calls, [{"op":"ready"},{"op":"submit","pair":PAIR},{"op":"take"}])
                finally:
                    server.shutdown()
                    thread.join(timeout=3)
                    self.assertFalse(thread.is_alive())

            # The admin shell owns this TLS listener, not a separately launched process.
            from split_pair_shell import AdminProfile, admin_https
            import socket
            (path / "lab-tls.pem").write_bytes(certificate.read_bytes())
            (path / "lab-tls.key").write_bytes(key.read_bytes())
            profile=AdminProfile(path,"127.0.0.1:0","127.0.0.1:0","127.0.0.1","127.0.0.1",0)
            calls.clear()
            with admin_https(profile,local,threading.Lock()) as port:
                client=HttpsBridgeClient("127.0.0.1",port,path/"lab-tls.pem")
                self.assertEqual(client(op="ready")["Op"],"ready")
                self.assertEqual(client(op="grant")["Op"],"unavailable")
            with self.assertRaises(OSError):
                socket.create_connection(("127.0.0.1",port),timeout=1)
            self.assertEqual(calls,[{"op":"ready"}])

if __name__ == "__main__":
    unittest.main()
