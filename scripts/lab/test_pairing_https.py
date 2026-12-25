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


class MultiBridgeTest(unittest.TestCase):
    def test_multi_submit_pickup_and_cross_owner(self):
        import hashlib
        from pairing_https import MultiPairingBridge
        calls, pending = [], {}
        grants = {}
        def backend(message):
            calls.append(message)
            if message['Op'] == 'submit':
                label = chr(ord('B') + len(pending))
                pending[message['Capability']] = label
                return {'Op':'pending','Device':label}
            if message['Op'] == 'take':
                label = pending.get(message['Capability'])
                if label != message['Device'] or label not in grants:
                    return {'Op':'unavailable'}
                return {'Op':'grant','Device':label,'Service':'service.example','Grant':grants.pop(label),'Epoch':7}
            return {'Op':'unavailable'}
        bridge = MultiPairingBridge(backend, capacity=4)
        for token, expected in ((TOKEN_A,'B'),(TOKEN_B,'C')):
            self.assertEqual(bridge.handle({'op':'submit','token':token,'pair':PAIR,'metadata':{'device':'PC-test','user':'synthetic'}}),{'Op':'pending','Device':expected})
        self.assertEqual(bridge.handle({'op':'submit','token':TOKEN_A,'pair':PAIR,'metadata':{'device':'PC-test','user':'synthetic'}})['Op'],'unavailable')
        self.assertEqual(bridge.handle({'op':'take','token':TOKEN_B})['Op'],'unavailable')
        grants['B']='synthetic-b'
        grants['C']='synthetic-c'
        self.assertEqual(bridge.handle({'op':'take','token':TOKEN_B,'device':'B'})['Op'],'unavailable')
        self.assertEqual(bridge.handle({'op':'take','token':TOKEN_B})['Grant'],'synthetic-c')
        self.assertEqual(bridge.handle({'op':'take','token':TOKEN_B})['Op'],'unavailable')
        self.assertEqual(bridge.handle({'op':'take','token':TOKEN_A})['Grant'],'synthetic-b')
        self.assertEqual(calls[0]['Capability'],hashlib.sha256(bytes.fromhex(TOKEN_A)).hexdigest())
        self.assertNotIn(TOKEN_A,str(calls))
        for op in ('approve','grant','revoke','pulse','receipts','exit'):
            self.assertEqual(bridge.handle({'op':op,'token':TOKEN_A})['Op'],'unavailable')

    def test_multi_capacity_concurrent_reservation_and_ambiguous_pickup(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Lock
        from pairing_https import MultiPairingBridge
        calls, lock = [], Lock()
        def backend(message):
            with lock:
                calls.append(message)
                if message['Op']=='submit':
                    count=sum(x['Op']=='submit' for x in calls)
                    return {'Op':'pending','Device':chr(ord('B')+count-1)}
                raise OSError('ambiguous delivery')
        bridge=MultiPairingBridge(backend,capacity=2)
        tokens=[f'{i:064x}' for i in range(1,5)]
        with ThreadPoolExecutor(max_workers=4) as executor:
            results=list(executor.map(lambda token:bridge.handle({'op':'submit','token':token,'pair':PAIR,'metadata':{'device':'PC-test','user':'synthetic'}}),tokens))
        admitted=[t for t,r in zip(tokens,results) if r['Op']=='pending']
        self.assertEqual(len(admitted),2)
        self.assertEqual(sum(x['Op']=='submit' for x in calls),2)
        for _ in range(2):
            self.assertEqual(bridge.handle({'op':'take','token':admitted[0]})['Op'],'unavailable')
        self.assertEqual(sum(x['Op']=='take' for x in calls),1)

    def test_multi_explicit_private_allowlist(self):
        from pairing_https import private_peer_allowlist
        self.assertEqual(private_peer_allowlist('10.0.0.1',['10.0.0.2','10.0.0.3']),frozenset({'10.0.0.2','10.0.0.3'}))
        self.assertEqual(private_peer_allowlist('127.0.0.1',['127.0.0.1']),frozenset({'127.0.0.1'}))
        for peers in ([],['10.0.0.2','10.0.0.2'],['10.0.0.0/24'],['8.8.8.8'],['127.0.0.1'],'10.0.0.2', ['10.0.0.2']*17):
            with self.assertRaises(ValueError):
                private_peer_allowlist('10.0.0.1',peers)

class MultiMetadataBridgeTest(unittest.TestCase):
    def test_metadata_is_required_bounded_and_forwarded_only_in_submit(self):
        from pairing_https import MultiPairingBridge
        calls = []
        bridge = MultiPairingBridge(lambda message: calls.append(message) or {'Op':'pending','Device':'B'})
        request = {'op':'submit','token':TOKEN_A,'pair':PAIR}
        for metadata in (None, {'device':'a','user':'x\nadmin'}, {'device':'a'*33,'user':'x'}, {'device':'a','user':'x','role':'admin'}):
            self.assertEqual(bridge.handle(dict(request, metadata=metadata))['Op'], 'unavailable')
        self.assertEqual(bridge.handle(request)['Op'], 'unavailable')
        self.assertEqual(calls, [])
        metadata = {'device':'PC-023','user':'alice'}
        self.assertEqual(bridge.handle(dict(request, metadata=metadata)), {'Op':'pending','Device':'B'})
        self.assertEqual(calls[0]['Metadata'], metadata)
        self.assertEqual(bridge.handle({'op':'take','token':TOKEN_A,'metadata':metadata})['Op'], 'unavailable')

class RenewalBootstrapTest(unittest.TestCase):
    def test_loopback_only_renewal_bootstrap(self):
        import base64
        from pairing_https import MultiPairingBridge
        ready = dict(Op="ready", Server="cert", Issuer="issuer", Installation="installation",
                     PageDigest="a"*64, Instance="b"*64, Endpoint="127.0.0.1:12345",
                     RenewalURL="https://127.0.0.1:12346/reauthorize",
                     Operator=base64.b64encode(b"A"*32).decode())
        default = MultiPairingBridge(lambda _: ready, loopback=True)
        self.assertNotIn("RenewalURL", default.handle({"op":"ready"}))
        with self.assertRaises(ValueError):
            MultiPairingBridge(lambda _: ready, renewal=True)
        enabled = MultiPairingBridge(lambda _: ready, loopback=True, renewal=True)
        self.assertEqual(enabled.handle({"op":"ready"})["RenewalURL"], ready["RenewalURL"])
        ready["RenewalURL"] = "https://192.168.10.2:12346/reauthorize"
        self.assertEqual(enabled.handle({"op":"ready"})["Op"], "unavailable")
        ready["RenewalURL"] = "https://127.0.0.1:12346/reauthorize"
        ready["Operator"] = "bad"
        self.assertEqual(enabled.handle({"op":"ready"})["Op"], "unavailable")

if __name__ == "__main__":
    unittest.main()
