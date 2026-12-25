"""Opt-in binary-only loopback HTTPS/shell integration. No GUI or private network."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest

from multi_pair_shell import MultiAdminController, MultiClientController, MultiWorker
from desktop_client import ViewState
from operator_access import OperatorAccess
from pairing_https import HttpsBridgeClient, MultiPairingBridge, MultiPrivateServer, server_tls


@unittest.skipUnless(os.environ.get("NBSR_MULTI_TEST_BINARY"), "explicit native synthetic worker required")
class NativeMultiPairingShellTest(unittest.TestCase):
    def test_shared_gateway_two_independent_https_clients(self):
        self._exercise(False)

    def test_renewable_controller_check_open_hold(self):
        self._exercise(True)

    def _exercise(self, renewal):
        worker_path=Path(os.environ['NBSR_MULTI_TEST_BINARY']).resolve(strict=True)
        for target in (0,1):
            with self.subTest(target=target), tempfile.TemporaryDirectory(prefix='nbsr-multi-integration-') as directory:
                root=Path(directory).resolve()
                # Disposable synthetic TLS key, never reuse a user or service certificate.
                openssl=shutil.which('openssl')
                cert,key=root/'lab-tls.pem',root/'lab-tls.key'
                if openssl:
                    subprocess.run([openssl,'req','-x509','-newkey','ed25519','-nodes','-days','1',
                        '-subj','/CN=127.0.0.1','-addext','subjectAltName=IP:127.0.0.1',
                        '-addext','basicConstraints=critical,CA:TRUE','-keyout',str(key),'-out',str(cert)],
                        check=True,timeout=5,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                else:
                    # The hosted Python profile already pins cryptography; do
                    # not skip or install a new dependency if OpenSSL is absent.
                    from datetime import datetime, timedelta, timezone
                    from ipaddress import ip_address
                    from cryptography import x509
                    from cryptography.hazmat.primitives import hashes, serialization
                    from cryptography.hazmat.primitives.asymmetric import ec
                    from cryptography.x509.oid import NameOID
                    k=ec.generate_private_key(ec.SECP256R1())
                    subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'127.0.0.1')])
                    now=datetime.now(timezone.utc)
                    c=(x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(k.public_key())
                        .serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(minutes=1))
                        .not_valid_after(now+timedelta(minutes=5))
                        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ip_address('127.0.0.1'))]),False)
                        .add_extension(x509.BasicConstraints(ca=True,path_length=0),True).sign(k,hashes.SHA256()))
                    cert.write_bytes(c.public_bytes(serialization.Encoding.PEM))
                    key.write_bytes(k.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
                if os.name=='posix':
                    key.chmod(0o600)
                profile=SimpleNamespace(root=root,capacity=4,pending_limit=2)
                admin=MultiWorker(worker_path,'admin',profile,test_loopback=True,test_renewal=renewal)
                clients=[]
                try:
                    ready=admin.read()
                    ctrl=MultiAdminController(admin.call,ready)
                    roles=OperatorAccess({1001:'admin',1002:'auditor'},ctrl.dispatch,multi_client=True)
                    with MultiPrivateServer(('127.0.0.1',0),['127.0.0.1'],server_tls(cert,key),MultiPairingBridge(ctrl.remote,capacity=4,loopback=True,renewal=renewal)) as server:
                        thread=threading.Thread(target=server.serve_forever,daemon=True)
                        thread.start()
                        try:
                            pairers=[HttpsBridgeClient('127.0.0.1',server.server_port,cert) for _ in range(2)]
                            clients=[MultiWorker(worker_path,'client',profile,test_loopback=True,test_renewal=renewal) for _ in range(2)]
                            controllers=[MultiClientController(w.call,remote,ready['Endpoint'],test_renewal=renewal) for w,remote in zip(clients,pairers)]
                            states=[ViewState(require_fingerprint=True,multi_client=True) for _ in clients]
                            pairs=[]
                            for i,(gui,state) in enumerate(zip(controllers,states)):
                                self.assertEqual(gui.check(),403)
                                pair=gui.pair("PC-shared","synthetic-user")
                                self.assertIsNotNone(pair)
                                state.pair_result(pair)
                                self.assertFalse(state.may_open)
                                pairs.append(pair)
                            labels=[p['label'] for p in pairs]
                            self.assertNotEqual(*labels)
                            self.assertNotEqual(pairs[0]['fingerprint'],pairs[1]['fingerprint'])
                            listing=roles.handle(1002,{'command':['get','clients']})
                            self.assertEqual(listing['status'],'ok')
                            for label in labels:
                                self.assertIn(label,listing['message'])
                            pending=roles.handle(1001,{'command':['pending']})
                            self.assertEqual(pending['status'],'ok')
                            self.assertEqual(pending['message'].count('PC-shared'),2)
                            for i,(gui,remote,label) in enumerate(zip(controllers,pairers,labels)):
                                details=roles.handle(1001,{'command':['status',label]})
                                self.assertEqual(details['status'],'ok')
                                self.assertIn(pairs[i]['fingerprint'],details['message'])
                                self.assertNotIn(pairs[1-i]['fingerprint'],details['message'])
                                self.assertIn('claimed',details['message'])
                                self.assertEqual(roles.handle(1001,{'command':['approve',label,pairs[i]['code']]})['status'],'denied')
                                self.assertEqual(roles.handle(1001,{'command':['approve',label,pairs[i]['code'],pairs[1-i]['fingerprint']]})['status'],'error')
                                self.assertEqual(gui.check(),403)
                                self.assertEqual(roles.handle(1002,{'command':['approve',label,pairs[i]['code'],pairs[i]['fingerprint']]})['status'],'denied')
                                self.assertEqual(remote(op='grant')['Op'],'unavailable')
                                self.assertEqual(roles.handle(1001,{'command':['approve',label,pairs[i]['code'],pairs[i]['fingerprint']]})['status'],'ok')
                                self.assertEqual(gui.check(),403)
                                if renewal or target == 0:
                                    ttl = '5s' if renewal else '15s'
                                    self.assertEqual(roles.handle(1001,{'command':['grant',label,'service.example','--ttl',ttl]})['status'],'ok')
                                    if renewal:
                                        self.assertEqual(gui.check(),200)
                                        self.assertEqual(gui.fetch()[0],200)
                                else:
                                    self.assertEqual(roles.handle(1001,{'command':['group','assign',label,'finance']})['status'],'ok')
                            if target == 1 and not renewal:
                                self.assertTrue(all(gui.check()==403 for gui in controllers))
                                self.assertIn('finance: 2 assigned, 0 granted',roles.handle(1002,{'command':['get','groups']})['message'])
                                self.assertEqual(roles.handle(1002,{'command':['grant-group','finance','service.example','--ttl','15s']})['status'],'denied')
                                bulk=roles.handle(1001,{'command':['grant-group','finance','service.example','--ttl','15s']})
                                self.assertEqual(bulk['status'],'ok')
                                self.assertIn('2 devices; revision 2',bulk['message'])
                            held=[gui.hold() for gui in controllers]
                            self.assertTrue(all(held))
                            for state,receipt,remote in zip(states,held,pairers):
                                state.stream_result('hold',receipt)
                                self.assertTrue(state.stream_active)
                                self.assertEqual(remote(op='take')['Op'],'unavailable')
                            self.assertNotEqual(held[0]['stream_proof'],held[1]['stream_proof'])
                            if renewal:
                                time.sleep(8)
                                for gui,receipt in zip(controllers,held):
                                    status = gui.renewal_status()
                                    self.assertGreaterEqual(status['generation'], 3)
                                    self.assertEqual(status['stream_proof'], receipt['stream_proof'])
                            if renewal:
                                queued_generation = states[target].begin_check()
                                queued_result = controllers[target].check()
                                self.assertEqual(queued_result, 200)
                            self.assertEqual(roles.handle(1002,{'command':['revoke',labels[target]]})['status'],'denied')
                            self.assertEqual(roles.handle(1001,{'command':['revoke',labels[target]]})['status'],'ok')
                            reset=controllers[target].reset()
                            self.assertTrue(reset['reset'])
                            states[target].stream_result('reset',reset)
                            if renewal:
                                newer_generation = states[target].begin_check()
                                denied = controllers[target].check()
                                self.assertEqual(denied, 403)
                                states[target].checked(denied, generation=newer_generation)
                                states[target].checked(queued_result, generation=queued_generation)
                                self.assertFalse(states[target].may_open)
                                self.assertTrue(states[1-target].stream_active)
                                self.assertEqual(states[1-target].stream_proof, held[1-target]["stream_proof"])
                            else:
                                self.assertEqual(controllers[target].check(),403)
                            unaffected=1-target
                            status,body=controllers[unaffected].fetch()
                            self.assertEqual(status,200)
                            self.assertEqual(hashlib.sha256(body).hexdigest(),ready['PageDigest'])
                            pulse=roles.handle(1001,{'command':['pulse',held[unaffected]['request_id']]})
                            self.assertEqual(pulse['status'],'ok')
                            progress=controllers[unaffected].progress()
                            self.assertEqual(progress['stream_proof'],held[unaffected]['stream_proof'])
                            self.assertIn(progress['digest'],pulse['message'])
                            states[unaffected].stream_result('progress',progress)
                            self.assertIn('Verified progress',states[unaffected].stream_status)
                            self.assertEqual(ctrl.dispatch(['receipts']), 'Synthetic origin receipts: 8' if renewal else 'Synthetic origin receipts: 3')
                        finally:
                            server.shutdown()
                            thread.join(timeout=3)
                            self.assertFalse(thread.is_alive())
                finally:
                    try:
                        for client in clients:
                            client.close()
                    finally:
                        admin.close()


if __name__ == '__main__':
    unittest.main()
