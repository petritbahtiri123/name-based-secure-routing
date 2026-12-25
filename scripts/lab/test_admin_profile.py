import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from split_pair_shell import load_admin_profile
from nbsr import operator_cli


@unittest.skipUnless(os.name == "posix", "admin profile is Linux-only")
class AdminProfileTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        for name in ("worker", "lab-index.html", "lab-tls.pem", "lab-tls.key"):
            p = self.root / name
            p.write_text("fixture")
            p.chmod(0o600)
        (self.root / "worker").chmod(0o700)
        self.profile = self.root / "admin.json"
        self.config = dict(listen="10.234.10.5:44333", dial="10.234.20.6:44333",
                           peer="10.234.20.7")
        self.write_config(self.config)

    def write_config(self, config):
        self.profile.write_text(json.dumps(config))
        self.profile.chmod(0o600)

    def test_exact_private_profile(self):
        cfg = load_admin_profile(self.profile)
        self.assertEqual(cfg.root, self.root)
        self.assertEqual(cfg.listen, self.config["listen"])
        self.assertEqual(cfg.peer, self.config["peer"])
        self.assertEqual(cfg.host, "10.234.10.5")
        self.assertEqual(cfg.port, 44333)

    def test_reject_wrong_or_public_address(self):
        for overrides in ({"listen":"0.0.0.0:44333"}, {"dial":"8.8.8.8:44333"},
                          {"dial":"10.234.20.6:44334"}, {"peer":"8.8.8.8"},
                          {"listen":"10.234.20.6:44333"}, {"extra":True}):
            self.write_config(dict(self.config, **overrides))
            with self.assertRaises(ValueError):
                load_admin_profile(self.profile)

    def test_reject_private_key_permissions_and_reuse(self):
        (self.root / "lab-tls.key").chmod(0o644)
        with self.assertRaises(ValueError):
            load_admin_profile(self.profile)
        (self.root / "lab-tls.key").chmod(0o600)
        (self.root / "manual-shell-proof.json").write_text("{}")
        with self.assertRaises(ValueError):
            load_admin_profile(self.profile)


class ShellEntryTest(unittest.TestCase):
    def test_one_shell_explicit_profile_only(self):
        with patch.object(operator_cli, "run_split_admin", return_value=0, create=True) as run:
            self.assertEqual(operator_cli.main(["shell", "--lab-profile", "admin.json"]), 0)
            run.assert_called_once_with("admin.json")
            with self.assertRaises(SystemExit):
                operator_cli.main(["--project", "nbsr-s7-0123456789ab", "shell", "--lab-profile", "admin.json"])
            run.assert_called_once_with("admin.json")


if __name__ == "__main__":
    unittest.main()

class MultiAdminControlTest(unittest.TestCase):
    def test_explicit_profile_scope_and_capacity(self):
        from split_pair_shell import parse_multi_admin_config
        cfg={'mode':'multi-client-lab','listen':'10.234.10.5:44333','dial':'10.234.20.6:44333','peers':['10.234.20.7','10.234.20.8'],'capacity':4,'pending_limit':2}
        parsed=parse_multi_admin_config(cfg)
        self.assertEqual(parsed.peers,('10.234.20.7','10.234.20.8'))
        self.assertEqual(parsed.capacity,4)
        large=dict(cfg,capacity=32,pending_limit=30,peers=[f"10.234.20.{i}" for i in range(10,40)])
        self.assertEqual(parse_multi_admin_config(large).capacity,32)
        for overrides in ({'peers':['0.0.0.0']},{'peers':['10.234.20.7']*2},{'capacity':33},{'pending_limit':5},{'mode':'production'},{'peer':'10.234.20.7'},{'dial':'10.234.20.6:44334'}):
            with self.assertRaises(ValueError):
                parse_multi_admin_config(dict(cfg,**overrides))

    def test_shell_and_pairing_bridge_are_separate_authorization_paths(self):
        from multi_pair_shell import MultiAdminController
        calls=[]
        def worker(message):
            calls.append(message)
            if message['Op']=='list':
                return {'Op':'clients','Clients':[{'Label':'B','Fingerprint':'a'*16,'State':'granted'},{'Label':'C','Fingerprint':'b'*16,'State':'pending'}]}
            if message['Op']=='grant':
                return {'Op':'grant_applied','Device':message['Device'],'Revision':2,'Grant':None,'GrantExpires':1893456000}
            if message['Op']=='revoke':
                return {'Op':'revoked','Device':message['Device'],'Revision':3}
            if message['Op']=='submit':
                return {'Op':'pending','Device':'C'}
            return {'Op':'unavailable'}
        ready={'Op':'ready','Server':'public-fixture','Issuer':'issuer','Installation':[1]*16,'PageDigest':'c'*64,'Instance':'d'*64,'Endpoint':'10.234.20.6:44333'}
        ctrl=MultiAdminController(worker,ready)
        self.assertEqual(ctrl.remote({'Op':'grant','Device':'B'})['Op'],'unavailable')
        self.assertEqual(calls,[])
        self.assertIn('B',ctrl.dispatch(['get','clients']))
        self.assertIn('C',ctrl.dispatch(['get','clients']))
        self.assertIn('2',ctrl.dispatch(['grant','B','service.example']))
        self.assertIn('3',ctrl.dispatch(['revoke','C']))
        self.assertEqual(ctrl.remote({'Op':'submit','Pair':{},'Capability':'a'*64,'Metadata':{'device':'PC-test','user':'synthetic'}})['Device'],'C')
        with self.assertRaises(ValueError):
            ctrl.dispatch(['grant','B','wrong.example'])
        self.assertEqual([m['Op'] for m in calls],['list','list','grant','revoke','submit'])

    def test_synthetic_pulse_is_admin_only_and_not_remote(self):
        from multi_pair_shell import MultiAdminController
        from operator_access import OperatorAccess
        calls=[]
        def worker(message):
            calls.append(message)
            return {'Op':'pulsed','Digest':'d'*64,'Revision':4}
        ctrl=MultiAdminController(worker,{'Op':'ready'})
        access=OperatorAccess({1001:'admin',1002:'auditor'},ctrl.dispatch,multi_client=True)
        req=['pulse','0'*31+'1']
        self.assertEqual(ctrl.remote({'Op':'pulse','RequestID':req[1]})['Op'],'unavailable')
        self.assertEqual(access.handle(1002,{'command':req})['status'],'denied')
        self.assertEqual(access.handle(1001,{'command':req})['status'],'ok')
        self.assertEqual(calls,[{'Op':'pulse','RequestID':req[1]}])
        self.assertNotIn(req[1],json.dumps(access.audit))
