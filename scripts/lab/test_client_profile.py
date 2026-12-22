import json
from pathlib import Path
import tempfile
import unittest

from split_pair_shell import load_client_profile


class ClientProfileTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.profile = self.root / "client.json"
        self.ca = self.root / "lab-tls.pem"
        self.ca.write_text("public cert")
        self.fields = dict(listen="10.234.10.5:44333", dial="10.234.20.6:44333")
        self.write(self.fields)

    def write(self, fields):
        self.profile.write_text(json.dumps(fields))

    def test_provisioned_profile_has_only_fixed_certificate(self):
        p = load_client_profile(self.profile)
        self.assertEqual(p.root, self.root)
        self.assertEqual(p.host, "10.234.20.6")
        self.assertEqual(p.port, 44333)

    def test_reject_public_or_unmatched_endpoints_and_extra_keys(self):
        for overrides in ({"listen":"0.0.0.0:44333"}, {"dial":"8.8.8.8:44333"},
                          {"dial":"10.234.20.6:44334"}, {"ca":"elsewhere.pem"}):
            self.write(dict(self.fields, **overrides))
            with self.assertRaises(ValueError):
                load_client_profile(self.profile)

    def test_missing_certificate_fails_closed(self):
        self.ca.unlink()
        with self.assertRaises((ValueError, OSError)):
            load_client_profile(self.profile)

    def test_multi_client_profile_is_explicit(self):
        from split_pair_shell import MultiClientProfile
        self.write(dict(self.fields,mode='multi-client-lab'))
        self.assertIsInstance(load_client_profile(self.profile),MultiClientProfile)
        self.write(dict(self.fields,mode='production'))
        with self.assertRaises(ValueError):
            load_client_profile(self.profile)


if __name__ == "__main__":
    unittest.main()
