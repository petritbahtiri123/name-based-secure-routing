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
