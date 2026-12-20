import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("formal_grant_time", ROOT / "scripts/ci/formal_grant_time.py")
FORMAL = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(FORMAL)


class FormalGrantTimeTests(unittest.TestCase):
    def test_extracts_real_rust_bound_and_preserves_missing_grant(self):
        source = (ROOT / FORMAL.RUST_SOURCE).read_text()
        output = FORMAL.rust_harness(source)
        self.assertIn("None => false", output)
        self.assertIn("Some(expires_at) => unix_now <= expires_at", output)
        changed = source.replace("unix_now <= entry.grant_expires_at", "unix_now < entry.grant_expires_at", 1)
        self.assertIn("Some(expires_at) => unix_now < expires_at", FORMAL.rust_harness(changed))

    def test_extracts_real_go_guard_instead_of_copying_it(self):
        source = (ROOT / FORMAL.GO_SOURCE).read_text()
        self.assertEqual(FORMAL.go_harness(source).splitlines()[0], "package granttime")
        self.assertIn("expiresAt-notBefore > 600", FORMAL.go_harness(source))
        changed = source.replace("expiresAt-notBefore > 600", "expiresAt-notBefore > 601", 1)
        output = FORMAL.go_harness(changed)
        self.assertIn("expiresAt-notBefore > 601", output)
        self.assertIn("expiresAt-notBefore <= 600", output)

    def test_unknown_source_shapes_are_rejected(self):
        with self.assertRaises(ValueError):
            FORMAL.rust_harness("fn credit_grant_is_live() {}")
        with self.assertRaises(ValueError):
            FORMAL.go_harness("func VerifyRouteGrant() {}")

    def test_wrong_contract_controls_are_explicit(self):
        self.assertIn("ensures !live", FORMAL.rust_harness((ROOT / FORMAL.RUST_SOURCE).read_text(), negative=True))
        self.assertIn("ensures !valid", FORMAL.go_harness((ROOT / FORMAL.GO_SOURCE).read_text(), negative=True))


if __name__ == "__main__":
    unittest.main()
