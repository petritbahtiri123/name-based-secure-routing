"""Local receipt checks only. No token or guest is opened."""
import unittest

from stage9_trial import EXPECTED_TESTS, check_go_tests


class TestTrialInventory(unittest.TestCase):
    def test_exact_inventory(self):
        log = "".join(f"--- PASS: {name} (0.01s)\n" for name in sorted(EXPECTED_TESTS))
        check_go_tests(log)
        for bad in (
            log.replace("TestDeviceSignerPKCS11Policy", "TestDeviceUnrelated"),
            log.replace("TestDeviceSignerPKCS11Policy", "TestDeviceSoftHSM"),
            log + "--- PASS: TestDeviceSoftHSM (0.01s)\n",
            log + "    --- SKIP: TestDeviceSoftHSM/withdrawal (0.01s)\n",
        ):
            with self.subTest(log=bad), self.assertRaisesRegex(RuntimeError, "go-inventory"):
                check_go_tests(bad)


if __name__ == "__main__":
    unittest.main()
