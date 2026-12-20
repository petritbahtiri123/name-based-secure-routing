import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("check_formal_inventory", ROOT / "scripts/ci/check_formal_inventory.py")
CHECK = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECK)


class InventoryTests(unittest.TestCase):
    def setUp(self):
        self.data = json.loads((ROOT / CHECK.MANIFEST).read_text())

    def test_reviewed_inventory_has_all_source_and_test_pins(self):
        self.assertEqual(len(CHECK.check(self.data)), 22)

    def test_missing_row_or_unsupported_closure_is_rejected(self):
        missing = copy.deepcopy(self.data)
        missing["rows"].pop()
        with self.assertRaisesRegex(ValueError, "22 ordered"):
            CHECK.check(missing)
        self.data["rows"][0]["closed"] = True
        with self.assertRaisesRegex(ValueError, "cannot claim closure"):
            CHECK.check(self.data)

    def test_changed_evidence_pin_is_rejected(self):
        first = self.data["rows"][0]
        first["files_lf_sha256"][first["source_files"][0]] = "0" * 64
        with self.assertRaisesRegex(ValueError, "source/test drift"):
            CHECK.check(self.data)


if __name__ == "__main__":
    unittest.main()
