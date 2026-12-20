import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/ci/formal_byte_sum.py"
SPEC = importlib.util.spec_from_file_location("formal_byte_sum", SCRIPT)
FORMAL = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(FORMAL)


class FormalByteSumTests(unittest.TestCase):
    def test_source_drift_and_invalid_control_insertion_are_rejected(self):
        source = (ROOT / FORMAL.SOURCE).read_text(encoding="utf-8")
        model = (ROOT / FORMAL.MODEL).read_text(encoding="utf-8")
        self.assertEqual(FORMAL.render(source, model), FORMAL.render(source.replace("\n", "\r\n"), model))
        with self.assertRaisesRegex(ValueError, "review the mutation inventory"):
            FORMAL.render(source.replace(".checked_sub(entry.buffered)", ".checked_sub(0)", 1), model)
        for changed in (model.replace(FORMAL.MARKER, ""), model + FORMAL.MARKER):
            with self.assertRaisesRegex(ValueError, "one negative-contract"):
                FORMAL.render(source, changed)

    def test_cli_changes_only_the_false_removal_postcondition(self):
        with tempfile.TemporaryDirectory() as directory:
            positive, negative = (Path(directory) / n for n in ("sum.rs", "wrong.rs"))
            for output, options in ((positive, []), (negative, ["--negative-control"])):
                subprocess.run([sys.executable, "-B", str(SCRIPT), str(output), *options], check=True)
            good, bad = (p.read_text(encoding="utf-8") for p in (positive, negative))
            self.assertEqual(bad.count(FORMAL.WRONG), 1)
            self.assertEqual(bad.replace(FORMAL.WRONG, "// Positive removal contract."), good)

    def test_model_declares_the_inventory_without_custom_proof_escapes(self):
        model = (ROOT / FORMAL.MODEL).read_text(encoding="utf-8")
        self.assertEqual(re.findall(r"^proof fn (\w+)\(", model, re.MULTILINE), [
            "sum_replace", "replace_preserves", "empty_valid", "append_zero_preserves",
            "remove_preserves", "reserve_preserves", "release_preserves",
        ])
        self.assertNotRegex(model, r"\b(?:assume|admit)\s*\(|external_body|assume_specification")
        self.assertNotRegex(model, r"requires\s+false")
        self.assertIn("sum_replace(entries, i, None);", model)
        self.assertIn("None is absent, Some(0) live", model)

    def test_workflow_selects_model_and_requires_verifier_postcondition_failure(self):
        workflow = json.loads((ROOT / ".github/workflows/formal-grant-time.yml").read_text())
        for path in (FORMAL.MODEL.as_posix(), SCRIPT.relative_to(ROOT).as_posix(), "tests/ci/test_formal_byte_sum.py"):
            self.assertIn(path, workflow["on"]["pull_request"]["paths"])
        run = "\n".join(step.get("run", "") for step in workflow["jobs"]["rust"]["steps"])
        self.assertIn("python3 -B tests/ci/test_formal_byte_sum.py", run)
        self.assertIn('formal_byte_sum.py "$stage/sum-wrong.rs" --negative-control', run)
        self.assertIn("postcondition not satisfied' \"$stage/sum-negative.log\"", run)
        self.assertIn("Wrong byte-sum contract unexpectedly passed'; exit 1", run)
        self.assertIn("[1-9][0-9]* verified, 0 errors' \"$stage/sum-positive.log\"", run)


if __name__ == "__main__":
    unittest.main()
