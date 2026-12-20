import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/ci/formal_cleanup_result.py"
SPEC = importlib.util.spec_from_file_location("formal_cleanup_result", SCRIPT)
FORMAL = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(FORMAL)


class CleanupResultTests(unittest.TestCase):
    def test_source_pin_and_single_control_marker(self):
        source = (ROOT / FORMAL.SOURCE).read_text()
        model = (ROOT / FORMAL.MODEL).read_text()
        self.assertEqual(FORMAL.render(source, model), FORMAL.render(source.replace("\n", "\r\n"), model))
        with self.assertRaisesRegex(ValueError, "changed"):
            FORMAL.render(source.replace("if current.is_some()", "if current.is_none()", 1), model)
        for wrong in (model.replace(FORMAL.MARKER, ""), model + FORMAL.MARKER):
            with self.assertRaisesRegex(ValueError, "one negative-contract"):
                FORMAL.render(source, wrong)

    def test_cli_changes_only_false_overwrite_postcondition(self):
        with tempfile.TemporaryDirectory() as directory:
            a, b = (Path(directory) / name for name in ("positive.rs", "negative.rs"))
            for output, args in ((a, []), (b, ["--negative-control"])):
                subprocess.run([sys.executable, "-B", str(SCRIPT), str(output), *args], check=True)
            self.assertEqual(b.read_text().replace(FORMAL.WRONG, "// Positive first-result contract."), a.read_text())

    def test_model_inventory_and_no_custom_proof_escapes(self):
        model = (ROOT / FORMAL.MODEL).read_text()
        self.assertEqual(re.findall(r"^pub proof fn (\w+)<T>\(", model, re.MULTILINE), [
            "first_completion_records", "existing_completion_preserved", "repeated_completion_is_idempotent"])
        self.assertNotRegex(model, r"\b(?:assume|admit)\s*\(|external_body|assume_specification|requires\s+false")
        self.assertIn("pub open spec fn first_result<T>", model)
        self.assertIn("opaque completion outcome", model)

    def test_separate_workflow_selects_and_checks_both_outcomes(self):
        w = json.loads((ROOT / ".github/workflows/formal-cleanup-result.yml").read_text())
        for path in (FORMAL.MODEL.as_posix(), SCRIPT.relative_to(ROOT).as_posix(), FORMAL.SOURCE.as_posix(), "tests/ci/test_formal_cleanup_result.py"):
            self.assertIn(path, w["on"]["pull_request"]["paths"])
        run = "\n".join(s.get("run", "") for s in w["jobs"]["cleanup"]["steps"])
        self.assertIn("3 verified, 0 errors", run)
        self.assertIn("postcondition not satisfied", run)
        self.assertIn("Wrong cleanup-result contract unexpectedly passed", run)
        self.assertLess(run.index('tee "$stage/positive.log"'),run.index('>"$stage/negative.log"'))


if __name__ == "__main__":
    unittest.main()
