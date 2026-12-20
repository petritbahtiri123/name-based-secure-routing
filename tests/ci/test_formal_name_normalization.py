import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/ci/formal_name_normalization.py"
SPEC = importlib.util.spec_from_file_location("formal_name_normalization", SCRIPT)
FORMAL = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(FORMAL)


class NameNormalizationTests(unittest.TestCase):
    def test_source_pin_and_single_control_marker(self):
        source = (ROOT / FORMAL.SOURCE).read_text()
        model = (ROOT / FORMAL.MODEL).read_text()
        self.assertEqual(FORMAL.render(source, model), FORMAL.render(source.replace("\n", "\r\n"), model))
        with self.assertRaisesRegex(ValueError, "changed"):
            FORMAL.render(source.replace("strings.ToLower(ascii)", "strings.ToUpper(ascii)", 1), model)
        for wrong in (model.replace(FORMAL.MARKER, ""), model + FORMAL.MARKER):
            with self.assertRaisesRegex(ValueError, "one negative-contract"):
                FORMAL.render(source, wrong)

    def test_cli_changes_only_false_identity_postcondition(self):
        with tempfile.TemporaryDirectory() as directory:
            a, b = (Path(directory) / name for name in ("positive.rs", "negative.rs"))
            for output, args in ((a, []), (b, ["--negative-control"])):
                subprocess.run([sys.executable, "-B", str(SCRIPT), str(output), *args], check=True)
            self.assertEqual(b.read_text().replace(FORMAL.WRONG, "// Positive normalization contract."), a.read_text())

    def test_model_inventory_and_no_custom_proof_escapes(self):
        model = (ROOT / FORMAL.MODEL).read_text()
        self.assertEqual(re.findall(r"^pub proof fn (\w+)\(", model, re.MULTILINE), [
            "lower_byte_properties", "lower_sequence_idempotent", "normalized_suffix_stable", "normalization_idempotent"])
        self.assertNotRegex(model, r"\b(?:assume|admit)\s*\(|external_body|assume_specification|requires\s+false")
        self.assertIn("pub open spec fn lower_byte", model)
        self.assertIn("not a DNS/IDNA validator", model)

    def test_separate_workflow_selects_and_checks_both_outcomes(self):
        w = json.loads((ROOT / ".github/workflows/formal-name-normalization.yml").read_text())
        for path in (FORMAL.MODEL.as_posix(), SCRIPT.relative_to(ROOT).as_posix(), FORMAL.SOURCE.as_posix(), "tests/ci/test_formal_name_normalization.py"):
            self.assertIn(path, w["on"]["pull_request"]["paths"])
        run = "\n".join(s.get("run", "") for s in w["jobs"]["model"]["steps"])
        self.assertIn("4 verified, 0 errors", run)
        self.assertIn("postcondition not satisfied", run)
        self.assertIn("Wrong name-normalization contract unexpectedly passed", run)
        self.assertLess(run.index('tee "$stage/positive.log"'),run.index('>"$stage/negative.log"'))
        native = "\n".join(step.get("run", "") for step in w["jobs"]["go-regression"]["steps"])
        self.assertIn("^TestCanonicalizePresentationNameUsesFrozenRules$", native)
        self.assertIn("./internal/resolution", native)
        test_source = (ROOT / "client/nbsr-go-client/internal/resolution/canonical_test.go").read_text()
        self.assertIn("CanonicalizePresentationName(string(got))", test_source)
        self.assertIn("again != got", test_source)


if __name__ == "__main__":
    unittest.main()
