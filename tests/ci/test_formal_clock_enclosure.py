import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/ci/formal_clock_enclosure.py"
SPEC = importlib.util.spec_from_file_location("formal_clock_enclosure", SCRIPT)
FORMAL = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(FORMAL)


class ClockEnclosureTests(unittest.TestCase):
    def test_source_pin_and_single_control_marker(self):
        source = (ROOT / FORMAL.SOURCE).read_text()
        model = (ROOT / FORMAL.MODEL).read_text()
        self.assertEqual(FORMAL.render(source, model), FORMAL.render(source.replace("\n", "\r\n"), model))
        with self.assertRaisesRegex(ValueError, "changed"):
            FORMAL.render(source.replace("RATE_SCALE - max_drift_ppb", "RATE_SCALE", 1), model)
        for wrong in (model.replace(FORMAL.MARKER, ""), model + FORMAL.MARKER):
            with self.assertRaisesRegex(ValueError, "one negative-contract"):
                FORMAL.render(source, wrong)

    def test_cli_changes_only_false_rounding_postcondition(self):
        with tempfile.TemporaryDirectory() as directory:
            a, b = (Path(directory) / name for name in ("positive.rs", "negative.rs"))
            for output, args in ((a, []), (b, ["--negative-control"])):
                subprocess.run([sys.executable, "-B", str(SCRIPT), str(output), *args], check=True)
            self.assertEqual(b.read_text().replace(FORMAL.WRONG, "// Positive enclosure contract."), a.read_text())

    def test_model_inventory_and_no_custom_proof_escapes(self):
        model = (ROOT / FORMAL.MODEL).read_text()
        self.assertEqual(re.findall(r"^pub proof fn (\w+)\(", model, re.MULTILINE), [
            "ceil_bounds", "scaled_error_bound", "observation_encloses", "numerator_fits",
            "rounding_outward", "accepted_window_bounds"])
        self.assertNotRegex(model, r"\b(?:assume|admit)\s*\(|external_body|assume_specification|requires\s+false")
        self.assertIn("pub open spec fn ceil_div", model)
        self.assertIn("supplied physical-clock premises", model)

    def test_separate_workflow_selects_and_checks_both_outcomes(self):
        w = json.loads((ROOT / ".github/workflows/formal-clock-enclosure.yml").read_text())
        for path in (FORMAL.MODEL.as_posix(), SCRIPT.relative_to(ROOT).as_posix(), FORMAL.SOURCE.as_posix(), "tests/ci/test_formal_clock_enclosure.py"):
            self.assertIn(path, w["on"]["pull_request"]["paths"])
        run = "\n".join(s.get("run", "") for s in w["jobs"]["clock"]["steps"])
        self.assertIn("9 verified, 0 errors", run)
        self.assertIn("postcondition not satisfied", run)
        self.assertIn("Wrong clock contract unexpectedly passed", run)
        self.assertLess(run.index('tee "$stage/positive.log"'),run.index('>"$stage/negative.log"'))


if __name__ == "__main__":
    unittest.main()
