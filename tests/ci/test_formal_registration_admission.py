import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/ci/formal_registration_admission.py"
SPEC = importlib.util.spec_from_file_location("formal_registration_admission", SCRIPT)
FORMAL = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(FORMAL)


class FloorGuardTests(unittest.TestCase):
    def test_cli_preserves_all_positive_contracts(self):
        with tempfile.TemporaryDirectory() as directory:
            a, b = (Path(directory) / name for name in ("positive.rs", "negative.rs"))
            for output, args in ((a, []), (b, ["--negative-control"])):
                subprocess.run([sys.executable, "-B", str(SCRIPT), str(output), *args], check=True)
            self.assertEqual(b.read_text().replace(FORMAL.WRONG, "// Positive admission contract."), a.read_text())
            self.assertNotRegex(a.read_text(), r"\b(?:assume|admit)\s*\(|external_body|requires\s+false")

    def test_source_pin_and_line_endings(self):
        source = (ROOT / FORMAL.SOURCE).read_text()
        self.assertEqual(FORMAL.render(source), FORMAL.render(source.replace("\n", "\r\n")))
        with self.assertRaisesRegex(ValueError, "source drift"):
            FORMAL.render(source.replace("now >= b.deadline", "now > b.deadline", 1))

    def test_guard_keeps_retry_and_conflict_cases(self):
        output = FORMAL.render((ROOT / FORMAL.SOURCE).read_text())
        self.assertIn("!current || observation_failed || denied || terminated || closing || now >= deadline", output)
        self.assertIn("now >= deadline ==> rejected", output)

    def test_ci_separates_scalar_and_existing_real_go_regression(self):
        w = json.loads((ROOT / ".github/workflows/formal-registration-admission.yml").read_text())
        for path in (SCRIPT.relative_to(ROOT).as_posix(), FORMAL.SOURCE.as_posix(), "tests/ci/test_formal_registration_admission.py"):
            self.assertIn(path, w["on"]["pull_request"]["paths"])
        run = "\n".join(s.get("run", "") for s in w["jobs"]["predicate"]["steps"])
        self.assertIn("1 verified, 0 errors", run)
        self.assertIn("postcondition not satisfied", run)
        self.assertIn("Wrong contract unexpectedly passed", run)
        self.assertLess(run.index('tee "$stage/positive.log"'),run.index('>"$stage/negative.log"'))
        native = "\n".join(s.get("run", "") for s in w["jobs"]["go-regression"]["steps"])
        self.assertIn("^TestDevelopmentRegistration(ExpiryPreservesIndependentWork|RejectsStaleOwnerAndRollback)$", native)
        self.assertIn("./internal/session", native)
        self.assertIn("-tags connector_development", native)


if __name__ == "__main__":
    unittest.main()
