import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/ci/formal_functional_slices.py"
SPEC = importlib.util.spec_from_file_location("formal_functional_slices", SCRIPT)
FORMAL = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(FORMAL)


class FunctionalSlicesTests(unittest.TestCase):
    def test_all_cli_slices_change_only_negative_postcondition(self):
        with tempfile.TemporaryDirectory() as directory:
            for kind, (_, _, _, _, _, wrong) in FORMAL.SLICES.items():
                with self.subTest(kind=kind):
                    a, b = (Path(directory) / n for n in ("positive.rs", "negative.rs"))
                    for output, args in ((a, []), (b, ["--negative-control"])):
                        subprocess.run([sys.executable, "-B", str(SCRIPT), kind, str(output), *args], check=True)
                    self.assertEqual(b.read_text().replace(wrong + ",", "// Positive contract."), a.read_text())
                    self.assertNotRegex(a.read_text(), r"\b(?:assume|admit)\s*\(|external_body|requires\s+false")

    def test_source_pins_reject_drift_and_accept_crlf(self):
        for kind, (path, *_rest) in FORMAL.SLICES.items():
            with self.subTest(kind=kind):
                source = (ROOT / path).read_text()
                self.assertEqual(FORMAL.render(kind, source), FORMAL.render(kind, source.replace("\n", "\r\n")))
                with self.assertRaisesRegex(ValueError, "source drift"):
                    FORMAL.render(kind, source + "// changed")

    def test_workflow_is_separate_and_requires_expected_failures(self):
        workflow = json.loads((ROOT / ".github/workflows/formal-functional-slices.yml").read_text())
        job = workflow["jobs"]["scalar"]
        self.assertFalse(job["strategy"]["fail-fast"])
        self.assertEqual(job["strategy"]["matrix"]["slice"], list(FORMAL.SLICES))
        self.assertEqual(workflow["permissions"], {"contents": "read"})
        paths = workflow["on"]["pull_request"]["paths"]
        self.assertIn(SCRIPT.relative_to(ROOT).as_posix(), paths)
        for path in FORMAL.PINS:
            self.assertIn(path, paths)
        runs = "\n".join(step.get("run", "") for step in job["steps"])
        self.assertIn("1 verified, 0 errors", runs)
        self.assertIn("postcondition not satisfied", runs)
        self.assertIn("Wrong scalar contract unexpectedly passed", runs)
        self.assertIn("test_formal_functional_slices.py", runs)


if __name__ == "__main__":
    unittest.main()
