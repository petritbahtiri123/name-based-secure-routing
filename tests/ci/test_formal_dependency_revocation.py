import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/ci/formal_dependency_revocation.py"
SPEC = importlib.util.spec_from_file_location("formal_dependency_revocation", SCRIPT)
FORMAL = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(FORMAL)


class FunctionalModelTests(unittest.TestCase):
    def test_cli_preserves_all_positive_contracts(self):
        with tempfile.TemporaryDirectory() as directory:
            a, b = (Path(directory) / name for name in ("positive.rs", "negative.rs"))
            for output, args in ((a, []), (b, ["--negative-control"])):
                subprocess.run([sys.executable, "-B", str(SCRIPT), str(output), *args], check=True)
            self.assertEqual(b.read_text().replace(FORMAL.WRONG, "// Positive dependency contract."), a.read_text())
            self.assertNotRegex(a.read_text(), r"\b(?:assume|admit)\s*\(|external_body|requires\s+false")

    def test_source_pin_and_line_endings(self):
        source = (ROOT / FORMAL.SOURCE).read_text()
        self.assertEqual(FORMAL.render(source), FORMAL.render(source.replace("\n", "\r\n")))
        with self.assertRaisesRegex(ValueError, "source drift"):
            FORMAL.render(source + "\n")

    def test_ci_separates_model_and_existing_runtime_fixtures(self):
        w = json.loads((ROOT / ".github/workflows/formal-dependency-revocation.yml").read_text())
        for path in (SCRIPT.relative_to(ROOT).as_posix(), FORMAL.SOURCE.as_posix(), "tests/ci/test_formal_dependency_revocation.py"):
            self.assertIn(path, w["on"]["pull_request"]["paths"])
        run = "\n".join(s.get("run", "") for s in w["jobs"]["model"]["steps"])
        self.assertIn("2 verified, 0 errors", run)
        self.assertIn("postcondition not satisfied", run)
        self.assertIn("Wrong functional contract unexpectedly passed", run)
        self.assertLess(run.index('tee "$stage/positive.log"'),run.index('>"$stage/negative.log"'))
        native = "\n".join(s.get("run", "") for s in w["jobs"]["python-regression"]["steps"])
        self.assertIn("test_cached_accept_cannot_issue_attestations_after_revocation", native)
        self.assertIn("test_source_and_destination_authorize_independently", native)


if __name__ == "__main__":
    unittest.main()
