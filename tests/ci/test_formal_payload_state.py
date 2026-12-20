import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/ci/formal_payload_state.py"
SPEC = importlib.util.spec_from_file_location("formal_payload_state", SCRIPT)
FORMAL = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(FORMAL)


class ScalarContractTests(unittest.TestCase):
    def test_cli_preserves_all_positive_contracts(self):
        with tempfile.TemporaryDirectory() as directory:
            a, b = (Path(directory) / name for name in ("positive.rs", "negative.rs"))
            for output, args in ((a, []), (b, ["--negative-control"])):
                subprocess.run([sys.executable, "-B", str(SCRIPT), str(output), *args], check=True)
            self.assertEqual(b.read_text().replace(FORMAL.WRONG, "// Positive scalar contract."), a.read_text())
            self.assertNotRegex(a.read_text(), r"\b(?:assume|admit)\s*\(|external_body|requires\s+false")

    def test_source_pin_and_line_endings(self):
        source = (ROOT / FORMAL.SOURCE).read_text()
        self.assertEqual(FORMAL.render(source), FORMAL.render(source.replace("\n", "\r\n")))
        with self.assertRaisesRegex(ValueError, "source drift"):
            FORMAL.render(source + "\n")

    def test_ci_separates_scalar_and_existing_rust_regressions(self):
        w = json.loads((ROOT / ".github/workflows/formal-payload-state.yml").read_text())
        for path in (SCRIPT.relative_to(ROOT).as_posix(), FORMAL.SOURCE.as_posix(), "tests/ci/test_formal_payload_state.py"):
            self.assertIn(path, w["on"]["pull_request"]["paths"])
        run = "\n".join(s.get("run", "") for s in w["jobs"]["scalar"]["steps"])
        self.assertIn("1 verified, 0 errors", run)
        self.assertIn("postcondition not satisfied", run)
        self.assertIn("Wrong scalar contract unexpectedly passed", run)
        self.assertLess(run.index('tee "$stage/positive.log"'),run.index('>"$stage/negative.log"'))
        native = "\n".join(s.get("run", "") for s in w["jobs"]["rust-regression"]["steps"])
        self.assertIn('channel_streams::tests::pre_accept_payload_failure_is_scoped_to_only_that_stream', native)
        self.assertIn('channel_streams::tests::credited_permit_validation_rejects_a_legacy_live_entry', native)
        self.assertIn('channel_streams::tests::credited_prepare_is_atomic_with_replay_capacity_and_creates_an_open_gate', native)
        self.assertIn("--exact --list", native)
        self.assertIn("1 passed; 0 failed", native)
        self.assertIn("--locked --offline --jobs 2", native)


if __name__ == "__main__":
    unittest.main()
