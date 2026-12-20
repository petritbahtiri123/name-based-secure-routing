import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/ci/formal_channel_capacity.py"
SPEC = importlib.util.spec_from_file_location("formal_channel_capacity", SCRIPT)
FORMAL = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(FORMAL)


class ChannelCapacityTests(unittest.TestCase):
    def test_cli_preserves_body_and_preconditions_in_false_contract(self):
        with tempfile.TemporaryDirectory() as directory:
            a, b = (Path(directory) / name for name in ("positive.rs", "negative.rs"))
            for path, options in ((a, []), (b, ["--negative-control"])):
                subprocess.run([sys.executable, "-B", str(SCRIPT), str(path), *options], check=True)
            self.assertEqual(b.read_text().replace(FORMAL.WRONG, "// Positive capacity contract."), a.read_text())
            self.assertEqual(a.read_text().count("<= u64::MAX as int"), 2)
            self.assertNotRegex(a.read_text(), r"\b(?:assume|admit)\s*\(|external_body|requires\s+false")

    def test_source_drift_and_line_endings(self):
        source = (ROOT / FORMAL.SOURCE).read_text()
        self.assertEqual(FORMAL.render(source), FORMAL.render(source.replace("\n", "\r\n")))
        with self.assertRaisesRegex(ValueError, "source drift"):
            FORMAL.render(source.replace("self.pending.len() + self.active.len() >=", "self.pending.len() + self.active.len() >", 1))

    def test_both_real_guard_sides_are_extracted(self):
        rendered = FORMAL.render((ROOT / FORMAL.SOURCE).read_text())
        self.assertIn("pending + active >= session_cap || service_pending + service_active >= service_cap", rendered)
        self.assertIn("service_pending.checked_add(1)", rendered)

    def test_independent_ci_requires_positive_then_postcondition_failure(self):
        w = json.loads((ROOT / ".github/workflows/formal-channel-capacity.yml").read_text())
        for path in (SCRIPT.relative_to(ROOT).as_posix(), FORMAL.SOURCE.as_posix(), "tests/ci/test_formal_channel_capacity.py"):
            self.assertIn(path, w["on"]["pull_request"]["paths"])
        run = "\n".join(s.get("run", "") for s in w["jobs"]["capacity"]["steps"])
        self.assertIn("1 verified, 0 errors", run)
        self.assertIn("postcondition not satisfied", run)
        self.assertIn("Wrong channel-capacity contract unexpectedly passed", run)
        self.assertLess(run.index('tee "$stage/positive.log"'), run.index('>"$stage/negative.log"'))
        self.assertEqual(w["permissions"], {"contents": "read"})


if __name__ == "__main__":
    unittest.main()
