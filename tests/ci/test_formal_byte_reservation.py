import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/ci/formal_byte_reservation.py"
SPEC = importlib.util.spec_from_file_location("formal_byte_reservation", SCRIPT)
FORMAL = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(FORMAL)


class FormalByteReservationTests(unittest.TestCase):
    def test_extracts_checked_add_caps_and_preserves_integer_contract_types(self):
        source = (ROOT / FORMAL.SOURCE).read_text(encoding="utf-8")
        output = FORMAL.render(source)
        self.assertIn("match stream.checked_add(bytes)", output)
        self.assertIn("match channel.checked_add(bytes)", output)
        self.assertIn("stream_buffered > 1_048_576 || channel_buffered > 8_388_608", output)
        self.assertIn("outcome.1 as int == (stream as int) + (bytes as int)", output)
        self.assertIn("outcome.2 as int == (channel as int) + (bytes as int)", output)
        self.assertIn("!outcome.0 ==> outcome.1 == stream && outcome.2 == channel", output)
        self.assertEqual(output, FORMAL.render(source.replace("\n", "\r\n")))

    def test_arithmetic_guard_and_write_drift_are_rejected(self):
        source = (ROOT / FORMAL.SOURCE).read_text(encoding="utf-8")
        for old, new in (
            (".checked_add(bytes)", ".checked_sub(bytes)"),
            ("MAX_BUFFERED_PER_STREAM: usize = 1_048_576", "MAX_BUFFERED_PER_STREAM: usize = 1_048_577"),
            ("stream_buffered > MAX_BUFFERED_PER_STREAM", "stream_buffered >= MAX_BUFFERED_PER_STREAM"),
            ("entry.buffered = stream_buffered;", "entry.buffered = bytes;"),
        ):
            with self.subTest(old=old):
                self.assertIn(old, source)
                with self.assertRaisesRegex(ValueError, "review reservation correspondence"):
                    FORMAL.render(source.replace(old, new, 1))

    def test_cli_negative_changes_only_the_intentionally_false_postcondition(self):
        with tempfile.TemporaryDirectory() as directory:
            positive, negative = (Path(directory) / name for name in ("bytes.rs", "wrong.rs"))
            for output, options in ((positive, []), (negative, ["--negative-control"])):
                subprocess.run([sys.executable, "-B", str(SCRIPT), str(output), *options], check=True)
            good = positive.read_text(encoding="utf-8")
            bad = negative.read_text(encoding="utf-8")
            wrong = "\n        outcome.0 ==> outcome.1 == stream,"
            self.assertEqual(bad.count(wrong), 1)
            self.assertEqual(bad.replace(wrong, "", 1), good)

    def test_workflow_selects_both_inputs_and_requires_postcondition_failure(self):
        workflow = json.loads((ROOT / ".github/workflows/formal-grant-time.yml").read_text())
        paths = workflow["on"]["pull_request"]["paths"]
        for path in (SCRIPT.relative_to(ROOT).as_posix(), "tests/ci/test_formal_byte_reservation.py", FORMAL.SOURCE.as_posix()):
            self.assertIn(path, paths)
        run = "\n".join(step.get("run", "") for step in workflow["jobs"]["rust"]["steps"])
        self.assertIn("python3 -B tests/ci/test_formal_byte_reservation.py", run)
        self.assertIn('formal_byte_reservation.py "$stage/bytes.rs"', run)
        self.assertIn('formal_byte_reservation.py "$stage/bytes-wrong.rs" --negative-control', run)
        self.assertIn("verification results:: 1 verified, 0 errors' \"$stage/bytes-positive.log\"", run)
        self.assertIn("postcondition not satisfied' \"$stage/bytes-negative.log\"", run)
        self.assertIn("Wrong byte-reservation contract unexpectedly passed'; exit 1", run)


if __name__ == "__main__":
    unittest.main()
