import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/ci/formal_stream_bound.py"
SPEC = importlib.util.spec_from_file_location("formal_stream_bound", SCRIPT)
FORMAL = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(FORMAL)


class FormalStreamBoundTests(unittest.TestCase):
    def test_reviewed_source_and_windows_newlines(self):
        source = (ROOT / FORMAL.SOURCE).read_text(encoding="utf-8")
        output = FORMAL.render(source)
        self.assertIn("if !eligible || active >= 64", output)
        self.assertIn(FORMAL.SOURCE_SHA256, output)
        self.assertEqual(output, FORMAL.render(source.replace("\n", "\r\n")))

    def test_source_drift_requires_review_including_commit_and_release(self):
        source = (ROOT / FORMAL.SOURCE).read_text(encoding="utf-8")
        for old, new in (
            ("MAX_STREAMS_PER_CHANNEL: usize = 64", "MAX_STREAMS_PER_CHANNEL: usize = 65"),
            (">= MAX_STREAMS_PER_CHANNEL", "> MAX_STREAMS_PER_CHANNEL"),
            ("self.used_stream_ids.insert(prepared.stream_id);", ""),
            (".remove(&stream_id)", ".get(&stream_id)"),
        ):
            with self.subTest(old=old):
                self.assertIn(old, source)
                with self.assertRaisesRegex(ValueError, "review the model correspondence"):
                    FORMAL.render(source.replace(old, new, 1))

    def test_cli_positive_and_wrong_contract_differ_only_in_postcondition(self):
        with tempfile.TemporaryDirectory() as directory:
            positive, negative = (Path(directory) / name for name in ("stream.rs", "wrong.rs"))
            for output, options in ((positive, []), (negative, ["--negative-control"])):
                subprocess.run([sys.executable, "-B", str(SCRIPT), str(output), *options], check=True)
            good = positive.read_text(encoding="utf-8")
            bad = negative.read_text(encoding="utf-8")
            self.assertEqual(bad.replace("\n        next.0 == active,", "", 1), good)
            self.assertEqual(bad.count("next.0 == active,"), 1)

    def test_arithmetic_postconditions_keep_both_branches_in_verus_int(self):
        source = (ROOT / FORMAL.SOURCE).read_text(encoding="utf-8")
        result = FORMAL.render(source)
        self.assertIn("next.0 as int == (if eligible && active < 64 { (active as int) + 1 } else { active as int })", result)
        self.assertIn("next.0 as int == (if found { (active as int) - 1 } else { active as int })", result)

    def test_workflow_selects_source_generator_test_and_both_obligations(self):
        workflow = json.loads((ROOT / ".github/workflows/formal-grant-time.yml").read_text())
        paths = workflow["on"]["pull_request"]["paths"]
        for path in (FORMAL.SOURCE.as_posix(), SCRIPT.relative_to(ROOT).as_posix(), "tests/ci/test_formal_stream_bound.py"):
            self.assertIn(path, paths)
        run = "\n".join(step.get("run", "") for step in workflow["jobs"]["rust"]["steps"])
        self.assertIn("python3 -B tests/ci/test_formal_stream_bound.py", run)
        self.assertIn('formal_stream_bound.py "$stage/streams.rs"', run)
        self.assertIn('formal_stream_bound.py "$stage/streams-wrong.rs" --negative-control', run)
        self.assertIn("verification results:: 3 verified, 0 errors", run)
        self.assertIn('postcondition not satisfied\' "$stage/streams-negative.log"', run)


if __name__ == "__main__":
    unittest.main()
