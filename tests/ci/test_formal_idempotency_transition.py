import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/ci/formal_idempotency_transition.py"
SPEC = importlib.util.spec_from_file_location("formal_idempotency_transition", SCRIPT)
FORMAL = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(FORMAL)

class ModelHarnessTests(unittest.TestCase):
    def test_cli_keeps_positive_contracts_and_body(self):
        with tempfile.TemporaryDirectory() as directory:
            a,b=(Path(directory)/n for n in ("positive.rs","negative.rs"))
            for output,args in ((a,[]),(b,["--negative-control"])):
                subprocess.run([sys.executable,"-B",str(SCRIPT),str(output),*args],check=True)
            self.assertEqual(b.read_text().replace(FORMAL.WRONG,"// Positive model contract."),a.read_text())
            self.assertNotRegex(a.read_text(),r"\b(?:assume|admit)\s*\(|external_body|requires\s+false")
    def test_source_pin_and_marker_fail_closed(self):
        s=(ROOT/FORMAL.SOURCE).read_text()
        m=(ROOT/FORMAL.MODEL).read_text()
        self.assertEqual(FORMAL.render(s,m),FORMAL.render(s.replace("\n","\r\n"),m))
        with self.assertRaisesRegex(ValueError,"source drift"):
            FORMAL.render(s+"\n",m)
        with self.assertRaisesRegex(ValueError,"insertion point"):
            FORMAL.render(s,m.replace(FORMAL.MARKER,""))
    def test_ci_selection_and_controls(self):
        w=json.loads((ROOT/".github/workflows/formal-idempotency-transition.yml").read_text())
        for p in (SCRIPT.relative_to(ROOT).as_posix(),FORMAL.MODEL.as_posix(),FORMAL.SOURCE.as_posix(),"tests/ci/test_formal_idempotency_transition.py"):
            self.assertIn(p,w["on"]["pull_request"]["paths"])
        run="\n".join(s.get("run","") for s in w["jobs"]["model"]["steps"])
        self.assertIn("4 verified, 0 errors",run)
        self.assertIn("postcondition not satisfied",run)
        self.assertIn("Wrong model contract unexpectedly passed",run)
        self.assertLess(run.index('tee "$stage/positive.log"'),run.index('>"$stage/negative.log"'))
        self.assertIn("go-regression",w["jobs"])
        native="\n".join(s.get("run","") for s in w["jobs"]["go-regression"]["steps"])
        self.assertIn("^TestFileIdempotencyStore(ReplaysExactTerminalBytesAndRejectsConflict|PersistsTerminalAndPendingFenceAcrossRestart)$",native)
        self.assertIn("./internal/authority",native)

if __name__ == "__main__":
    unittest.main()
