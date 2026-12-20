import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/ci/formal_cbor_header.py"
SPEC = importlib.util.spec_from_file_location("formal_cbor_header", SCRIPT)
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
        w=json.loads((ROOT/".github/workflows/formal-cbor-header.yml").read_text())
        for p in (SCRIPT.relative_to(ROOT).as_posix(),FORMAL.MODEL.as_posix(),FORMAL.SOURCE.as_posix(),"tests/ci/test_formal_cbor_header.py"):
            self.assertIn(p,w["on"]["pull_request"]["paths"])
        run="\n".join(s.get("run","") for s in w["jobs"]["model"]["steps"])
        self.assertIn("3 verified, 0 errors",run)
        self.assertIn("postcondition not satisfied",run)
        self.assertIn("Wrong model contract unexpectedly passed",run)
        self.assertLess(run.index('tee "$stage/positive.log"'),run.index('>"$stage/negative.log"'))
        self.assertIn("python-regression",w["jobs"])
        native="\n".join(s.get("run","") for s in w["jobs"]["python-regression"]["steps"])
        self.assertIn("-m pytest -q -p no:cacheprovider tests/protocol/test_cbor.py",native)
    def test_exact_source_header_for_all_modeled_arguments(self):
        # Execute only the unchanged pure source helper, not a replacement codec.
        # Out-of-domain error paths and the cbor2 integration are not executed.
        import ast
        source=(ROOT/FORMAL.SOURCE).read_text()
        FORMAL.render(source,(ROOT/FORMAL.MODEL).read_text())
        tree=ast.parse(source)
        helper=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=="_encode_head")
        ns={}
        exec(compile(ast.Module(body=[helper],type_ignores=[]),str(FORMAL.SOURCE),"exec"),ns)
        encode=ns["_encode_head"]
        for major in range(6):
            for a in range(65536):
                wire=encode(major,a)
                self.assertEqual(wire[0] >> 5,major)
                additional=wire[0]&31
                decoded=additional if additional<24 else int.from_bytes(wire[1:],"big")
                self.assertEqual(decoded,a)
                self.assertEqual(len(wire),1 if a<24 else 2 if a<=255 else 3)
                self.assertEqual(additional,a if a<24 else 24 if a<=255 else 25)

if __name__ == "__main__":
    unittest.main()
