"""Harness checks only; formal CI owns theorem execution."""
import importlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts/ci'))
flow = importlib.import_module("formal_grant_flow")
grant = importlib.import_module("formal_grant_time")

class GrantFlowTests(unittest.TestCase):
    def test_cli_keeps_positive_contracts_and_reuses_extraction(self):
        with tempfile.TemporaryDirectory() as tmp:
            a,b = (Path(tmp)/n for n in ('positive.rs','negative.rs'))
            for p,args in ((a,[]),(b,['--negative-control'])):
                subprocess.run([sys.executable,'-B',str(ROOT/'scripts/ci/formal_grant_flow.py'),str(p),*args],check=True)
            self.assertEqual(b.read_text().replace(flow.WRONG,'// Positive composition contract.'),a.read_text())
            self.assertTrue(a.read_text().startswith(grant.rust_harness((ROOT/grant.RUST_SOURCE).read_text())))
            self.assertNotRegex(a.read_text(),r'\b(?:assume|admit)\s*\(|external_body|requires\s+false')

    def test_every_reviewed_source_is_pinned(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            for name in flow.PINS:
                p=root/name
                p.parent.mkdir(parents=True,exist_ok=True)
                p.write_text((ROOT/name).read_text())
            self.assertEqual(flow.render(root),flow.render())
            for name in flow.PINS:
                p=root/name
                original=p.read_text()
                p.write_text(original+'\n')
                with self.assertRaisesRegex(ValueError,'source drift'):
                    flow.render(root)
                p.write_text(original)

    def test_ci_checks_model_separately_from_existing_registry_tests(self):
        w=json.loads((ROOT/'.github/workflows/formal-grant-flow.yml').read_text())
        for p in flow.PINS:
            self.assertIn(p,w['on']['pull_request']['paths'])
        runs='\n'.join(x.get('run','') for x in w['jobs']['model']['steps'])
        self.assertIn('4 verified, 0 errors',runs)
        self.assertIn('postcondition not satisfied',runs)
        self.assertIn('Wrong composition contract unexpectedly passed',runs)
        self.assertIn('sha256sum --check --strict',runs)
        native='\n'.join(x.get('run','') for x in w['jobs']['rust-regression']['steps'])
        for n in ('active_channel_owns_nonzero_credit_and_revocation_generations','revocation_is_terminal_and_retains_saturating_tombstone_and_replay_keys'):
            self.assertIn('channel_registry::tests::'+n,native)
        self.assertIn('--exact --list',native)
        self.assertIn('1 passed; 0 failed',native)
        self.assertIn('--locked --offline --jobs 2',native)

if __name__=='__main__':
    unittest.main()
