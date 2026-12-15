"""Offline checks for export integrity, independent of lab credentials."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import snapshot


class ExportTests(unittest.TestCase):
    def test_reject_non_relative_paths(self):
        for name in ("../escape", "/absolute", "x\\y", "C:/escape", "x//y", "x/./y"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                snapshot.safe(name)

    def test_tampered_source_rejected_before_export(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            (root / "files").mkdir()
            (root / "files/source.py").write_bytes(b"pass\n")
            meta = dict(base_commit=snapshot.BASE, restore_whitespace={},
                        files={"source.py": ["0" * 64, "files/source.py"]})
            (root / "snapshot.json").write_text(json.dumps(meta), encoding="utf8")
            with patch.object(snapshot, "ROOT", root), patch.object(snapshot, "inherited", return_value=[]):
                with self.assertRaisesRegex(ValueError, "digest mismatch"):
                    snapshot.verified()

    def test_existing_destination_preserved(self):
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "entry"
            target.write_bytes(b"keep")
            with patch.object(snapshot, "verified", return_value={"entry": b"replace"}):
                with patch("sys.argv", ["snapshot.py", "--export", temp]):
                    with self.assertRaises(FileExistsError):
                        snapshot.main()
            self.assertEqual(target.read_bytes(), b"keep")


if __name__ == "__main__":
    unittest.main()
