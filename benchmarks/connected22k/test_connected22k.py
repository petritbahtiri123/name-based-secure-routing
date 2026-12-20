"""Offline checks. No network, live authority, or benchmark processes."""
import csv
import hashlib
import json
from pathlib import Path
import statistics
import tempfile
import unittest
from unittest.mock import patch

from materialize import BASES, HERE, checked, materialize


def below_threshold(completed, slow):
    return completed > 0 and 0 <= slow <= completed and (completed - slow) * 100 >= 99 * completed


class Connected22K(unittest.TestCase):
    def test_rebuild(self):
        with tempfile.TemporaryDirectory() as tmp:
            for role in ("source", "destination"):
                output = Path(tmp) / role
                materialize(role, output)
                rows = json.loads((output / "input-b.json").read_bytes())
                self.assertEqual(len(rows), 206)
                for name, sha in rows:
                    checked((output / "b" / name).read_bytes(), sha, name)
                with self.assertRaises(FileExistsError):
                    materialize(role, output)
        with self.assertRaises(ValueError):
            checked(b"modified", hashlib.sha256(b"original").hexdigest(), "source")

    def test_historical_input_is_independent_and_still_checked(self):
        original_read = Path.read_bytes
        active = BASES["transport"] / "src/channel_streams.rs"
        frozen = HERE / "inputs/channel_streams.rs"
        with tempfile.TemporaryDirectory() as tmp:
            def reject_active(path):
                if path == active:
                    raise AssertionError("historical rebuild read active source")
                return original_read(path)
            with patch.object(Path, "read_bytes", reject_active):
                materialize("source", Path(tmp) / "independent")

            def altered_snapshot(path):
                data = original_read(path)
                return data + b"\n" if path == frozen else data
            output = Path(tmp) / "changed"
            with patch.object(Path, "read_bytes", altered_snapshot):
                with self.assertRaisesRegex(ValueError, "Unexpected content"):
                    materialize("source", output)
            self.assertFalse((output / "input-b.json").exists())

    def test_reject_different_profile(self):
        profile = {"client": "192.0.2.8", "server": "192.0.2.9", "test_port": 1234}
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "source"
            with self.assertRaisesRegex(ValueError, "Unexpected content"):
                materialize("source", output, profile)
            self.assertFalse((output / "input-b.json").exists())

    def test_threshold(self):
        self.assertTrue(below_threshold(440000, 4400))
        self.assertFalse(below_threshold(440000, 4401))
        self.assertFalse(below_threshold(439999, 4400))
        self.assertFalse(below_threshold(0, 0))

    def test_results(self):
        records = HERE / "evidence"
        rebuild = json.loads((records / "rebuild.json").read_bytes())
        inventory = checked((HERE / "inventory.json").read_bytes(),
                            rebuild["inventory_sha256"], "inventory")
        self.assertEqual(rebuild["base"], json.loads(inventory)["base"])
        for role in ("source", "destination"):
            for stage in ("test", "build"):
                step = rebuild["roles"][role][stage]
                self.assertTrue(step["complete"] and step["stopped"])
                self.assertIsNone(step["error"])
        seen = set()
        for n in range(193, 199):
            with self.subTest(trial=n):
                r = json.loads((records / f"{n}.json").read_bytes())
                self.assertEqual((r["attempt"], r["rate"], r["streams"]), (n, 22000, 12))
                for role in ("source", "destination"):
                    self.assertEqual(r[f"{role}_sha"], rebuild["roles"][role]["build"]["sha256"])
                self.assertNotIn(r["index"], seen)
                seen.add(r["index"])
                if n == 193:
                    baseline = r
                for key in ("source_sha", "destination_sha", "manifest_sha256"):
                    self.assertEqual(r[key], baseline[key])
                path = records / f"{n}.csv"
                checked(path.read_bytes(), r["csv_sha256"], path)
                with path.open(encoding="ascii", newline="") as f:
                    rows = list(csv.DictReader(f))
                self.assertEqual([int(x["tick"]) for x in rows], list(range(1, 2001)))
                self.assertTrue(all(0 <= int(x["at_least_400us"]) <= int(x["completed"]) for x in rows))
                total = sum(int(x["completed"]) for x in rows)
                slow = sum(int(x["at_least_400us"]) for x in rows)
                self.assertEqual((total, slow), (r["completed"], r["slow"]))
                self.assertEqual(r["slow_counters"], [slow] * 5)
                self.assertEqual(r["counts"], dict(offered=440000, reserved=440000, issued=440000,
                                                   completed=440000, missed=0, errors=0, timeouts=0))
                self.assertEqual(total, r["counts"]["completed"])
                self.assertEqual(r["status"], "PASS")
                self.assertTrue(r["paired_validation"])
                self.assertEqual(r["cleanup"], "BOTH_VERIFIED")
                samples = r["sampled_p99_by_second_ns"]
                self.assertEqual(len(samples), 20)
                self.assertEqual(statistics.median(samples[i - 1] for i in r["steady_seconds"]),
                                 r["sampled_p99_ns"])
                below = below_threshold(total, slow)
                self.assertEqual(r["whole_p99_below_400us"], below)
                self.assertEqual(r["goal"], below)


if __name__ == "__main__":
    unittest.main()
