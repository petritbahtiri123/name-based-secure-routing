"""Check historical accounting and native source reconstruction offline."""
import csv
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from materialize import HERE, checked, materialize, restore_endings


def below_target(count, slow):
    if type(count) is not int or type(slow) is not int or not 0 <= slow <= count or not count:
        raise ValueError("Invalid counts")
    return count - slow >= (99 * count + 99) // 100


class Check28K(unittest.TestCase):
    def test_population_boundary(self):
        self.assertTrue(below_target(560000, 5600))
        self.assertFalse(below_target(560000, 5601))
        self.assertFalse(below_target(559999, 5600))
        with self.assertRaises(ValueError):
            below_target(560000, -1)

    def test_evidence(self):
        base = HERE / "evidence"
        record = json.loads(checked((base / "results.json").read_bytes(),
                                    "ee0fbac1e9f5663b3699d558498385f90f114e827d6036dccb129efde1ef6778"))
        self.assertEqual([r["trial"] for r in record["trials"]], [239, 240, 241])
        self.assertEqual(len({r["controller_sha256"] for r in record["trials"]}), 3)
        for r in record["trials"]:
            path = base / f"{r['trial']}.csv"
            text = checked(path.read_bytes(), r["bins_sha256"]).decode("ascii")
            rows = list(csv.DictReader(text.splitlines()))
            self.assertEqual(len(rows), 2000)
            for i, row in enumerate(rows, 1):
                self.assertEqual((int(row["tick"]), int(row["completed"])), (i, 280))
                self.assertTrue(0 <= int(row["at_least_400us"]) <= 280)
            count = sum(int(row["completed"]) for row in rows)
            slow = sum(int(row["at_least_400us"]) for row in rows)
            self.assertEqual(r["at_least_400us"], slow)
            self.assertTrue(below_target(count, slow))
            self.assertEqual(r["counts"], dict(offered=count, reserved=count, issued=count,
                                               completed=count, missed=0, errors=0, timeouts=0))
            self.assertIs(r["paired_validation"], True)
            self.assertEqual(r["cleanup"], "BOTH_VERIFIED")
            self.assertEqual(r["paired_clock_samples"], 128)
            for cycle in r["cycles"].values():
                self.assertEqual(cycle["cycles"], cycle["one_update"])
                self.assertEqual(cycle["throttles"], 0)

    def test_offline_roles(self):
        with TemporaryDirectory() as temp:
            for role in ("source", "destination"):
                out = Path(temp) / role
                materialize(role, out)
                self.assertEqual(len(json.loads((out / "input-b.json").read_bytes())), 206)
                review = HERE / "rust-review" / role
                expected = {
                    p.relative_to(out / "b") for p in (out / "b").rglob("*")
                    if p.is_file() and (p.suffix == ".rs" or p.name in ("LICENSE-APACHE", "LICENSE-MIT"))
                }
                self.assertEqual(sum(p.suffix == ".rs" for p in expected), 184)
                self.assertEqual({p.relative_to(review) for p in review.rglob("*") if p.is_file()}, expected)
                for rel in expected:
                    self.assertFalse((review / rel).is_symlink())
                    self.assertEqual((review / rel).read_bytes(), (out / "b" / rel).read_bytes(), rel)
                with self.assertRaises(ValueError):
                    materialize(role, out)

    def test_reject_drift(self):
        with self.assertRaises(ValueError):
            checked(b"modified", "0" * 64)
        with self.assertRaises(ValueError):
            restore_endings(b"line\n", [2])


if __name__ == "__main__":
    unittest.main()
