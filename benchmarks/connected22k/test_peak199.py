import json
import unittest
import tempfile
import statistics
from collections import Counter
from materialize import materialize, PEAK_OUTPUTS
from pathlib import Path

from peak199 import decode_peaks

HERE = Path(__file__).resolve().parent


def row(tick, peak, count=1, missing=0):
    return dict(tick=tick, peak_us=peak, count=count, missing=missing)


class PeakTests(unittest.TestCase):
    def test_trace_is_opt_in_server_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "destination"
            with self.assertRaises(ValueError):
                materialize("source", output, trace_peaks=True)
            materialize("destination", output, trace_peaks=True)
            inventory = dict(json.loads((output / "input-b.json").read_bytes()))
            self.assertEqual(len(inventory), 206)
            for name, digest in PEAK_OUTPUTS.items():
                self.assertEqual(inventory[name], digest)

    def test_rust_vectors(self):
        intervals = [row(1, 0, 1, 1), row(2, 0, 0), row(3, 252), row(4, 100),
                     row(5, 400), row(6, 400), row(7, 380, 2, 1)]
        parts = decode_peaks("NBSR_PEAK199 ____egAA_AA_Gx", intervals)
        self.assertEqual([p and p["dominant"] for p in parts],
                         [None, None, "receive_to_wake", "wake_to_read",
                          "write_to_send", "receive_to_wake", "incomplete"])
        self.assertEqual(decode_peaks("NBSR_PEAK199 VV", [row(1, 120)])[0]["dominant"],
                         "ambiguous")

    def test_reject_inconsistent_trace(self):
        for text in ["", "NBSR_PEAK199 A", "NBSR_PEAK199 __", "NBSR_PEAK199 _B",
                     "NBSR_PEAK199 A?", "NBSR_PEAK199 AAAA"]:
            with self.assertRaises(ValueError):
                decode_peaks(text, [row(1, 120)])
        for intervals in ([row(2, 1)], [row(1, 0, 0)], [row(1, 1, 1, 1)]):
            with self.assertRaises(ValueError):
                decode_peaks("NBSR_PEAK199 AA", intervals)

    def test_live_series(self):
        import csv
        from hashlib import sha256

        evidence = HERE / "evidence"
        build = json.loads((evidence / "peak-build199.json").read_bytes())
        baseline = json.loads((evidence / "198.json").read_bytes())
        self.assertEqual(build["patch"], sha256((HERE / "peak199.patch").read_bytes()).hexdigest())
        for stage in ("test", "build"):
            self.assertTrue(build[stage]["complete"] and build[stage]["stopped"])
        manifests, controllers, indexes = set(), set(), set()
        for n in range(199, 202):
            record = json.loads((evidence / f"{n}.json").read_bytes())
            self.assertEqual((record["attempt"], record["rate"], record["streams"]), (n, 22000, 12))
            self.assertEqual(record["source_sha"], baseline["source_sha"])
            self.assertEqual(record["destination_sha"], build["build"]["sha256"])
            self.assertEqual(record["server_trace_sha256"], sha256((HERE / "peak199.py").read_bytes()).hexdigest())
            self.assertEqual(record["clock_pairs"], 128)
            self.assertFalse(record["drift"])
            self.assertEqual((record["path_lost"], record["congestion_events"]), (0, 0))
            self.assertEqual(record["sample_stride"], 64)
            samples = record["sampled_p99_by_second_ns"]
            self.assertEqual(len(samples), 20)
            self.assertEqual(statistics.median(samples[i - 1] for i in record["steady_seconds"]),
                             record["sampled_p99_ns"])
            self.assertEqual(record["counts"], dict(offered=440000, reserved=440000, issued=440000,
                                                    completed=440000, missed=0, errors=0, timeouts=0))
            self.assertEqual(record["status"], "PASS")
            self.assertTrue(record["paired_validation"])
            self.assertEqual(record["cleanup"], "BOTH_VERIFIED")
            manifests.add(record["manifest_sha256"])
            controllers.add(record["controller"])
            indexes.add(record["index"])
            path = evidence / f"{n}.csv"
            self.assertEqual(sha256(path.read_bytes()).hexdigest(), record["csv_sha256"])
            with path.open(encoding="ascii", newline="") as f:
                rows = list(csv.DictReader(f))
            self.assertEqual([int(r["tick"]) for r in rows], list(range(1, 2001)))
            self.assertTrue(all(0 <= int(r["at_least_400us"]) <= int(r["completed"]) for r in rows))
            self.assertEqual(sum(int(r["completed"]) for r in rows), 440000)
            slow = sum(int(r["at_least_400us"]) for r in rows)
            self.assertEqual(slow, record["slow"])
            self.assertEqual(record["slow_counters"], [slow] * 5)
            self.assertLessEqual(slow, 4400)
            self.assertTrue(record["goal"])
            self.assertEqual(record["whole_p99_below_400us"], slow <= 4400)
            groups = record["server_peak_groups"]
            def totals(name):
                return [sum(column) for column in zip(*groups[name].values(), strict=True)]
            self.assertEqual(totals("all0"), [2000, 440000, slow])
            self.assertEqual(totals("low_wait0"), totals("low_wait1"))
            self.assertEqual(totals("low_wait0"), totals("low_wait-1"))
        self.assertEqual((len(manifests), len(controllers), len(indexes)), (1, 3, 3))

    def test_archived_counts(self):
        evidence = HERE / "evidence"
        data = json.loads((evidence / "server-peaks193-198.json").read_bytes())
        self.assertEqual([v["trial"] for v in data], list(range(193, 199)))
        for trial in data:
            baseline = json.loads((evidence / f"{trial['trial']}.json").read_bytes())
            self.assertEqual(trial["index"], baseline["index"])
            self.assertEqual(trial["slow"], baseline["slow"])
            for group in trial["groups"].values():
                self.assertEqual(set(group), {"-1", "0", "1"})
                for shift, strata in group.items():
                    totals = Counter()
                    for v in strata.values():
                        self.assertLessEqual(v["slow"], v["completed"])
                        totals.update(v)
                    self.assertLessEqual(totals["slow"], trial["slow"])
                    self.assertEqual(totals, sum((Counter(v) for v in group["0"].values()), Counter()))
