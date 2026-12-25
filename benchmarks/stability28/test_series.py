"""Offline consistency and fresh cross-platform reconstruction checks."""
import csv
from dataclasses import asdict, replace
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest

import lab28
from accounting import Minute, PER_MINUTE, TOTAL, meets_target
from restore import HERE, checked, restore
from stability import NS, Refused, pin
from supervisor_renew import Health, Owner, PROFILE

SERIES = "b4f107c73ba5c2970ddfe00f42b22542d42752ef4857c6b9fa8d82ffd7b1e4e3"


@pytest.mark.parametrize("role", ["source", "destination"])
def test_reconstruction(role):
    with TemporaryDirectory() as folder:
        dest = Path(folder) / role
        restore(role, dest)
        files = dict(json.loads((dest / "input-b.json").read_bytes()))
        assert len(files) == 199
        for name, digest in files.items():
            checked((dest / "b" / name).read_bytes(), digest)
        with pytest.raises(ValueError):
            restore(role, dest)
        with pytest.raises(ValueError):
            restore(role, HERE / "forbidden")


def test_integrity_and_population_boundaries():
    with pytest.raises(ValueError):
        checked(b"modified", pin(b"original"))
    row = Minute(1, PER_MINUTE, 0, 0, 0, 16800)
    assert row.target
    assert not replace(row, ge400=16801).target
    assert not replace(row, completed=PER_MINUTE-1, unissued=1, ge400=0).target


def test_channel_handoff_and_expiry():
    proof = pin(b"test")
    owner = Owner("source", proof, 1, 2, proof, proof, proof, proof, proof, 3)
    now = 199 * NS
    sample = Health(owner, now, *(pin(bytes([i])) for i in range(6)),
                    now + 60*NS, now + 70*NS, 245*NS, now + NS, now + NS,
                    0, 1, proof, proof)
    sample.sample(owner, 10, now)
    for fault in (dict(staged=None), dict(staged=2), dict(protocol_stop=261*NS),
                  dict(service_stop=now), dict(tls_stop=now), dict(clock_stop=now)):
        with pytest.raises(Refused):
            replace(sample, **fault).sample(owner, 10, now)
    with pytest.raises(Refused):
        sample.sample(owner, 10, now + 250_000_001)


def test_series():
    evidence = HERE / "evidence"
    series = json.loads(checked((evidence / "series.json").read_bytes(), SERIES))
    assert series["profile"] == {k: v for k, v in PROFILE.items() if k != "grant_set"}
    assert series["binaries"] == lab28.BINARIES
    runs = series["trials"]
    assert len(runs) == len({r["id"] for r in runs}) == len({r["seal"] for r in runs}) == 10
    data = checked((evidence / "minutes.csv").read_bytes(), series["minutes_sha256"])
    reader = csv.DictReader(StringIO(data.decode("ascii")))
    outcomes = []
    for run in runs:
        assert run["paired_rounds"] == 128 and 0 <= run["max_clock_delta_ns"] < 50_000_000
        assert run["live_clock_pairs"] > 0 and run["grants"] == 90
        assert 0 <= run["max_grant_age_ns"] <= 250_000_000
        assert run["windows"] == 180000 and run["cleanup"] is True
        minutes = []
        for i in range(1, 31):
            row = next(reader)
            assert row.pop("trial") == run["id"]
            value = Minute(**{k: int(v) for k, v in row.items()})
            assert value.number == i and value.completed + value.unissued == PER_MINUTE
            assert min(value.completed, value.unissued, value.ge400) >= 0
            assert value.errors == value.timeouts == 0
            assert value.ge400 * 100 <= value.completed
            minutes.append(value)
        totals = {k: sum(asdict(m)[k] for m in minutes) for k in run["totals"]}
        assert totals == run["totals"] and totals["completed"] + totals["unissued"] == TOTAL
        assert (run["gaps"] == 0) == (totals["unissued"] == 0)
        outcomes.append(meets_target(minutes))
        assert run["status"] == ("PASS" if outcomes[-1] else "NO-GO")
        assert lab28.panel(minutes).count(b'Within target') == sum(m.target for m in minutes)
    assert next(reader, None) is None
    assert sum(outcomes) == 5 and all(outcomes[-3:])
    assert sum(r["totals"]["unissued"] for r in runs) == 759
    assert sum(r["totals"]["ge400"] for r in runs[-3:]) == 771638
    assert all(r["renewals_covered"] == {"source": 89, "destination": 89} for r in runs[-3:])


def test_route_v13_repeats():
    evidence = HERE / "evidence"
    original = json.loads(checked((evidence / "series.json").read_bytes(), SERIES))
    pair = json.loads(checked(
        (evidence / "repeats-v13.json").read_bytes(),
        "0e0ff460ff74c98d9cafc4713ffc13fb69c785466ec7e8a358328d5c43c2aa94",
    ))
    assert pair["release"] == original["release"]
    scripts = pair["scripts"].copy()
    manager = scripts.pop("manager_window.py")
    placement = scripts.pop("cpu1-placement.py")
    profile = [pair["release"], scripts, manager, placement]
    assert pin(json.dumps(profile, sort_keys=True, separators=(",", ":")).encode()) == pair["controller_profile"]
    data = checked((evidence / "repeats-v13.csv").read_bytes(), pair["minutes_sha256"])
    reader = csv.DictReader(StringIO(data.decode("ascii")))
    trials = pair["trials"]
    assert len(trials) == len({r["id"] for r in trials}) == len({r["seal"] for r in trials}) == 2
    for trial in trials:
        assert trial["status"] == "PASS" and trial["cleanup"] is True
        assert trial["paired_rounds"] == 128 and 0 <= trial["max_clock_delta_ns"] < 50_000_000
        assert trial["live_clock_pairs"] > 0 and trial["grants"] == 90
        assert 0 <= trial["max_grant_age_ns"] <= 250_000_000
        assert trial["renewals_covered"] == {"source": 89, "destination": 89}
        minutes = []
        for _ in range(30):
            row = next(reader)
            assert row.pop("trial") == trial["id"]
            minute = Minute(**{k: int(v) for k, v in row.items()})
            assert 0 <= minute.ge400 <= minute.completed
            minutes.append(minute)
        assert meets_target(minutes)
        assert trial["totals"] == {
            k: sum(getattr(m, k) for m in minutes)
            for k in ("completed", "unissued", "errors", "timeouts", "ge400")
        }
    assert next(reader, None) is None
