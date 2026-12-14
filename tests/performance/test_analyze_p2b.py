import json

import pytest

from scripts.performance import analyze_p2b


@pytest.mark.parametrize("enabled_rate, accepted", [(100, True), (90, False)])
def test_report_matches_observer_decision(tmp_path, monkeypatch, enabled_rate, accepted):
    monkeypatch.setattr(analyze_p2b, "EVIDENCE", tmp_path)
    raw = tmp_path / "raw"
    raw.mkdir()
    phases = [
        dict(role="source", phase=name, calls=1, mean_ns=1, p50_ns=1, p95_ns=1, p99_ns=1, failures=0)
        for name in (
            "source_admission_wait_read", "source_prepare_authorize", "source_admission_confirm",
            "source_control_write", "source_application_setup", "source_release_cleanup",
            "source_first_exchange", "quinn_open_bi",
        )
    ]
    for path in ("direct", "nbsr"):
        for i, rate in enumerate((100, enabled_rate)):
            observer = dict(instrumentation_enabled=bool(i), throughput=rate, p99_ns=10, errors=0)
            (raw / f"observer-{path}-50pct-r{i}.json").write_text(json.dumps(observer))
        for load in (50, 90):
            sample = dict(
                throughput=100, mean_lifecycle_ns=20 if path == "nbsr" else 10, p50_ns=10,
                p95_ns=15, p99_ns=20, cpu_ns_per_operation=5, errors=0, over_capacity=0,
                phases=phases, completed_operations=1,
            )
            (raw / f"profile-{path}-{load}pct-r1.json").write_text(json.dumps(sample))

    analyze_p2b.main()
    assert json.loads((tmp_path / "analysis.json").read_text())["accepted"] is accepted
    report = (tmp_path / "final-report.md").read_text(encoding="utf-8")
    assert ("P2B is accepted." in report) is accepted
    assert ("P2B is not accepted." in report) is not accepted
