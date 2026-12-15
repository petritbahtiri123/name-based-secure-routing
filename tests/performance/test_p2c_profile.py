import pytest

from scripts.performance.p2c_profile import balanced, summarize, validate_cell


def sample(i):
    return dict(
        sample_id=i,
        success=True,
        mode="credit-v1",
        scheduled_ns=i * 100,
        started_ns=i * 100 + 2,
        completed_ns=i * 100 + 10,
        request_latency_ns=10,
        bytes_received=1024,
        bytes_transmitted=1024,
        credit_admission_ns=3,
        service_latency_ns=5,
        release_ns=1,
        refill_ns=0,
    )


def test_order_and_sharding():
    orders = balanced()
    assert all(set(row) == {"direct", "legacy", "credit-v1"} for row in orders)
    assert all(len(set(column)) == 3 for column in zip(*orders))
    assert len({pair for row in orders for pair in zip(row, row[1:])}) == 6
    assert validate_cell("credit-v1", 1518.75, 180) == [8000] * 34 + [1375]


@pytest.mark.parametrize(
    "mode,rate,seconds",
    [
        ("credit", 10, 1),
        ("credit-v1", float("nan"), 1),
        ("legacy", 0, 1),
        ("direct", 1, -1),
        ("legacy", 1, 0),
        ("parallel", 1, 1),
    ],
)
def test_unsupported_cells_never_run_as_legacy(mode, rate, seconds):
    with pytest.raises(ValueError):
        validate_cell(mode, rate, seconds)


@pytest.mark.parametrize(
    "change",
    [
        dict(sample_id=0),
        dict(mode="legacy"),
        dict(bytes_received=0),
        dict(success=False),
        dict(request_latency_ns=-1),
        dict(started_ns=111),
        dict(refill_ns=-1),
        dict(credit_admission_ns=4),
        dict(success=1),
    ],
)
def test_reject_partial_or_wrong_results(change):
    with pytest.raises(ValueError):
        summarize("credit-v1", [[sample(0), sample(1) | change]], [2])


def test_pooled_tail_and_missing_shards():
    with pytest.raises(ValueError):
        summarize("credit-v1", [[sample(0)]], [1, 1])
    rows = [sample(i) for i in range(1000)]
    rows[-1].update(request_latency_ns=100, completed_ns=100000, service_latency_ns=95)
    result = summarize("credit-v1", [rows, [sample(0)]], [1000, 1])
    assert result["p999_ns"] == 10
    assert result["max_ns"] == 100
    assert result["completed"] == 1001


def test_matrix_uses_same_rates_or_independent_capacities():
    from scripts.performance.p2c_profile import matrix

    assert len(list(matrix())) == 72
    capacities = dict(direct=100, legacy=50, **{"credit-v1": 80})
    rows = list(matrix(capacities))
    assert len(rows) == 90
    assert all(r["offered_rate"] == capacities[r["arm"]] * r["percent"] / 100 for r in rows)
    with pytest.raises(ValueError):
        list(matrix({"legacy": 50}))


def test_both_peers_require_identical_configuration(tmp_path):
    from scripts.run_p2c_profile import commands

    args = (97, 843.75, {"client": "source", "server": "dest"}, tmp_path, tmp_path)
    for mode in ("credit-v1", "legacy"):
        server, client = commands(mode, *args)
        for cmd in (server, client):
            assert cmd[cmd.index("--admission-mode") + 1] == mode
            assert cmd.count("--admission-mode") == 1
    for cmd in commands("direct", *args):
        assert "--admission-mode" not in cmd
    with pytest.raises(ValueError):
        commands("parallel", *args)


def test_worker_checks_binaries_and_keeps_cpu_unavailable(tmp_path, monkeypatch):
    import json
    from scripts import run_p2c_profile as runner

    peer = tmp_path / "peer"
    peer.write_bytes(b"offline fixture")
    manifest = dict(mode="credit-v1", rate=100, counts=[2], binaries={"client": str(peer)}, binary_sha256={"client": runner.digest(peer)})
    runner.save(tmp_path / "manifest.json", manifest)
    monkeypatch.setattr(runner, "shard", lambda *args: ([sample(0), sample(1)], None))
    runner.worker(tmp_path, tmp_path)
    result = json.loads((tmp_path / "measurements.json").read_text())
    assert result["cpu_ns_per_op"] is None
    assert result["completed"] == 2
    with pytest.raises(FileExistsError):
        runner.worker(tmp_path, tmp_path)
    peer.write_bytes(b"changed")
    with pytest.raises(RuntimeError, match="binary changed"):
        runner.worker(tmp_path, tmp_path)
