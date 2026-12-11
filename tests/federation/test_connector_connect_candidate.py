"""Review-only source bindings; this is not a runtime authority validator."""
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import tomllib

import pytest

ROOT = Path(__file__).resolve().parents[2]
DRAFT = ROOT / "docs/reviews/2026-12-11-connector-connect-from-authority-successor.json"


def test_historical_review_snapshot_retains_precommit_identity():
    d = json.loads(DRAFT.read_bytes())
    assert d["status"] == "DRAFT_INACTIVE_REQUIRES_REVIEW"
    assert d["runtime_authority"] is False
    assert d["source_commit"] is None
    assert d["activation_approval"]["approved"] is True
    assert d["activation_approval"]["state"] == "APPROVED_PENDING_IMMUTABLE_SOURCE_COMMIT"
    assert len(d["activation_requirements"]) == 3


def assert_candidate_bindings(d):
    expected = {
        "candidate_replacements": (
            "crates/nbsr-transport/src/quinn_adapter.rs",
            "crates/nbsr-transport/src/lib.rs",
            "crates/nbsr-transport/Cargo.toml",
        ),
        "candidate_build_bindings": ("crates/nbsr-connector-stage3/Cargo.toml",),
        "test_evidence_bindings": ("crates/nbsr-connector-stage3/tests/connector_connect.rs",),
        "unchanged_locks": (
            "crates/nbsr-transport/Cargo.lock",
            "crates/nbsr-connector-stage3/Cargo.lock",
        ),
    }
    assert d["parent_overlay"]["path"] == "docs/protocol/registries/core-v0.2-connector-p2d-overlay.json"
    for group, paths in expected.items():
        assert tuple(row["path"] for row in d[group]) == paths, group
    rows = [d["parent_overlay"]] + d["candidate_replacements"] + d["candidate_build_bindings"] + d["test_evidence_bindings"] + d["unchanged_locks"]
    assert len({r["path"] for r in rows}) == len(rows)
    for row in rows:
        source = d["activation_record"]["source_commit"]
        wire = subprocess.check_output(["git", "cat-file", "blob", f"{source}:{row['path']}"], cwd=ROOT, timeout=10)
        # The precommit review recorded this manifest from the Windows checkout.
        if row["path"] == "crates/nbsr-connector-stage3/Cargo.toml":
            wire = wire.replace(b"\n", b"\r\n")
        assert len(wire) == row["length"]
        assert hashlib.sha256(wire).hexdigest() == row["sha256"]
    for row in [d["parent_overlay"]] + d["unchanged_locks"]:
        historical = subprocess.check_output(["git", "show", d["base_commit"] + ":" + row["path"]], cwd=ROOT, timeout=10)
        assert (ROOT / row["path"]).read_bytes().replace(b"\r\n", b"\n") == historical.replace(b"\r\n", b"\n")


def test_feature_has_no_benchmark_or_dependency_activation():
    transport = tomllib.loads((ROOT / "crates/nbsr-transport/Cargo.toml").read_text())
    isolated = tomllib.loads((ROOT / "crates/nbsr-connector-stage3/Cargo.toml").read_text())
    assert transport["features"]["connector-conformance"] == []
    assert "connector-conformance" not in transport["features"].get("default", [])
    assert isolated["features"]["connector-conformance"] == ["nbsr-transport/connector-conformance"]
    assert "connector-conformance" not in isolated["features"].get("default", [])
    target = next(t for t in isolated["test"] if t["name"] == "connector_connect")
    assert target["required-features"] == ["connector-conformance"]


def test_exact_candidate_bindings_and_unchanged_parent_and_locks():
    assert_candidate_bindings(json.loads(DRAFT.read_bytes()))


@pytest.mark.parametrize("group", [
    "candidate_replacements", "candidate_build_bindings",
    "test_evidence_bindings", "unchanged_locks",
])
def test_candidate_rejects_missing_required_binding(group):
    d = copy.deepcopy(json.loads(DRAFT.read_bytes()))
    d[group].pop(0)
    with pytest.raises(AssertionError):
        assert_candidate_bindings(d)


def test_candidate_rejects_runtime_binding_reclassified_as_test_evidence():
    d = copy.deepcopy(json.loads(DRAFT.read_bytes()))
    d["test_evidence_bindings"].append(d["candidate_replacements"].pop(0))
    with pytest.raises(AssertionError):
        assert_candidate_bindings(d)


def test_activation_record_binds_the_separate_successor():
    d = json.loads(DRAFT.read_bytes())
    record = d["activation_record"]
    registry = json.loads((ROOT / record["registry"]).read_bytes())
    assert record["state"] == "ACTIVE_SELECTED_SOURCE_AUTHORITY"
    assert registry["status"] == "ACTIVE_AUTHORITY"
    assert record["source_commit"] == registry["source_commit"] == "77033aafe1a7fbea92d97bc10f3878f6c8570209"
