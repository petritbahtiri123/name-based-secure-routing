import hashlib
import importlib.util
import json
from pathlib import Path
import zipfile

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/licensing/check_commercial_zip.py"


def load_gate():
    spec = importlib.util.spec_from_file_location("commercial_zip_gate", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def digest(data):
    return hashlib.sha256(data).hexdigest()


def fixture(tmp_path, mutation):
    artifact = tmp_path / "fixture.zip"
    texts = {"LICENSE": (ROOT / "LICENSE").read_bytes(), "licenses/example.txt": b"synthetic notice"}
    if mutation == "missing-text":
        del texts["licenses/example.txt"]
    if mutation == "unsafe-path":
        texts["C:/outside.txt"] = b"synthetic"
    if mutation == "case-alias":
        texts["licenses/EXAMPLE.txt"] = b"synthetic"
    if mutation == "missing-project":
        del texts["LICENSE"]
    with zipfile.ZipFile(artifact, "w") as z:
        for name, data in texts.items():
            z.writestr(name, data)
    artifact_sha = digest(artifact.read_bytes())
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": {"component": {
        "bom-ref": "artifact", "hashes": [{"alg": "SHA-256", "content": artifact_sha}]}},
        "compositions": [{"aggregate": "complete", "assemblies": ["artifact"]}],
        "components": [{"type": "library", "bom-ref": "dep", "name": "example", "version": "1.0",
                        "licenses": [{"expression": "MIT"}]}]}
    if mutation == "incomplete":
        bom["compositions"][0]["aggregate"] = "incomplete"
    if mutation == "unknown":
        bom["components"][0]["licenses"] = [{"expression": "NOASSERTION"}]
    if mutation == "nested-component":
        bom["components"][0]["components"] = [{"bom-ref": "unreviewed", "name": "unreviewed", "version": "1"}]
    if mutation == "unknown-dependency-reference":
        bom["dependencies"] = [{"ref": "dep", "dependsOn": ["unreviewed"]}]
    if mutation == "wrong-artifact":
        bom["metadata"]["component"]["hashes"][0]["content"] = "0" * 64
    bom_path = tmp_path / "sbom.json"
    bom_path.write_text(json.dumps(bom), encoding="utf-8")
    review = {"schema": "nbsr-commercial-zip-review-v1", "source_commit": "a" * 40,
              "artifact_sha256": artifact_sha, "sbom_sha256": digest(bom_path.read_bytes()),
              "review_reference": "synthetic test approval reference", "approved_for_distribution": True,
              "complete_artifact_inventory_reviewed": True,
              "components": [{"bom_ref": "dep", "license_expression": "MIT", "license_files": {
                "licenses/example.txt": digest(b"synthetic notice")},
                "notice_status": "not-required", "notice_files": {},
                "source_access_status": "not-required", "source_access_files": {}}]}
    if mutation == "no-approval":
        review["approved_for_distribution"] = False
    if mutation == "unreviewed-dep":
        review["components"] = []
    if mutation == "missing-notice":
        review["components"][0]["notice_status"] = "included"
    if mutation == "missing-source":
        review["components"][0]["source_access_status"] = "provided"
    if mutation == "bad-license-hash":
        review["components"][0]["license_files"]["licenses/example.txt"] = "0" * 64
    review_path = tmp_path / "review.json"
    review_path.write_text(json.dumps(review), encoding="utf-8")
    review_sha = digest(review_path.read_bytes()) if mutation != "wrong-review-pin" else "0" * 64
    return artifact, bom_path, review_path, review_sha


@pytest.mark.parametrize("mutation", ["missing-text", "missing-project", "incomplete", "unknown", "wrong-artifact",
    "no-approval", "unreviewed-dep", "missing-notice", "missing-source", "bad-license-hash", "wrong-review-pin",
    "nested-component", "unknown-dependency-reference", "unsafe-path", "case-alias"])
def test_gate_blocks_incomplete_or_mismatched_evidence(tmp_path, mutation):
    gate = load_gate()
    with pytest.raises(gate.GateError):
        gate.verify_commercial_zip(*fixture(tmp_path, mutation))


def test_gate_accepts_consistent_synthetic_review(tmp_path):
    gate = load_gate()
    gate.verify_commercial_zip(*fixture(tmp_path, None))
