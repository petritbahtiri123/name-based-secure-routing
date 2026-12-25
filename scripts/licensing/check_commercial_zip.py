"""Optional commercial ZIP preflight; no build, publication, or legal certification."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import zipfile

MAX_JSON = 4 * 1024 * 1024
MAX_ZIP = 128 * 1024 * 1024
MAX_TEXT = 1024 * 1024
ROOT = Path(__file__).resolve().parents[2]


class GateError(ValueError):
    pass


def require(condition, detail):
    if not condition:
        raise GateError(detail)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def file_digest(path):
    require(path.is_file() and path.stat().st_size <= MAX_ZIP, "missing or oversized artifact")
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def unique_object(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "duplicate JSON keys")
    return result


def read_json(path):
    require(path.is_file() and path.stat().st_size <= MAX_JSON, "missing or oversized review/SBOM")
    data = path.read_bytes()
    obj = json.loads(data, object_pairs_hook=unique_object)
    require(isinstance(obj, dict), "review/SBOM must be an object")
    return obj, sha256(data)


def valid_hash(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def resolved_license(value):
    return bool(isinstance(value, str) and value.strip() and not re.search(
        r"\b(UNKNOWN|NOASSERTION|NONE|UNRESOLVED|TBD)\b", value, re.IGNORECASE))


def unique_by(rows, key):
    require(isinstance(rows, list) and all(isinstance(row, dict) for row in rows), "invalid component list")
    out = {}
    for row in rows:
        name = row.get(key)
        require(isinstance(name, str) and name and name not in out, "missing or duplicate component identifier")
        out[name] = row
    return out


def check_files(archive, files, required):
    require(isinstance(files, dict) and (bool(files) or not required), "required obligation evidence absent")
    for name, digest in files.items():
        require(isinstance(name, str) and valid_hash(digest), "invalid obligation file record")
        info = archive.getinfo(name)
        require(not info.is_dir() and info.file_size <= MAX_TEXT, "invalid obligation file")
        data = archive.read(info)
        require(data.strip() and sha256(data) == digest, "empty or mismatched obligation file")


def verify_commercial_zip(artifact, sbom_path, review_path, expected_review_sha256):
    """Verify consistency against a separately approved, pinned review; human review remains essential."""
    try:
        artifact, sbom_path, review_path = map(Path, (artifact, sbom_path, review_path))
        artifact_sha = file_digest(artifact)
        sbom, sbom_sha = read_json(sbom_path)
        review, review_sha = read_json(review_path)
        require(valid_hash(expected_review_sha256) and expected_review_sha256 == review_sha, "review digest not approved")
        require(review.get("schema") == "nbsr-commercial-zip-review-v1", "unknown review schema")
        require(re.fullmatch(r"[0-9a-f]{40}", review.get("source_commit", "")) is not None, "source commit missing")
        require(review.get("artifact_sha256") == artifact_sha and review.get("sbom_sha256") == sbom_sha,
                "review not bound to artifact/SBOM")
        require(review.get("approved_for_distribution") is True and review.get("complete_artifact_inventory_reviewed") is True,
                "distribution and full inventory approvals required")
        reference = review.get("review_reference")
        require(isinstance(reference, str) and reference.strip(), "review reference missing")
        require(sbom.get("bomFormat") == "CycloneDX" and sbom.get("specVersion") == "1.6", "unsupported SBOM format")
        main = sbom["metadata"]["component"]
        require({"alg": "SHA-256", "content": artifact_sha} in main["hashes"], "SBOM artifact digest mismatch")
        compositions = sbom.get("compositions", [])
        require(compositions and all(row.get("aggregate") == "complete" for row in compositions)
                and any(main["bom-ref"] in row.get("assemblies", []) for row in compositions), "SBOM not complete for artifact")
        components = unique_by(sbom.get("components"), "bom-ref")
        reviewed = unique_by(review.get("components"), "bom_ref")
        require(components and components.keys() == reviewed.keys(), "component inventory/review mismatch")
        require(main["bom-ref"] not in components and not main.get("components") and not sbom.get("services")
                and all(not component.get("components") for component in components.values()),
                "unsupported nested or duplicate component inventory")
        known_refs = set(components) | {main["bom-ref"]}
        for dependency in sbom.get("dependencies", []):
            refs = [dependency["ref"], *dependency.get("dependsOn", []), *dependency.get("provides", [])]
            require(all(ref in known_refs for ref in refs), "unknown dependency reference")
        with zipfile.ZipFile(artifact) as archive:
            infos = archive.infolist()
            names = [info.filename for info in infos]
            require(len(names) == len({name.casefold() for name in names}) and len(names) <= 10000, "duplicate or oversized ZIP inventory")
            for name in names:
                require(not name.startswith("/") and ":" not in name and "\\" not in name and ".." not in PurePosixPath(name).parts,
                        "unsafe ZIP path")
            expected_license = (ROOT / "LICENSE").read_bytes()
            require(archive.getinfo("LICENSE").file_size == len(expected_license)
                    and archive.read("LICENSE") == expected_license, "project LICENSE mismatch")
            for ref, component in components.items():
                require(component.get("name") and component.get("version"), "component version/name missing")
                row = reviewed[ref]
                expression = row.get("license_expression")
                require(resolved_license(expression) and component.get("licenses") == [{"expression": expression}],
                        "component license unresolved or differs from SBOM")
                check_files(archive, row.get("license_files"), True)
                for status_key, files_key, satisfied in (("notice_status", "notice_files", "included"),
                                                         ("source_access_status", "source_access_files", "provided")):
                    status = row.get(status_key)
                    require(status in {"not-required", satisfied}, "unresolved notice/source-access obligation")
                    check_files(archive, row.get(files_key), status == satisfied)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, zipfile.BadZipFile) as exc:
        raise GateError("commercial ZIP preflight blocked") from exc


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifact", type=Path)
    parser.add_argument("sbom", type=Path)
    parser.add_argument("review", type=Path)
    parser.add_argument("expected_review_sha256")
    args = parser.parse_args()
    try:
        verify_commercial_zip(args.artifact, args.sbom, args.review, args.expected_review_sha256)
    except GateError:
        parser.exit(1, "BLOCKED: incomplete, invalid or unapproved commercial ZIP evidence.\n")
    print("PASS: commercial ZIP preflight consistency only; no publication or legal certification.")


if __name__ == "__main__":
    main()
