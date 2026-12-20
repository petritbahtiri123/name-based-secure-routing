"""Validate the 22-row evidence inventory, never claim theorem verification."""
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = Path("docs/reviews/formal-proof-status.json")
STATUSES = {"prior_model_proof", "prior_source_linked_proof", "unverified_model_draft",
            "unverified_source_linked_draft", "tests_present_not_run"}


def check(data, root=ROOT):
    rows = data["rows"]
    if [row["item"] for row in rows] != list(range(1, 23)):
        raise ValueError("expected all 22 ordered obligations")
    for row in rows:
        if row["status"] not in STATUSES or row["closed"] is not False:
            raise ValueError("this partial-evidence inventory cannot claim closure")
        for key in ("assumptions", "remaining", "blocker", "observation"):
            if not row[key].strip():
                raise ValueError("missing evidence boundary: " + key)
        paths = set(row["source_files"] + row["test_files"])
        if not paths or paths != set(row["files_lf_sha256"]):
            raise ValueError("source/test path inventory differs from pins")
        for name, expected in row["files_lf_sha256"].items():
            path = Path(name)
            if path.is_absolute() or ".." in path.parts:
                raise ValueError("expected repository-relative path")
            actual = hashlib.sha256((root / path).read_text(encoding="utf-8").encode()).hexdigest()
            if actual != expected:
                raise ValueError("source/test drift: " + path.as_posix())
    return rows


def main():
    rows = check(json.loads((ROOT / MANIFEST).read_text(encoding="utf-8")))
    for row in rows:
        print(f"item {row['item']:02d}: {row['status']}; OPEN; inventory checked only")
    print("22 inventory records checked; no runtime test or formal verifier executed by this command")


if __name__ == "__main__":
    main()
