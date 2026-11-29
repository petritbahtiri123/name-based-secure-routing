"""Local manifest and result contracts for the opt-in Stage 3 native VM profile.

Each VM runs native development conformance tests. This is not inter-host
registration, a real authority service, or production commissioning evidence.
"""
import hashlib
import json
from pathlib import Path
import re
import subprocess

PROFILE = "connector-stage3-native-conformance-v1"
BINARIES = ("rust-stage3", "rust-authority")
INPUTS = (
    "crates/nbsr-transport",
    "crates/nbsr-connector-stage3",
    "vectors/connector-registration-development-v1/request.cbor",
    "vectors/connector-authority-local-v1/cases.json",
    "vectors/federation-v0.1-schema-proposal/literal-fixtures.json",
    "vectors/federation-v0.1/signed-vectors.json",
    "interop/nbsr-go-peer/connector/vm_pair.py",
    "interop/nbsr-go-peer/connector/vm_pair_stage3.py",
    "interop/nbsr-go-peer/connector/vm_pair_composed.py",
)
REQUIRED = {
    "rust-stage3": {
        "native_commissioned_provider_reaches_owner_and_rechecks_interruptions",
        "native_commissioned_six_source_genesis_rechecks_governing_bytes_and_currentness",
        "native_bootstrap_import_preserves_pending_and_external_namespace_reservation",
        "native_status_journal_retains_boundary_markers_across_restart",
        "native_status_conflict_is_durable_and_valid_history_cannot_clear_it",
        "native_status_write_failure_rolls_back_both_slots_and_latches_instance",
        "native_publication_capacity_reject_keeps_readable_retained_negatives",
        "native_source_acceptance_binds_exact_leaf_role_and_inclusion",
    },
    "rust-authority": {
        "r2_modes_reuse_existing_owner_denial_and_cleanup_path",
        "r1_interval_failure_latches_existing_authority_clock",
        "r1_subsecond_monotonic_rollback_latches_even_when_utc_floor_is_unchanged",
    },
}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def source_inventory(repo, inputs=INPUTS):
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=repo)
    head = git("rev-parse", "HEAD").decode().strip()
    if not re.fullmatch(r"[0-9a-f]{40}", head):
        raise ValueError("invalid source commit")
    if git("diff", "HEAD", "--diff-filter=D", "--name-only", "--", *inputs).strip():
        raise ValueError("deleted build input")
    tracked = {}
    for entry in git("ls-files", "-v", "-z", "--", *inputs).decode().split("\0"):
        if entry:
            tracked[entry[2:]] = entry[0]
    untracked = set(filter(None, git("ls-files", "--others", "--exclude-standard", "-z", "--", *inputs).decode().split("\0")))
    files = {}
    for name in sorted(tracked.keys() | untracked):
        path = repo / name
        if path.is_symlink() or any(p.is_symlink() for p in path.parents if p != repo.parent):
            raise ValueError("linked build input")
        if path.is_file():
            raw = path.read_bytes()
        elif tracked.get(name) == "S":
            raw = git("show", head + ":" + name)
        else:
            raise ValueError("missing build input")
        files[name] = sha(raw)
    if not files:
        raise ValueError("empty source inventory")
    return head, files


def receipt(repo, artifacts):
    head, files = source_inventory(repo)
    inventory = json.loads((artifacts / "test-inventory.json").read_text())
    if set(inventory) != set(BINARIES):
        raise ValueError("test target inventory mismatch")
    for binary, names in inventory.items():
        if (type(names) is not list or not all(type(n) is str and re.fullmatch(r"[A-Za-z0-9_:]+", n) for n in names)
                or names != sorted(set(names)) or not REQUIRED[binary] <= set(names)):
            raise ValueError("incomplete or duplicate test inventory")
    return {
        "profile": PROFILE, "source_commit": head, "source_sha256": files,
        "artifacts": {name: sha((artifacts / name).read_bytes()) for name in BINARIES},
        "test_inventory": inventory, "synthetic_authority": True,
        "ready": "NOT_ESTABLISHED",
        "scope": "native development conformance on each VM; not cross-VM authority interoperability",
        "provenance": "operator-declared build with exact dirty/untracked input hashes; not build attestation",
    }


def check(repo, artifacts):
    expected = receipt(repo, artifacts)
    if json.loads((artifacts / "manifest.json").read_text()) != expected:
        raise ValueError("Stage 3 artifact provenance mismatch")
    return expected


def validate_line(line, names):
    if line.startswith(b"test result:"):
        pattern = rb"test result: ok\. " + str(len(names)).encode() + rb" passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in [0-9.]+s"
        if not re.fullmatch(pattern, line):
            raise ValueError("Stage 3 full-summary mismatch")
        return "summary"
    if line.startswith(b"test "):
        match = re.fullmatch(rb"test ([A-Za-z0-9_:]+) \.\.\. ok", line)
        if not match or match[1].decode() not in names:
            raise ValueError("unexpected or failed Stage 3 test")
        return match[1].decode()
    # Never echo arbitrary worker diagnostics, panic values, or fixture bytes.
    if line and not re.fullmatch(rb"running [0-9]+ tests", line):
        raise ValueError("unexpected Stage 3 worker output")
    return None


def execute_tests(vm, manifest):
    for role in vm.HOSTS:
        for binary in BINARIES:
            names = set(manifest["test_inventory"][binary])
            seconds = max(1, int(vm.remaining(20)) - 4)
            proc, lines = vm.start(role, f"TMPDIR={vm.ROOT}/fixture-tmp timeout --kill-after=3s {seconds}s ./{binary} --test-threads=1")
            proc.stdin.close()
            seen = set()
            for line in vm.each(lines, 20):
                event = validate_line(line, names)
                if event:
                    if event in seen:
                        raise ValueError("duplicate Stage 3 receipt")
                    seen.add(event)
            if proc.wait(timeout=vm.remaining(3)) != 0 or seen != names | {"summary"}:
                raise ValueError("Stage 3 target incomplete")
            vm.emit(f"{role} {binary} native_tests_passed={len(names)} supplied_test_inputs=true")
