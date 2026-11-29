"""Import lifecycle tests with explicit mock semantic approval, not full M1 proof."""
from dataclasses import replace
from hashlib import sha256

import pytest

from scripts.connector_anchor_local import AnchorBinding, AnchorLedger, AnchorRejected, dec, enc
from scripts.connector_bootstrap_local import BootstrapImport
from scripts.inclusion_persistence import PRIMARY, WATERMARK, StorageUnavailable
from scripts.local_history_sqlite import LocalHistoryStorage


@pytest.fixture
def bootstrap_case(tmp_path):
    from tests.federation.test_connector_stage3_local_flow import commissioned_package
    raw, approval, *_ = commissioned_package()
    def fixture_semantics(candidate):
        assert candidate == raw
    with LocalHistoryStorage.create(tmp_path.resolve()/"import.db", journal_mode="wal") as storage:
        yield storage, approval, raw, fixture_semantics


def test_import_pending_restart_then_anchor_and_atomic_references(bootstrap_case, tmp_path):
    storage, approval, raw, verifier = bootstrap_case
    importer = BootstrapImport(storage, approval, verifier)
    reserved = []
    def pristine(namespace, digest):
        assert not reserved
        reserved.append((namespace, digest))
    assert importer.prepare_first(raw, prove_pristine=pristine) == "VALIDATED_PENDING"
    with storage.exclusive():
        assert storage.read(WATERMARK) is None
    reopened = BootstrapImport(storage, approval, verifier)
    assert reopened.inspect() == "VALIDATED_PENDING"
    with LocalHistoryStorage.create(tmp_path.resolve()/"anchor.db") as anchor_store:
        def persist(package, context, genesis):
            assert package == raw
            binding = AnchorBinding(approval.cid, context, approval.namespace,
                                    sha256(approval.scope_bytes).digest(), "gateway-test")
            AnchorLedger(anchor_store, binding).commission(genesis)
        assert reopened.commit(persist) == "COMMITTED_BLOCKED"
        assert reopened.inspect() == "COMMITTED_BLOCKED"
        assert reopened.commit(lambda *_: pytest.fail("duplicate anchor provisioning")) == "COMMITTED_BLOCKED"
    with storage.exclusive():
        assert dec(storage.read(WATERMARK)) == dec(raw)[6]
    assert reserved == [(approval.namespace, approval.package_digest)]


@pytest.mark.parametrize("field,value", [(2,b"X"*32),(3,2),(3,True),(4,b"X"*32),
    (5,{}),(6,{}),(12,b"X"*32),(15,b"X"*32),(16,"unknown")])
def test_import_binding_rejects_even_with_replaced_package_pin(bootstrap_case, field, value):
    storage, approval, raw, _ = bootstrap_case
    changed = enc(dec(raw) | {field:value})
    approval = replace(approval, package_digest=sha256(changed).digest())
    importer = BootstrapImport(storage, approval, lambda _: None)
    with pytest.raises(AnchorRejected):
        importer.prepare_first(changed, prove_pristine=lambda *_: pytest.fail("must reject before reservation"))
    with storage.exclusive():
        assert storage.read(PRIMARY) is None and storage.read(WATERMARK) is None


def test_import_requires_independent_digest_semantics_and_pristine_proof(bootstrap_case):
    storage, approval, raw, _ = bootstrap_case
    def reject(*_):
        raise ValueError("fixture evidence unavailable")
    importer = BootstrapImport(storage, approval, reject)
    with pytest.raises(ValueError):
        importer.prepare_first(raw, prove_pristine=lambda *_: pytest.fail("unverified package"))
    importer = BootstrapImport(storage, approval, lambda _: None)
    with pytest.raises(AnchorRejected):
        importer.prepare_first(raw+b"x", prove_pristine=reject)
    with pytest.raises(ValueError):
        importer.prepare_first(raw, prove_pristine=reject)
    with pytest.raises(AnchorRejected):
        importer.prepare_first(raw, prove_pristine=lambda *_: True)
    with pytest.raises(StorageUnavailable):
        importer.inspect()


def test_failed_external_commit_retains_pending_without_references(bootstrap_case):
    storage, approval, raw, verifier = bootstrap_case
    importer = BootstrapImport(storage, approval, verifier)
    importer.prepare_first(raw, prove_pristine=lambda *_: None)
    def uncertain(*_):
        raise OSError("injected after external persistence")
    with pytest.raises(OSError):
        importer.commit(uncertain)
    assert BootstrapImport(storage, approval, verifier).inspect() == "VALIDATED_PENDING"
    with storage.exclusive():
        assert storage.read(WATERMARK) is None
    with pytest.raises(StorageUnavailable):
        importer.prepare_first(raw, prove_pristine=lambda *_: pytest.fail("must not reinitialize"))
    assert importer.commit(lambda *_: None) == "COMMITTED_BLOCKED"


def test_restart_cannot_change_independent_approval(bootstrap_case):
    storage, approval, raw, verifier = bootstrap_case
    BootstrapImport(storage, approval, verifier).prepare_first(raw, prove_pristine=lambda *_: None)
    replaced = replace(approval, approval_digest=b"X"*32)
    with pytest.raises(AnchorRejected):
        BootstrapImport(storage, replaced, verifier).commit(lambda *_: pytest.fail("swapped approval"))


def test_deleted_local_state_does_not_prove_pristine(bootstrap_case):
    storage, approval, raw, verifier = bootstrap_case
    def retained_denial(*_):
        raise ValueError("independent namespace has previously been provisioned")
    with pytest.raises(ValueError):
        BootstrapImport(storage, approval, verifier).prepare_first(raw, prove_pristine=retained_denial)


def test_commit_failure_rolls_back_reference_publication(bootstrap_case, monkeypatch):
    storage, approval, raw, verifier = bootstrap_case
    importer = BootstrapImport(storage, approval, verifier)
    importer.prepare_first(raw, prove_pristine=lambda *_: None)
    original = storage.replace
    def fail_references(name, value):
        if name == WATERMARK:
            raise OSError("injected reference write failure")
        original(name, value)
    monkeypatch.setattr(storage, "replace", fail_references)
    with pytest.raises(OSError):
        importer.commit(lambda *_: None)
    assert importer.inspect() == "VALIDATED_PENDING"


def test_pending_survives_database_close_and_reopen(bootstrap_case, tmp_path):
    _, approval, raw, verifier = bootstrap_case
    path = tmp_path.resolve()/"restart.db"
    with LocalHistoryStorage.create(path, journal_mode="wal") as storage:
        BootstrapImport(storage, approval, verifier).prepare_first(raw, prove_pristine=lambda *_: None)
    with LocalHistoryStorage.open(path, journal_mode="wal") as storage:
        importer = BootstrapImport(storage, approval, verifier)
        assert importer.inspect() == "VALIDATED_PENDING"
        assert importer.commit(lambda *_: None) == "COMMITTED_BLOCKED"
    with LocalHistoryStorage.open(path, journal_mode="wal") as storage:
        assert BootstrapImport(storage, approval, verifier).inspect() == "COMMITTED_BLOCKED"


def test_failed_verifier_does_not_publish_pending_references(bootstrap_case):
    storage, approval, raw, verifier = bootstrap_case
    importer = BootstrapImport(storage, approval, verifier)
    importer.prepare_first(raw, prove_pristine=lambda *_: None)
    def rejected(_):
        raise ValueError("fixture governance was withdrawn")
    with pytest.raises(ValueError):
        BootstrapImport(storage, approval, rejected).commit(lambda *_: pytest.fail("governance must revalidate"))
    assert importer.inspect() == "VALIDATED_PENDING"


@pytest.mark.parametrize("seed", [
    {0:[], 1:[], 2:[], 3:[b"D"*32,1,1,100,b"C"*32]},
    {0:[], 1:[], 2:[], 3:[b"D"*32,1,1,b"C"*32]},
    {0:[], 1:[], 2:[], 3:[b"D"*32,1,True,100]},
    {0:[[b"D"*32,1,1,b"C"*32]], 1:[], 2:[], 3:[b"D"*32,1,1,100]},
])
def test_context_bound_status_seed_and_duplicate_namespace_reject(bootstrap_case, seed):
    storage, approval, raw, _ = bootstrap_case
    changed = enc(dec(raw) | {11:seed})
    approval = replace(approval, package_digest=sha256(changed).digest())
    with pytest.raises(AnchorRejected):
        BootstrapImport(storage, approval, lambda _: None).prepare_first(
            changed, prove_pristine=lambda *_: pytest.fail("invalid seed"))


def test_initial_source_floor_zero_does_not_change_status_revision_one(bootstrap_case):
    storage, approval, raw, _ = bootstrap_case
    body = dec(raw)
    assert body[11][0] and all(row[2] == 0 for row in body[11][0])
    changed = enc(body)
    approval = replace(approval,package_digest=sha256(changed).digest())
    assert BootstrapImport(storage,approval,lambda _: None).prepare_first(
        changed,prove_pristine=lambda *_: None) == "VALIDATED_PENDING"


@pytest.mark.parametrize("path,replacement", [
    ((5, 2), ""), ((7,), []), ((7, 0, 2), True), ((7, 0, 4), b"x"*32),
    ((7, 0, 5), b"x"*32), ((7, 0, 6), b"x"*32), ((7, 0, 7), -1),
    ((8,), []), ((8, 0, 1), b""), ((9, 1), True), ((9, 4), {}),
    ((9, 5), []), ((9, 3), b"x"*32), ((9, 9), b"wrong-status"),
    ((9, 7), 2001), ((10,), []), ((10, 0, 2), b"short"),
    ((10, 0, 5), b"x"*32), ((10, 0, 7), 0), ((10, 0, 8), []),
    ((11, 0), []), ((11, 0, 0, 1), 2), ((13, 1), True), ((13, 2), 2000001),
    ((13, 3), 1000001), ((13, 4), 250001), ((13, 5), True), ((13, 5), 0),
    ((13, 5), 1000000000), ((13, 6), []), ((13, 6), [b"t"*32, b"t"*32]),
    ((13, 7), b"x"*32), ((13, 8), b"short"), ((14,), []),
    ((14, 0, 0), "status"), ((14, 0, 1), "http://fixture.invalid"),
    ((14, 0, 1), "https://user:password@fixture.invalid"),
    ((14, 0, 1), "https://fixture.invalid/path"),
    ((14, 0, 1), "https://fixture.invalid?alternate"),
    ((14, 0, 1), "https://fixture.invalid#alternate"),
    ((14, 0, 1), "https://fixture.invalid:0"),
    ((14, 0, 1), "https://fixture.invalid\n"),
    ((14, 0, 2), "//alternate.invalid"), ((14, 0, 2), "/path?redirect=1"),
    ((14, 0, 3), b"short"),
])
def test_malformed_commissioned_bindings_reject_before_callbacks(bootstrap_case, path, replacement):
    storage, approval, raw, _ = bootstrap_case
    body = dec(raw)
    parent = body
    for part in path[:-1]:
        parent = parent[part]
    parent[path[-1]] = replacement
    changed = enc(body)
    approval = replace(approval, package_digest=sha256(changed).digest())
    def forbidden(*_):
        pytest.fail("malformed package reached external evidence or namespace reservation")
    with pytest.raises(ValueError):
        BootstrapImport(storage, approval, forbidden).prepare_first(changed, prove_pristine=forbidden)
    with storage.exclusive():
        assert storage.read(PRIMARY) is None and storage.read(WATERMARK) is None


def test_source_cannot_substitute_acceptance_role_for_cut(bootstrap_case):
    storage, approval, raw, _ = bootstrap_case
    body = dec(raw)
    body[7][0][5] = body[7][0][6]
    changed = enc(body)
    approval = replace(approval, package_digest=sha256(changed).digest())
    with pytest.raises(AnchorRejected):
        BootstrapImport(storage, approval, lambda _: pytest.fail("invalid role join")).prepare_first(
            changed, prove_pristine=lambda *_: pytest.fail("invalid role join"))
