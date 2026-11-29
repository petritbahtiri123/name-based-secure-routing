"""WAL-backed publication sequencing with explicitly supplied semantic checks."""
import hashlib
import pytest
from scripts.local_history_sqlite import LocalHistoryStorage
from scripts.connector_anchor_local import AnchorBinding, AnchorRejected
from nbsr.protocol.cbor import encode_deterministic as enc

BINDING = AnchorBinding(b"I"*32, b"C"*32, b"N"*32, b"S"*32, "gateway-test")
SEED = enc({0: [], 1: [], 2: [], 3: [b"Z"*32, 1, 1, 100]})


def snapshot(predecessor, sequence=1, transaction=b"T"*32):
    return enc({0: "NBSR-Connector-Safety-Snapshot-review1", 1: 1,
                2: BINDING.context, 3: BINDING.namespace, 4: sequence,
                5: transaction, 6: predecessor, 7: [], 8: [], 9: [], 10: [], 11: []})


def supplied_fixture_check(raw, predecessor, deferred):
    # Empty fixture governance is not a production acceptance policy.
    assert type(raw) is bytes and type(predecessor) is bytes and type(deferred) is tuple


def test_pending_is_durable_and_cannot_be_replaced(tmp_path):
    from scripts.connector_publication_local import PublicationJournal
    path = tmp_path.resolve() / "publication.db"
    with LocalHistoryStorage.create(path, journal_mode="wal") as storage:
        journal = PublicationJournal(storage, BINDING, supplied_fixture_check)
        genesis = journal.commission_supplied_seed(SEED)
        raw = snapshot(genesis)
        journal.prepare(raw)
        with pytest.raises(AnchorRejected):
            journal.prepare(snapshot(genesis, transaction=b"U"*32))
    with LocalHistoryStorage.open(path, journal_mode="wal") as storage:
        journal = PublicationJournal(storage, BINDING, supplied_fixture_check)
        from nbsr.protocol.cbor import decode_deterministic as dec
        request = dec(journal.advance_request(b"Q"*32))
        assert request[6] == b"T"*32
        assert request[8] == genesis and request[10] == hashlib.sha256(raw).digest()


@pytest.fixture
def composition(tmp_path):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from scripts.connector_anchor_local import AnchorLedger, AnchorReceiptAttempt, SuppliedAnchorTrust
    from scripts.connector_publication_local import PublicationJournal
    key = Ed25519PrivateKey.from_private_bytes(bytes([1])*32)
    trust = SuppliedAnchorTrust(BINDING, b"anchor-test", key.public_key(), 90, 200)
    with LocalHistoryStorage.create(tmp_path.resolve()/"gateway.db", journal_mode="wal") as local:
        with LocalHistoryStorage.create(tmp_path.resolve()/"anchor.db") as remote:
            journal = PublicationJournal(local, BINDING, supplied_fixture_check)
            genesis = journal.commission_supplied_seed(SEED)
            anchor = AnchorLedger(remote, BINDING)
            anchor.commission(genesis)
            journal.prepare(snapshot(genesis))

            def exchange(wire):
                committed = anchor.handle(wire, "gateway-test")
                attempt = AnchorReceiptAttempt(wire, BINDING, trust, 10, 0, genesis)
                return attempt, sign_anchor_fixture(committed,trust,key)
            yield journal, local, genesis, exchange


def read_request(challenge=b"R"*32):
    return enc({0:"NBSR-Connector-Anchor-Request-review1", 1:1,
                2:BINDING.context, 3:BINDING.namespace, 4:"read", 5:challenge,
                6:None, 7:None, 8:None, 9:None, 10:None})


def test_lost_advance_response_reconciles_with_fresh_read(composition):
    from scripts.connector_publication_local import PublicationJournal
    journal, storage, genesis, exchange = composition
    exchange(journal.advance_request(b"Q"*32))  # Commit happened, response lost.
    restarted = PublicationJournal(storage, BINDING, supplied_fixture_check)
    attempt, signed = exchange(read_request())
    assert restarted.reconcile(attempt, signed, 20, 100, 101) == "FINALIZED_REQUIRES_FRESH_AUTHORITY"
    attempt, signed = exchange(read_request(b"S"*32))
    assert restarted.reconcile(attempt, signed, 20, 100, 101) == "MATCHED_REQUIRES_FRESH_AUTHORITY"
    with pytest.raises(AnchorRejected):
        restarted.advance_request(b"Z"*32)


def test_predecessor_read_keeps_exact_pending_for_retry(composition):
    journal, _, _, exchange = composition
    original = journal.advance_request(b"Q"*32)
    attempt, signed = exchange(read_request())
    assert journal.reconcile(attempt, signed, 20, 100, 101) == "RETRY_SAME_PENDING"
    assert journal.advance_request(b"Q"*32) == original
    attempt, signed = exchange(journal.advance_request(b"S"*32))
    assert journal.reconcile(attempt, signed, 20, 100, 101) == "FINALIZED_REQUIRES_FRESH_AUTHORITY"


def test_conflicting_anchor_cannot_finalize_pending(composition):
    from nbsr.protocol.cbor import decode_deterministic as dec
    journal, _, _, exchange = composition
    original = journal.advance_request(b"Q"*32)
    other = dec(original)
    other[6], other[10] = b"U"*32, b"X"*32
    exchange(enc(other))
    attempt, signed = exchange(read_request())
    with pytest.raises(AnchorRejected):
        journal.reconcile(attempt, signed, 20, 100, 101)
    assert journal.advance_request(b"Q"*32) == original


def test_negative_during_pending_survives_late_ack(composition):
    from scripts.inclusion_persistence import PRIMARY
    from nbsr.protocol.cbor import decode_deterministic as dec
    journal, storage, _, exchange = composition
    original = journal.advance_request(b"Q"*32)
    attempt, signed = exchange(original)
    negative = enc({0: "SUPPLIED-NEGATIVE-FIXTURE", 1: b"N"*32})
    journal.retain_supplied_negative(negative)
    journal.retain_supplied_negative(negative)
    assert journal.advance_request(b"Q"*32) == original
    seen = []
    def verify(raw, predecessor, deferred):
        seen.append(deferred)
    journal._verify = verify
    assert journal.reconcile(attempt, signed, 20, 100, 101) == "FINALIZED_REQUIRES_FRESH_AUTHORITY"
    assert seen == [(negative,)]
    with storage.exclusive():
        state = dec(storage.read(PRIMARY))
    assert state[4] is None and state[5] == [negative]
    assert state[3][0][1] == signed  # Retain the exact receipt bytes.


def test_revalidation_failure_keeps_pending(composition):
    journal, _, _, exchange = composition
    original = journal.advance_request(b"Q"*32)
    attempt, signed = exchange(original)
    def reject(*args):
        raise AnchorRejected("fixture validation failure")
    journal._verify = reject
    with pytest.raises(AnchorRejected):
        journal.reconcile(attempt, signed, 20, 100, 101)
    journal._verify = supplied_fixture_check
    assert journal.advance_request(b"Q"*32) == original


def test_write_failure_does_not_finalize_or_discard_pending(composition, monkeypatch):
    from scripts.inclusion_persistence import StorageUnavailable
    journal, storage, _, exchange = composition
    original = journal.advance_request(b"Q"*32)
    attempt, signed = exchange(original)
    replace = storage.replace
    def fail(*args):
        raise StorageUnavailable("injected write failure")
    monkeypatch.setattr(storage, "replace", fail)
    with pytest.raises(StorageUnavailable):
        journal.reconcile(attempt, signed, 20, 100, 101)
    monkeypatch.setattr(storage, "replace", replace)
    assert journal.advance_request(b"Q"*32) == original
    attempt, signed = exchange(read_request())
    assert journal.reconcile(attempt, signed, 20, 100, 101) == "FINALIZED_REQUIRES_FRESH_AUTHORITY"


def test_default_storage_and_missing_seed_do_not_bootstrap(tmp_path):
    from scripts.connector_publication_local import PublicationJournal
    from scripts.inclusion_persistence import StorageUnavailable
    with LocalHistoryStorage.create(tmp_path.resolve()/"default.db") as storage:
        with pytest.raises(AnchorRejected):
            PublicationJournal(storage, BINDING, supplied_fixture_check)
    with LocalHistoryStorage.create(tmp_path.resolve()/"empty.db", journal_mode="wal") as storage:
        journal = PublicationJournal(storage, BINDING, supplied_fixture_check)
        with pytest.raises(StorageUnavailable):
            journal.advance_request(b"Q"*32)


def test_finalized_transaction_cannot_be_reused(composition):
    journal, _, genesis, exchange = composition
    first = snapshot(genesis)
    attempt, signed = exchange(journal.advance_request(b"Q"*32))
    journal.reconcile(attempt, signed, 20, 100, 101)
    with pytest.raises(AnchorRejected):
        journal.prepare(snapshot(hashlib.sha256(first).digest(), sequence=2))


def test_capacity_failure_never_evicts_evidence(composition):
    from scripts.inclusion_persistence import PRIMARY
    from nbsr.protocol.errors import ProtocolViolation
    journal, storage, _, _ = composition
    for i in range(4):
        journal.retain_supplied_negative(enc({0:i, 1:b"X"*15000}))
    with storage.exclusive():
        before = storage.read(PRIMARY)
    with pytest.raises(ProtocolViolation):
        journal.retain_supplied_negative(enc({0:4, 1:b"X"*15000}))
    with storage.exclusive():
        assert storage.read(PRIMARY) == before


def test_bare_boolean_verdict_cannot_finalize(composition):
    journal, _, _, exchange = composition
    attempt, signed = exchange(journal.advance_request(b"Q"*32))
    journal._verify = lambda *args: True
    with pytest.raises(AnchorRejected):
        journal.reconcile(attempt, signed, 20, 100, 101)


def test_status_failure_allows_recovery_only_not_eligibility(composition):
    journal, _, _, exchange = composition
    attempt, signed = exchange(journal.advance_request(b"Q"*32))
    journal._status_failed = True
    assert journal.reconcile(attempt,signed,20,100,101) == "SCOPE_UNAVAILABLE_RECOVERY_ONLY"


def sign_anchor_fixture(committed, trust, key):
    from nbsr.protocol.cose import sign1
    body = {0:"NBSR-Connector-Anchor-Response-review1",1:1,
            2:trust.binding.context,3:trust.binding.namespace,4:committed.request_digest,
            5:committed.challenge,6:committed.status,7:committed.sequence,
            8:committed.digest,9:committed.transaction,10:100,11:120}
    return sign1(enc(body),trust.kid,key)


PUBLICATION_CRASH_PROGRAM = r"""
import os, sys, runpy, shutil, hashlib
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from nbsr.protocol.cbor import encode_deterministic as enc, decode_deterministic as dec
from nbsr.protocol.cose import sign1
from scripts.connector_anchor_local import AnchorLedger, AnchorReceiptAttempt, SuppliedAnchorTrust
from scripts.connector_publication_local import PublicationJournal
from scripts.connector_status_history import SuppliedStatusTrust, commitment
from scripts.local_history_sqlite import LocalHistoryStorage
helpers = runpy.run_path("tests/federation/test_connector_publication_local.py")
binding, seed = helpers["BINDING"], helpers["SEED"]
root, stage = Path(sys.argv[1]), sys.argv[2]
key = Ed25519PrivateKey.from_private_bytes(bytes([1])*32)
status_key = Ed25519PrivateKey.from_private_bytes(bytes([2])*32)
trust = SuppliedAnchorTrust(binding,b"anchor-test",key.public_key(),90,200)
status_trust = SuppliedStatusTrust(binding.context,b"G"*32,1,b"status",status_key.public_key(),90,200)
local = LocalHistoryStorage.create(root/"gateway.db",journal_mode="wal")
journal = PublicationJournal(local,binding,helpers["supplied_fixture_check"])
genesis = journal.commission_supplied_seed(seed)
journal.commission_status(status_trust)
remote = LocalHistoryStorage.create(root/"anchor.db")
anchor = AnchorLedger(remote,binding)
anchor.commission(genesis)
local.close()
shutil.copyfile(root/"gateway.db",root/"old-gateway.db")
local = LocalHistoryStorage.open(root/"gateway.db",journal_mode="wal")
local._db.execute("PRAGMA wal_autocheckpoint=0")
journal = PublicationJournal(local,binding,helpers["supplied_fixture_check"])
base = [1,100,[],[]]
query = enc({0:"NBSR-Connector-Status-Query-review1",1:1,2:binding.context,3:status_trust.grant,
             4:b"Q"*32,5:1,6:commitment(base,status_trust)})
reply = {0:"NBSR-Connector-Status-History-review1",1:1,2:hashlib.sha256(query).digest(),
         3:b"Q"*32,4:binding.context,5:status_trust.grant,6:1,7:[base,[2,101,[],[]]],8:[],9:101,10:120}
journal.apply_status_history(query,sign1(enc(reply),status_trust.kid,status_key),status_trust,101,102)
if stage == "before_pending": os._exit(30)
journal.prepare(helpers["snapshot"](genesis))
if stage == "after_pending": os._exit(31)
wire = journal.advance_request(b"Q"*32)
committed = anchor.handle(wire,binding.gateway_id)
if stage == "after_anchor": os._exit(32)
signed = helpers["sign_anchor_fixture"](committed,trust,key)
attempt = AnchorReceiptAttempt(wire,binding,trust,10,0,genesis)
assert journal.reconcile(attempt,signed,20,100,101) == "FINALIZED_REQUIRES_FRESH_AUTHORITY"
os._exit(33)
"""


def run_publication_crash(root,stage):
    import subprocess
    import sys
    from pathlib import Path
    expected = {"before_pending":30,"after_pending":31,"after_anchor":32,"after_finalized":33}
    result = subprocess.run([sys.executable,"-B","-c",PUBLICATION_CRASH_PROGRAM,str(root),stage],
                            cwd=Path(__file__).resolve().parents[2],capture_output=True,text=True,timeout=10)
    assert result.returncode == expected[stage],result.stderr
    wal = root/"gateway.db-wal"
    assert wal.exists() and wal.stat().st_size > 0


def reopened_crash_read(root):
    from contextlib import ExitStack
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from scripts.connector_anchor_local import AnchorLedger,AnchorReceiptAttempt,SuppliedAnchorTrust
    from scripts.connector_publication_local import PublicationJournal
    from nbsr.protocol.cbor import decode_deterministic as dec
    with ExitStack() as stack:
        local = stack.enter_context(LocalHistoryStorage.open(root/"gateway.db",journal_mode="wal"))
        remote = stack.enter_context(LocalHistoryStorage.open(root/"anchor.db"))
        journal = PublicationJournal(local,BINDING,supplied_fixture_check)
        key = Ed25519PrivateKey.from_private_bytes(bytes([1])*32)
        trust = SuppliedAnchorTrust(BINDING,b"anchor-test",key.public_key(),90,200)
        genesis = hashlib.sha256(enc(["NBSR-Connector-Anchor-Genesis-review1",1,BINDING.context,dec(SEED)])).digest()
        wire = read_request(b"R"*32)
        committed = AnchorLedger(remote,BINDING).handle(wire,BINDING.gateway_id)
        signed = sign_anchor_fixture(committed,trust,key)
        attempt = AnchorReceiptAttempt(wire,BINDING,trust,10,0,genesis)
        return journal.reconcile(attempt,signed,20,100,101)


@pytest.mark.parametrize("stage,expected", [
    ("before_pending","MATCHED_REQUIRES_FRESH_AUTHORITY"),
    ("after_pending","RETRY_SAME_PENDING"),
    ("after_anchor","FINALIZED_REQUIRES_FRESH_AUTHORITY"),
    ("after_finalized","MATCHED_REQUIRES_FRESH_AUTHORITY"),
])
def test_real_process_exit_across_publication_boundaries(tmp_path,stage,expected):
    root = tmp_path.resolve()
    run_publication_crash(root,stage)
    assert reopened_crash_read(root) == expected
    # Close/reopen verification releases all exact test-owned database handles.
    for name in ("gateway.db","anchor.db"):
        (root/name).rename(root/(name+".recovered"))


def test_restored_valid_local_database_cannot_override_newer_anchor(tmp_path):
    import shutil
    from scripts.inclusion_persistence import PRIMARY,WATERMARK
    root = tmp_path.resolve()
    run_publication_crash(root,"after_finalized")
    with LocalHistoryStorage.open(root/"gateway.db",journal_mode="wal") as storage:
        with storage.exclusive():
            newest = (storage.read(PRIMARY),storage.read(WATERMARK))
    assert not (root/"gateway.db-wal").exists() and not (root/"gateway.db-shm").exists()
    shutil.copyfile(root/"old-gateway.db",root/"gateway.db")
    with LocalHistoryStorage.open(root/"gateway.db",journal_mode="wal") as storage:
        with storage.exclusive():
            restored = (storage.read(PRIMARY),storage.read(WATERMARK))
    assert all(old != new for old,new in zip(restored,newest,strict=True))
    with pytest.raises(AnchorRejected):
        reopened_crash_read(root)
