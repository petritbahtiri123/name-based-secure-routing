"""Real local SQLite transactions; supplied identities are not authenticated TLS."""
from contextlib import contextmanager
import pytest

from scripts.connector_anchor_local import AnchorBinding, AnchorLedger, AnchorRejected
from scripts.local_history_sqlite import LocalHistoryStorage
from scripts.inclusion_persistence import PRIMARY, StorageUnavailable
from nbsr.protocol.cbor import encode_deterministic as enc


BINDING = AnchorBinding(b"I" * 32, b"C" * 32, b"N" * 32, b"S" * 32, "gateway-test")
GENESIS = b"G" * 32


def request(op="advance", **changes):
    value = {0: "NBSR-Connector-Anchor-Request-review1", 1: 1, 2: b"C" * 32,
             3: b"N" * 32, 4: op, 5: b"Q" * 32, 6: b"T" * 32,
             7: 0, 8: GENESIS, 9: 1, 10: b"D" * 32}
    if op == "read":
        value.update({i: None for i in range(6, 11)})
    value.update({int(k): v for k, v in changes.items()})
    return enc(value)


def test_missing_state_cannot_bootstrap_during_read(tmp_path):
    with LocalHistoryStorage.create(tmp_path.resolve() / "anchor.db") as storage:
        ledger = AnchorLedger(storage, BINDING)
        with pytest.raises(StorageUnavailable):
            ledger.handle(request("read"), "gateway-test")
        with storage.exclusive():
            assert storage.read(PRIMARY) is None


def test_commit_restart_duplicate_and_conflict(tmp_path):
    path = tmp_path.resolve() / "anchor.db"
    with LocalHistoryStorage.create(path) as storage:
        ledger = AnchorLedger(storage, BINDING)
        ledger.commission(GENESIS)
        result = ledger.handle(request(), "gateway-test")
        assert (result.status, result.sequence, result.digest) == ("advanced", 1, b"D" * 32)
    with LocalHistoryStorage.open(path) as storage:
        ledger = AnchorLedger(storage, BINDING)
        retry = ledger.handle(request(**{"5": b"R" * 32}), "gateway-test")
        assert retry.status == "duplicate" and retry.challenge == b"R" * 32
        assert retry.request_digest != result.request_digest
        assert ledger.handle(request(**{"10": b"X" * 32}), "gateway-test").status == "conflict"
        assert ledger.handle(request(**{"8": b"X" * 32}), "gateway-test").status == "conflict"
        assert ledger.handle(request("read"), "gateway-test").digest == b"D" * 32


def test_stale_writer_cannot_overwrite_committed_successor(tmp_path):
    path = tmp_path.resolve() / "anchor.db"
    with LocalHistoryStorage.create(path) as first, LocalHistoryStorage.open(path) as second:
        a, b = AnchorLedger(first, BINDING), AnchorLedger(second, BINDING)
        a.commission(GENESIS)
        assert a.handle(request(), "gateway-test").status == "advanced"
        assert b.handle(request(**{"6": b"U" * 32, "10": b"E" * 32}), "gateway-test").status == "conflict"
        assert b.handle(request(**{"6": b"U" * 32, "7": 1, "8": b"D" * 32, "9": 2, "10": b"E" * 32}), "gateway-test").status == "advanced"


@pytest.mark.parametrize("changes", [
    {"7": True}, {"9": 0}, {"9": 2}, {"3": b"X" * 32}, {"11": None}, {"6": None},
    {"1": True}, {"4": "reset"}, {"5": b"short"}, {"7": (1 << 64) - 1, "9": 0},
])
def test_malformed_or_wrong_namespace_leaves_state_unchanged(tmp_path, changes):
    with LocalHistoryStorage.create(tmp_path.resolve() / "anchor.db") as storage:
        ledger = AnchorLedger(storage, BINDING)
        ledger.commission(GENESIS)
        with pytest.raises(AnchorRejected):
            ledger.handle(request(**changes), "gateway-test")
        assert ledger.handle(request("read"), "gateway-test").sequence == 0


def test_identity_and_existing_store_cannot_be_recommissioned(tmp_path):
    with LocalHistoryStorage.create(tmp_path.resolve() / "anchor.db") as storage:
        ledger = AnchorLedger(storage, BINDING)
        ledger.commission(GENESIS)
        with pytest.raises(AnchorRejected):
            ledger.handle(request(), "different-gateway")
        with pytest.raises(StorageUnavailable):
            ledger.commission(b"X" * 32)


def test_commit_error_does_not_return_positive_receipt(tmp_path, monkeypatch):
    with LocalHistoryStorage.create(tmp_path.resolve() / "anchor.db") as storage:
        ledger = AnchorLedger(storage, BINDING)
        ledger.commission(GENESIS)
        def fail(*args):
            raise StorageUnavailable("injected write failure")
        monkeypatch.setattr(storage, "replace", fail)
        with pytest.raises(StorageUnavailable):
            ledger.handle(request(), "gateway-test")
        assert ledger.handle(request("read"), "gateway-test").sequence == 0


def test_commit_then_lost_completion_recovers_only_as_exact_duplicate(tmp_path, monkeypatch):
    with LocalHistoryStorage.create(tmp_path.resolve() / "anchor.db") as storage:
        ledger = AnchorLedger(storage, BINDING)
        ledger.commission(GENESIS)
        original = storage.exclusive

        @contextmanager
        def commit_then_fail():
            with original():
                yield
            raise StorageUnavailable("completion lost after commit")

        monkeypatch.setattr(storage, "exclusive", commit_then_fail)
        with pytest.raises(StorageUnavailable):
            ledger.handle(request(), "gateway-test")
        monkeypatch.setattr(storage, "exclusive", original)
        assert ledger.handle(request(**{"5": b"R" * 32}), "gateway-test").status == "duplicate"


def test_contending_writer_and_swapped_binding_fail_closed(tmp_path):
    path = tmp_path.resolve() / "anchor.db"
    with LocalHistoryStorage.create(path) as first, LocalHistoryStorage.open(path) as second:
        a, b = AnchorLedger(first, BINDING), AnchorLedger(second, BINDING)
        a.commission(GENESIS)
        with first.exclusive(), pytest.raises(StorageUnavailable):
            b.handle(request(), "gateway-test")
        other = AnchorBinding(b"I" * 32, b"C" * 32, b"N" * 32, b"X" * 32, "gateway-test")
        with pytest.raises(StorageUnavailable):
            AnchorLedger(second, other).handle(request("read"), "gateway-test")
        assert a.handle(request("read"), "gateway-test").sequence == 0


def test_signed_receipt_binds_committed_ledger_and_is_single_use(tmp_path):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from nbsr.protocol.cose import sign1
    from scripts.connector_anchor_local import AnchorReceiptAttempt, SuppliedAnchorTrust

    key = Ed25519PrivateKey.from_private_bytes(bytes([1]) * 32)
    trust = SuppliedAnchorTrust(BINDING, b"anchor-test", key.public_key(), 90, 200)
    wire = request()
    with LocalHistoryStorage.create(tmp_path.resolve() / "anchor.db") as storage:
        ledger = AnchorLedger(storage, BINDING)
        ledger.commission(GENESIS)
        committed = ledger.handle(wire, "gateway-test")
    payload = {0: "NBSR-Connector-Anchor-Response-review1", 1: 1,
               2: BINDING.context, 3: BINDING.namespace,
               4: committed.request_digest, 5: committed.challenge,
               6: committed.status, 7: committed.sequence, 8: committed.digest,
               9: committed.transaction, 10: 100, 11: 120}
    signed = sign1(enc(payload), b"anchor-test", key)
    attempt = AnchorReceiptAttempt(wire, BINDING, trust, 10, 0, GENESIS)
    assert attempt.accept(signed, 20, 100, 101) == committed
    with pytest.raises(AnchorRejected):
        attempt.accept(signed, 21, 100, 101)


@pytest.fixture
def receipt_case():
    import hashlib
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from nbsr.protocol.cose import sign1
    from scripts.connector_anchor_local import AnchorReceiptAttempt, SuppliedAnchorTrust
    key = Ed25519PrivateKey.from_private_bytes(bytes([1]) * 32)
    trust = SuppliedAnchorTrust(BINDING, b"anchor-test", key.public_key(), 90, 200)
    wire = request()
    body = {0: "NBSR-Connector-Anchor-Response-review1", 1: 1,
            2: BINDING.context, 3: BINDING.namespace, 4: hashlib.sha256(wire).digest(),
            5: b"Q" * 32, 6: "advanced", 7: 1, 8: b"D" * 32, 9: b"T" * 32,
            10: 100, 11: 120}

    def signed(changes=None, kid=b"anchor-test", signing_key=key):
        return sign1(enc(body | (changes or {})), kid, signing_key)

    def attempt(**changes):
        args = dict(wire=wire, binding=BINDING, trust=trust, started_us=10,
                    retained_sequence=0, retained_digest=GENESIS)
        return AnchorReceiptAttempt(**(args | changes))
    return signed, attempt, trust


@pytest.mark.parametrize("changes", [
    {0: "wrong-domain"}, {1: True}, {2: b"X" * 32}, {3: b"X" * 32},
    {4: b"X" * 32}, {5: b"R" * 32}, {6: "current"}, {6: "unknown"},
    {7: True}, {7: 0, 8: GENESIS, 9: None}, {8: b"X" * 32}, {9: None},
    {9: b"U" * 32}, {10: 102}, {10: True}, {11: 101}, {11: 100},
    {11: 253402300800}, {12: None},
])
def test_signed_but_invalid_receipt_cannot_advance(receipt_case, changes):
    signed, make_attempt, _ = receipt_case
    attempt = make_attempt()
    with pytest.raises(AnchorRejected):
        attempt.accept(signed(changes), 20, 100, 101)
    # Rejection does not consume a valid response or reset the original deadline.
    assert attempt.accept(signed(), 30, 100, 101).status == "advanced"


def test_receipt_signature_scope_and_role_are_independently_pinned(receipt_case):
    from dataclasses import replace
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    signed, make_attempt, trust = receipt_case
    wrong = Ed25519PrivateKey.from_private_bytes(bytes([2]) * 32)
    for wire in (signed(kid=b"other"), signed(signing_key=wrong), signed()[:-1] + b"X"):
        with pytest.raises(AnchorRejected):
            make_attempt().accept(wire, 20, 100, 101)
    for changes in ({"role": "publisher"}, {"kid": b""}, {"not_before": True}):
        with pytest.raises(AnchorRejected):
            replace(trust, **changes)
    other = replace(BINDING, scope_digest=b"X" * 32)
    with pytest.raises(AnchorRejected):
        make_attempt(trust=replace(trust, binding=other))
    for changes in ({"not_before": 101}, {"expires_at": 101}):
        with pytest.raises(AnchorRejected):
            make_attempt(trust=replace(trust, **changes)).accept(signed(), 20, 100, 101)


@pytest.mark.parametrize("bad_now", [9, 3_000_011, True])
def test_attempt_clock_failure_permanently_closes(receipt_case, bad_now):
    signed, make_attempt, _ = receipt_case
    attempt = make_attempt()
    with pytest.raises(AnchorRejected):
        attempt.accept(signed(), bad_now, 100, 101)
    with pytest.raises(AnchorRejected):
        attempt.accept(signed(), 20, 100, 101)


def test_invalid_response_cannot_reset_clock_or_deadline(receipt_case):
    signed, make_attempt, _ = receipt_case
    attempt = make_attempt()
    with pytest.raises(AnchorRejected):
        attempt.accept(signed({5: b"R" * 32}), 2_000_000, 100, 101)
    with pytest.raises(AnchorRejected):
        attempt.accept(signed(), 1_999_999, 100, 101)
    with pytest.raises(AnchorRejected):
        attempt.accept(signed(), 2_000_001, 100, 101)
    assert make_attempt().accept(signed(), 3_000_010, 100, 101).status == "advanced"


@pytest.mark.parametrize("floor", [(2, b"E" * 32), (1, b"X" * 32)])
def test_valid_signature_does_not_authorize_retained_floor_rollback(receipt_case, floor):
    signed, make_attempt, _ = receipt_case
    with pytest.raises(AnchorRejected):
        make_attempt(retained_sequence=floor[0], retained_digest=floor[1]).accept(signed(), 20, 100, 101)


def test_conflict_is_preserved_and_read_cannot_accept_advance(receipt_case):
    import hashlib
    signed, make_attempt, _ = receipt_case
    result = make_attempt().accept(signed({6: "conflict", 7: 2, 8: b"E" * 32, 9: b"U" * 32}), 20, 100, 101)
    assert result.status == "conflict" and result.sequence == 2
    read = request("read")
    changes = {4: hashlib.sha256(read).digest(), 6: "current", 7: 0, 8: GENESIS, 9: None}
    assert make_attempt(wire=read).accept(signed(changes), 20, 100, 101).sequence == 0
    with pytest.raises(AnchorRejected):
        make_attempt(wire=read).accept(signed(changes | {6: "advanced"}), 20, 100, 101)
    with pytest.raises(AnchorRejected):
        make_attempt(wire=request(**{"5": b"R" * 32})).accept(signed(), 20, 100, 101)


@pytest.mark.parametrize("window", [(True, 101), (102, 101), (100, 103), (-1, 0), (100, 253402300800)])
def test_receipt_rejects_invalid_supplied_time_interval(receipt_case, window):
    signed, make_attempt, _ = receipt_case
    with pytest.raises(AnchorRejected):
        make_attempt().accept(signed(), 20, *window)


def test_exact_duplicate_receipt_is_accepted_without_reapplying_commit(receipt_case):
    signed, make_attempt, _ = receipt_case
    result = make_attempt(retained_sequence=1, retained_digest=b"D" * 32).accept(
        signed({6: "duplicate"}), 20, 100, 101)
    assert result.status == "duplicate" and result.sequence == 1
