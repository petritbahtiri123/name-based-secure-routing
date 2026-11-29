"""Signed history under supplied status trust; not deployed authorization."""
import hashlib
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from nbsr.protocol.cbor import encode_deterministic as enc, decode_deterministic as dec
from nbsr.protocol.cose import sign1
from scripts.connector_status_history import SuppliedStatusTrust, RetainedStatus, commitment, verify_history


@pytest.fixture
def status_case():
    key = Ed25519PrivateKey.from_private_bytes(bytes([1])*32)
    trust = SuppliedStatusTrust(b"C"*32, b"G"*32, 1, b"status", key.public_key(), 90, 200)
    base = [1, 100, [], []]
    state = RetainedStatus(enc(base), ())
    withdrawal = {0:"NBSR-Connector-Publisher-Withdrawal-review1", 1:1,
                  2:trust.context, 3:trust.grant, 4:1, 5:2,
                  6:commitment(base, trust), 7:105, 8:101, 9:103, 10:"withdraw"}

    def artifact(value):
        ref = ["connector-authority-contract-review1",3,hashlib.sha256(enc(value)).digest()]
        return {0:ref, 1:sign1(enc(value), trust.kid, key)}

    original = artifact(withdrawal)
    future = [2, 101, [], [original[0]]]

    def exchange(retained, rows, now, artifacts=None, changes=None, request_changes=None, trust_override=None, deliver=None):
        row = dec(retained.row)
        query = {0:"NBSR-Connector-Status-Query-review1",1:1,2:trust.context,
                 3:trust.grant,4:bytes([now])*32,5:row[0],6:commitment(row,trust)}
        request = enc(query | (request_changes or {}))
        reply = {0:"NBSR-Connector-Status-History-review1",1:1,2:hashlib.sha256(request).digest(),
                 3:bytes([now])*32,4:trust.context,5:trust.grant,6:1,7:rows,
                 8:[original] if artifacts is None else artifacts,9:now,10:now+20}
        signed = sign1(enc(reply | (changes or {})), trust.kid,key)
        selected = trust if trust_override is None else trust_override
        if deliver is not None:
            return deliver(request, signed, selected, now, now+1)
        return verify_history(request, signed, selected,retained,now,now+1)
    return state, base, future, withdrawal, artifact, exchange


def test_future_withdrawal_survives_signature_expiry_and_becomes_effective(status_case):
    state, base, future, _, _, exchange = status_case
    retained = exchange(state, [base,future],101)
    effective = [3,105,future[3],[]]
    result = exchange(retained, [future,effective],105)
    assert result.row == enc(effective)
    assert result.artifacts == retained.artifacts
    assert exchange(result, [effective], 106) == result


def test_conflicting_same_revision_payload_is_distinct_failure(status_case):
    from scripts.connector_status_history import StatusConflict
    state, base, _, withdrawal, artifact, exchange = status_case
    artifacts = sorted([artifact(withdrawal), artifact(withdrawal | {7:106})], key=lambda a:enc(a[0]))
    future = [2,101,[],[a[0] for a in artifacts]]
    with pytest.raises(StatusConflict):
        exchange(state, [base,future],101,artifacts)


@pytest.mark.parametrize("changes", [{1:True},{2:b"X"*32},{3:b"X"*32},{4:b"X"*32},
    {5:b"X"*32},{6:True},{6:2},{9:103},{10:102},{10:132},{11:None}])
def test_wrong_history_binding_or_validity_rejects(status_case, changes):
    state, base, future, _, _, exchange = status_case
    with pytest.raises(ValueError):
        exchange(state,[base,future],101,changes=changes)


@pytest.mark.parametrize("changes", [{2:b"X"*32},{3:b"X"*32},{4:2},{5:3},
    {6:b"X"*32},{8:103,9:110},{9:102},{10:"authorize"},{11:None}])
def test_new_withdrawal_requires_its_exact_introduction_and_validity(status_case, changes):
    state, base, _, withdrawal, artifact, exchange = status_case
    obj = artifact(withdrawal | changes)
    future = [2,101,[],[obj[0]]]
    with pytest.raises(ValueError):
        exchange(state,[base,future],101,[obj])


def test_no_gap_cut_regression_or_missing_artifact(status_case):
    state, base, future, _, _, exchange = status_case
    for rows in ([future], [base,[3,*future[1:]]], [base,[2,99,[],future[3]]]):
        with pytest.raises(ValueError):
            exchange(state,rows,101)
    with pytest.raises(ValueError):
        exchange(state,[base,future],101,[])
    with pytest.raises(ValueError):
        exchange(state,[base,future],101,request_changes={6:b"X"*32})


def test_retained_negative_cannot_disappear_or_move_backwards(status_case):
    state, base, future, _, _, exchange = status_case
    retained = exchange(state,[base,future],101)
    for row in ([3,102,[],[]], [3,102,future[3],[]], [3,105,[],future[3]]):
        with pytest.raises(ValueError):
            exchange(retained,[future,row],102 if row[1] == 102 else 105)
    effective = [3,105,future[3],[]]
    retained = exchange(retained,[future,effective],105)
    with pytest.raises(ValueError):
        exchange(retained,[effective,[4,106,[],future[3]]],106)


def test_newly_seen_expired_withdrawal_is_not_retained_history(status_case):
    state, base, future, _, _, exchange = status_case
    with pytest.raises(ValueError):
        exchange(state,[base,future,[3,105,future[3],[]]],105)


def test_status_role_key_and_issue_validity_are_pinned(status_case):
    from nbsr.protocol.errors import ProtocolViolation
    state, base, _, _, _, exchange = status_case
    wrong = Ed25519PrivateKey.from_private_bytes(bytes([2])*32)
    trust = SuppliedStatusTrust(b"C"*32, b"G"*32, 1, b"status", wrong.public_key(), 90, 200)
    with pytest.raises(ProtocolViolation):
        exchange(state,[base],101,[],trust_override=trust)
    right = Ed25519PrivateKey.from_private_bytes(bytes([1])*32)
    trust = SuppliedStatusTrust(b"C"*32, b"G"*32, 1, b"status", right.public_key(), 101, 200)
    with pytest.raises(ValueError):
        exchange(state,[base],101,[],changes={9:100},trust_override=trust)
    with pytest.raises(ValueError):
        SuppliedStatusTrust(b"C"*32,b"G"*32,1,b"status",right.public_key(),90,200,role="publisher")


@pytest.fixture
def status_journal(tmp_path):
    from scripts.connector_anchor_local import AnchorBinding
    from scripts.connector_publication_local import PublicationJournal
    from scripts.local_history_sqlite import LocalHistoryStorage
    binding = AnchorBinding(b"I"*32,b"C"*32,b"N"*32,b"S"*32,"gateway-test")
    key = Ed25519PrivateKey.from_private_bytes(bytes([1])*32)
    trust = SuppliedStatusTrust(b"C"*32,b"G"*32,1,b"status",key.public_key(),90,200)
    path = tmp_path.resolve()/"status-journal.db"
    with LocalHistoryStorage.create(path,journal_mode="wal") as storage:
        journal = PublicationJournal(storage,binding,lambda *args: None)
        journal.commission_supplied_seed(enc({0:[],1:[],2:[],3:[b"Z"*32,1,1,100]}))
        journal.commission_status(trust)
        yield journal, storage, path, trust, binding


def test_verified_history_and_deferred_bytes_survive_reopen(status_case,status_journal):
    from scripts.connector_publication_local import PublicationJournal
    from scripts.local_history_sqlite import LocalHistoryStorage
    from scripts.inclusion_persistence import PRIMARY
    state, base, future, _, _, exchange = status_case
    journal, storage, path, trust, binding = status_journal
    retained = exchange(state,[base,future],101,deliver=journal.apply_status_history)
    storage.close()
    with LocalHistoryStorage.open(path,journal_mode="wal") as reopened:
        restarted = PublicationJournal(reopened,binding,lambda *args: None)
        assert restarted.read_status(trust) == retained
        assert not restarted.status_unavailable()
        with reopened.exclusive():
            saved = dec(reopened.read(PRIMARY))
        assert len(saved[5]) == 1
        assert dec(saved[5][0])[1] == retained.artifacts[0][1]


def test_conflict_latch_survives_restart_and_valid_reply(status_case,status_journal):
    from scripts.connector_status_history import StatusConflict
    from scripts.connector_publication_local import PublicationJournal
    from scripts.local_history_sqlite import LocalHistoryStorage
    state, base, _, withdrawal, artifact, exchange = status_case
    journal, storage, path, trust, binding = status_journal
    artifacts = sorted([artifact(withdrawal), artifact(withdrawal | {7:106})], key=lambda a:enc(a[0]))
    with pytest.raises(StatusConflict):
        exchange(state,[base,[2,101,[],[a[0] for a in artifacts]]],101,artifacts,deliver=journal.apply_status_history)
    assert journal.status_unavailable()
    storage.close()
    with LocalHistoryStorage.open(path,journal_mode="wal") as reopened:
        restarted = PublicationJournal(reopened,binding,lambda *args: None)
        assert restarted.status_unavailable()
        with pytest.raises(StatusConflict):
            exchange(state,[base],101,[],deliver=restarted.apply_status_history)
        assert restarted.status_unavailable()
        assert restarted.read_status(trust) == state


def test_status_companion_write_failure_rolls_back_both_slots(status_case,status_journal,monkeypatch):
    from scripts.inclusion_persistence import PRIMARY, WATERMARK, StorageUnavailable
    state, base, future, _, _, exchange = status_case
    journal, storage, _, _, _ = status_journal
    with storage.exclusive():
        before = (storage.read(PRIMARY), storage.read(WATERMARK))
    replace = storage.replace
    def fail(name, data):
        if name == WATERMARK:
            raise StorageUnavailable("injected companion failure")
        replace(name,data)
    monkeypatch.setattr(storage,"replace",fail)
    with pytest.raises(StorageUnavailable):
        exchange(state,[base,future],101,deliver=journal.apply_status_history)
    with storage.exclusive():
        assert (storage.read(PRIMARY),storage.read(WATERMARK)) == before
    assert journal.status_unavailable()


def test_malformed_history_cannot_create_conflict_latch(status_case,status_journal):
    state, base, future, _, _, exchange = status_case
    journal, _, _, trust, _ = status_journal
    with pytest.raises(ValueError):
        exchange(state,[base,future],101,changes={3:b"X"*32},deliver=journal.apply_status_history)
    assert not journal.status_unavailable()
    assert journal.read_status(trust) == state


def test_status_cannot_be_recommissioned_or_rebound(status_journal):
    from dataclasses import replace
    journal, _, _, trust, _ = status_journal
    with pytest.raises(ValueError):
        journal.commission_status(trust)
    for other in (replace(trust,grant=b"X"*32),replace(trust,epoch=2),replace(trust,context=b"X"*32)):
        with pytest.raises(ValueError):
            journal.read_status(other)


def test_lost_commit_completion_never_reports_success(status_case,status_journal,monkeypatch):
    from contextlib import contextmanager
    from scripts.inclusion_persistence import StorageUnavailable
    state, base, future, _, _, exchange = status_case
    journal, storage, _, trust, _ = status_journal
    original = storage.exclusive
    @contextmanager
    def commit_then_fail():
        with original():
            yield
        raise StorageUnavailable("completion lost after real commit")
    monkeypatch.setattr(storage,"exclusive",commit_then_fail)
    with pytest.raises(StorageUnavailable):
        exchange(state,[base,future],101,deliver=journal.apply_status_history)
    monkeypatch.setattr(storage,"exclusive",original)
    assert journal.status_unavailable()
    assert journal.read_status(trust).row == enc(future)


def test_publisher_effect_boundary_retains_original_time(status_case,status_journal):
    state, base, future, _, _, exchange = status_case
    journal, _, _, trust, _ = status_journal
    exchange(state,[base,future],101,deliver=journal.apply_status_history)
    before = journal.poll_publisher_effects(trust,104,104)
    assert not before.blocks_new_use and before.due == () and before.next_effective == 105
    uncertain = journal.poll_publisher_effects(trust,104,105)
    assert uncertain.blocks_new_use and uncertain.due == ()
    due = journal.poll_publisher_effects(trust,105,105)
    assert due.blocks_new_use and due.due == ((enc(future[3][0]),105),)
    assert due.next_effective is None
    late = journal.poll_publisher_effects(trust,110,110)
    assert late.due == due.due


def test_publisher_gate_preserves_existing_model_work(status_case,status_journal):
    from dataclasses import replace
    from types import SimpleNamespace
    from nbsr.connector_control_model import Binding, CompletionGrace, Model, Permission
    state, base, future, _, _, exchange = status_case
    journal, _, _, trust, _ = status_journal
    exchange(state,[base,future],101,deliver=journal.apply_status_history)
    binding = Binding("connector","service","gateway","operator","issuer",3,"register")
    permission = Permission(binding,200,200,CompletionGrace("existing-model-fixture",30))
    clock = SimpleNamespace(now=101)
    def verifier(bound, session, now):
        assert bound == binding
        observation = journal.poll_publisher_effects(trust,now,now)
        return replace(permission,new_use=permission.new_use and not observation.blocks_new_use)
    model = Model(binding,verifier,lambda:clock.now,lease=8,attempts=3,retry_delay=2)
    transport = SimpleNamespace(session=object(),closed=False)
    transport.close = lambda: setattr(transport,"closed",True)
    owner = model.begin(transport,binding)
    assert model.authenticate(owner)
    ticket = model.register(owner)
    assert model.confirm(owner,ticket)
    work = model.admit_work(owner,deadline=108)
    assert work is not None
    clock.now = 105
    assert model.select() is None
    assert not work.cancelled and work.drain_started is None and work.deadline == 108
    assert owner.phase == "ready" and not transport.closed
    clock.now = 107
    model.finish_work(work)
    assert work.completed and not work.cancelled
    assert model.admit_work(owner,deadline=108) is None
    model.stop(owner)
    assert model.health()["owned"] == 0


def test_effect_marker_survives_restart_without_resetting_boundary(status_case,status_journal):
    from scripts.connector_publication_local import PublicationJournal
    from scripts.local_history_sqlite import LocalHistoryStorage
    state, base, future, _, _, exchange = status_case
    journal, storage, path, trust, binding = status_journal
    exchange(state,[base,future],101,deliver=journal.apply_status_history)
    due = journal.poll_publisher_effects(trust,110,110)
    storage.close()
    with LocalHistoryStorage.open(path,journal_mode="wal") as reopened:
        restarted = PublicationJournal(reopened,binding,lambda *args: None)
        # Even an earlier injected restart sample cannot erase an observed effect.
        retained = restarted.poll_publisher_effects(trust,104,104)
        assert retained.blocks_new_use and retained.due == due.due
        assert all(effective == 105 for _,effective in retained.due)


@pytest.mark.parametrize("window", [(True,105),(104,107),(106,105),(103,103)])
def test_invalid_or_backward_effect_clock_latches_new_use_off(status_case,status_journal,window):
    state, base, future, _, _, exchange = status_case
    journal, _, _, trust, _ = status_journal
    exchange(state,[base,future],101,deliver=journal.apply_status_history)
    journal.poll_publisher_effects(trust,104,104)
    with pytest.raises(ValueError):
        journal.poll_publisher_effects(trust,*window)
    assert journal.status_unavailable()
    assert journal.poll_publisher_effects(trust,104,104).blocks_new_use


def test_effect_persistence_failure_cannot_report_dispatch(status_case,status_journal,monkeypatch):
    from scripts.inclusion_persistence import StorageUnavailable
    state, base, future, _, _, exchange = status_case
    journal, storage, _, trust, _ = status_journal
    exchange(state,[base,future],101,deliver=journal.apply_status_history)
    original = storage.replace
    def fail(*args):
        raise StorageUnavailable("injected marker write failure")
    monkeypatch.setattr(storage,"replace",fail)
    with pytest.raises(StorageUnavailable):
        journal.poll_publisher_effects(trust,105,105)
    assert journal.status_unavailable()
    monkeypatch.setattr(storage,"replace",original)
    result = journal.poll_publisher_effects(trust,106,106)
    assert result.blocks_new_use and result.due == ((enc(future[3][0]),105),)


def test_poll_rejects_tampered_retained_signature(status_case,status_journal):
    from scripts.inclusion_persistence import WATERMARK
    from nbsr.protocol.errors import ProtocolViolation
    state, base, future, _, _, exchange = status_case
    journal, storage, _, trust, _ = status_journal
    exchange(state,[base,future],101,deliver=journal.apply_status_history)
    with storage.exclusive():
        record = dec(storage.read(WATERMARK))
        wire = record[4][0][1]
        record[4][0][1] = wire[:-1] + bytes([wire[-1]^1])
        storage.replace(WATERMARK,enc(record))
    with pytest.raises(ProtocolViolation):
        journal.poll_publisher_effects(trust,105,105)
    assert journal.status_unavailable()


def test_expired_status_role_cannot_erase_retained_effect(status_case,status_journal):
    state, base, future, _, _, exchange = status_case
    journal, _, _, trust, _ = status_journal
    exchange(state,[base,future],101,deliver=journal.apply_status_history)
    result = journal.poll_publisher_effects(trust,201,201)
    assert result.blocks_new_use and result.due == ((enc(future[3][0]),105),)
