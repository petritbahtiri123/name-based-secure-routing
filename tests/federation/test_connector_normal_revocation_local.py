"""Cryptographic normal-v2 receipts to simulated owner/work enforcement."""
from hashlib import sha256

import pytest

from nbsr.connector_authority_timer_offline import OfflineAuthorityTimer
from nbsr.connector_control_model import Binding, CompletionGrace, Model, Permission
from scripts.connector_anchor_local import dec, enc
from scripts.connector_normal_revocation_local import deliver_normal
from scripts.inclusion_persistence import Repository
from scripts.local_history_sqlite import LocalHistoryStorage
from scripts.revocation_inclusion_v2 import make_fixture
from tests.test_connector_authority_timer_offline import Clock, Transport


@pytest.fixture
def normal_flow(tmp_path):
    def setup(mode):
        raw, context, initial = make_fixture(enforcement=mode,record_changes={6:1750000095})
        record = dec(dec(raw)[3])
        clock = Clock()
        clock.now = context["validation"]["now"]
        binding = Binding("connector","service","gateway","operator","issuer",1,"register")
        permission = Permission(binding,clock.now+100,clock.now+200,CompletionGrace("normal-receipt-fixture",20))
        model = Model(binding,lambda *_:permission,clock,lease=100,attempts=1,retry_delay=0)
        owner = model.begin(Transport(),binding)
        assert model.authenticate(owner)
        assert model.confirm(owner,model.register(owner))
        work = model.admit_work(owner,deadline=clock.now+180)
        target,scope = enc(record[32]),enc(record[33])
        timer = OfflineAuthorityTimer(model,owner,context_digest=b"C"*32,
            dependencies=frozenset({sha256(target).digest()}),revision=1,max_events=8)
        return raw,context,initial,clock,model,owner,work,timer,scope,target
    return setup


@pytest.mark.parametrize("mode", [1,4])
def test_verified_normal_effect_is_persisted_dispatched_and_not_reapplied(normal_flow,tmp_path,mode):
    raw,context,initial,clock,model,owner,work,timer,scope,target = normal_flow(mode)
    with LocalHistoryStorage.create(tmp_path.resolve()/"normal.db") as storage:
        repository = Repository(storage,context_binding=timer.context_digest)
        result,snapshot = repository.initialize(raw,context,initial)
        assert result["decision"] == "ACCEPT"
        result,retained,scheduled = deliver_normal(repository,raw,context,snapshot.digest,timer,scope=scope,target=target)
        assert scheduled and result["decision"] == "IDEMPOTENT"
        assert retained.state.record == dec(raw)[3] and model.select() is None
        if mode == 1:
            assert work.drain_started == 1750000095 and work.deadline == 1750000115
            assert not work.cancelled
            _,_,again = deliver_normal(repository,raw,context,retained.digest,timer,scope=scope,target=target)
            assert not again and work.deadline == 1750000115
            clock.now = work.deadline
            timer.poll()
        assert work.cancelled and owner.transport.closed and model._current is None


@pytest.mark.parametrize("fault", ["threshold","signature","scope","target","time","unsupported-mode"])
def test_invalid_or_unrelated_delivery_cannot_change_retained_state_or_owner(normal_flow,tmp_path,fault):
    raw,context,initial,clock,model,owner,work,timer,scope,target = normal_flow(1)
    with LocalHistoryStorage.create(tmp_path.resolve()/"normal.db") as storage:
        repository = Repository(storage,context_binding=timer.context_digest)
        _,snapshot = repository.initialize(raw,context,initial)
        candidate = raw
        if fault == "threshold":
            candidate,context,_ = make_fixture(count=2,enforcement=1,record_changes={6:1750000095})
        elif fault == "signature":
            package = dec(raw)
            package[4] = package[4][:-1]+bytes([package[4][-1]^1])
            candidate = enc(package)
        elif fault == "scope":
            scope = enc(dec(scope) | {6:"other-region"})
        elif fault == "target":
            target = enc(dec(target) | {2:b"another-target"})
        elif fault == "time":
            clock.now += 1
        else:
            candidate,context,_ = make_fixture(enforcement=2,record_changes={6:1750000095})
        if fault in ("threshold","signature"):
            result,unchanged,scheduled = deliver_normal(repository,candidate,context,snapshot.digest,timer,scope=scope,target=target)
            assert result["decision"] not in ("ACCEPT","IDEMPOTENT") and not scheduled
            assert unchanged == snapshot
        else:
            with pytest.raises(ValueError):
                deliver_normal(repository,candidate,context,snapshot.digest,timer,scope=scope,target=target)
        assert repository.load(snapshot.digest) == snapshot
        assert model.select() is owner and not work.cancelled
        model.stop(owner)
        assert owner.transport.closed


def test_termination_cleanup_failure_retains_owner_until_explicit_retry(normal_flow,tmp_path):
    raw,context,initial,_,model,owner,work,timer,scope,target = normal_flow(4)
    original_close = owner.transport.close
    def fail_close():
        raise OSError("injected backend cleanup failure")
    owner.transport.close = fail_close
    with LocalHistoryStorage.create(tmp_path.resolve()/"normal.db") as storage:
        repository = Repository(storage,context_binding=timer.context_digest)
        _,snapshot = repository.initialize(raw,context,initial)
        _,retained,_ = deliver_normal(repository,raw,context,snapshot.digest,timer,scope=scope,target=target)
        assert model._current is owner and not owner.transport.closed and work.cancelled
        assert repository.load(retained.digest).state.retained_revocations
        owner.transport.close = original_close
        model.stop(owner)
        assert model._current is None and owner.transport.closed


def test_revision_change_during_storage_cannot_relabel_old_delivery(normal_flow,tmp_path,monkeypatch):
    raw,context,initial,_,model,owner,work,timer,scope,target = normal_flow(4)
    with LocalHistoryStorage.create(tmp_path.resolve()/"normal.db") as storage:
        repository = Repository(storage,context_binding=timer.context_digest)
        _,snapshot = repository.initialize(raw,context,initial)
        apply = repository.apply
        def change_revision(*args):
            result = apply(*args)
            timer.advance_revision(2)
            return result
        monkeypatch.setattr(repository,"apply",change_revision)
        _,retained,scheduled = deliver_normal(repository,raw,context,snapshot.digest,timer,scope=scope,target=target)
        assert not scheduled and repository.load(retained.digest).state.retained_revocations
        assert model.select() is owner and not work.cancelled
        model.stop(owner)
        assert owner.transport.closed
