"""R2 local conformance, exact historical-profile separation and owner dispatch."""
from copy import deepcopy
from dataclasses import replace

import pytest

from scripts import inclusion_persistence as store
from scripts import revocation_inclusion_all_modes as r2
from scripts import revocation_inclusion_v2 as prior
from scripts.connector_anchor_local import dec, enc
from scripts.connector_normal_revocation_local import deliver_normal, deliver_r2
from scripts.local_history_sqlite import LocalHistoryStorage
from tests.federation.test_connector_normal_revocation_local import normal_flow
from tests.federation.test_inclusion_persistence import MemoryStorage


def verify(raw, context, state):
    return r2.verify_package(raw,context,state,selection=r2.PROFILE)


def rejected(raw, context, state):
    result,unchanged = verify(raw,context,state)
    assert result["decision"] not in ("ACCEPT","IDEMPOTENT")
    assert unchanged is state
    return result


@pytest.mark.parametrize("mode,enforcement", [(1,1),(1,4),(2,1),(2,4),(3,1)])
@pytest.mark.parametrize("required", [2,3])
def test_selected_alternative_with_exact_inclusion_and_idempotent_reuse(mode,enforcement,required):
    raw,context,initial = r2.make_fixture(mode,enforcement=enforcement,required=required)
    result,state = verify(raw,context,initial)
    assert result["decision"] == "ACCEPT" and result["typed_enforcement"] == enforcement
    assert result["runtime_authority"] is False and state.record == dec(raw)[3]
    assert type(state) is r2.FixtureState
    repeated,unchanged = verify(raw,context,state)
    assert repeated["decision"] == "IDEMPOTENT" and unchanged is state


@pytest.mark.parametrize("mode,count", [(1,0),(2,0),(2,1),(2,2),(3,0),(3,1)])
def test_insufficient_selected_quorum_preserves_state(mode,count):
    rejected(*r2.make_fixture(mode,count=count))


@pytest.mark.parametrize("changes", [{36:4},{35:True},{35:True,7:253402300799},{7:1750000301},{37:True},{37:0},{37:4}])
def test_emergency_cannot_escalate_or_select_unknown_mode(changes):
    rejected(*r2.make_fixture(3,record_changes=changes))


@pytest.mark.parametrize("field", ["authority_id","operator_id","kid","scope","target"])
def test_valid_controller_signature_requires_independent_assignment(field):
    raw,context,initial = r2.make_fixture(1)
    context["controller"][field] = b"wrong-assignment"
    rejected(raw,context,initial)


@pytest.mark.parametrize("mode", [1,2,3])
@pytest.mark.parametrize("field", [4,5,6,7,9])
def test_signature_corruption_never_changes_retained_state(mode,field):
    raw,context,initial = r2.make_fixture(mode)
    package = dec(raw)
    package[field] = package[field][:-1]+bytes([package[field][-1]^1])
    rejected(enc(package),context,initial)


@pytest.mark.parametrize("mode", [1,2,3])
def test_wrong_purpose_and_missing_obligation_cannot_be_source_authority(mode):
    raw,context,initial = r2.make_fixture(mode)
    changed = context | {"validation":deepcopy(context["validation"])}
    changed["validation"]["accepted_authority_registry"][0]["key_purpose"] = 13
    rejected(raw,changed,initial)
    changed = context | {"obligations":{}}
    assert rejected(raw,changed,initial)["decision"] == "PENDING"


@pytest.mark.parametrize("mode", [2,3])
def test_unsigned_eligible_members_also_require_independent_controls(mode):
    raw,context,initial = r2.make_fixture(mode)
    context["control_domains"] = {key:"single-control" for key in context["control_domains"]}
    rejected(raw,context,initial)


@pytest.mark.parametrize("mode", [1,2,3])
def test_other_alternative_signatures_cannot_be_substituted(mode):
    raw,context,initial = r2.make_fixture(mode)
    other,_,_ = r2.make_fixture(mode % 3 + 1)
    package = dec(raw)
    package[4] = dec(other)[4]
    rejected(enc(package),context,initial)


def test_correctly_signed_emergency_grant_is_rejected():
    raw,context,initial = r2.make_fixture(3)
    package = dec(raw)
    envelope = dec(package[4])
    envelope[8][7] = "grant"
    envelope[8][5] = r2.render.digest({k:v for k,v in envelope[8].items() if k != 5})
    signing = r2.oracle.expected_signature_context(envelope,"emergency",r2.oracle.capability_session_binding(context["validation"]))
    envelope[9][0][2] = sorted([r2.render.signer("emergency",4,12,i,signing)[0] for i in (1,2)],
                              key=lambda e:(e[1],e[2],e[3],e[4]))
    package[4] = enc(envelope)
    rejected(enc(package),context,initial)


@pytest.mark.parametrize("mode", [1,2,3])
def test_explicit_profile_and_state_types_never_downgrade(mode):
    raw,context,state = r2.make_fixture(mode)
    for selection in (None,"",prior.PROFILE):
        result,unchanged = r2.verify_package(raw,context,state,selection=selection)
        assert result["decision"] == "REJECT" and unchanged is state
    old_raw,old_context,old_state = prior.make_fixture()
    assert prior.verify_package(old_raw,old_context,old_state)[0]["decision"] == "ACCEPT"
    assert prior.verify_package(raw,context,old_state)[0]["decision"] == "REJECT"
    rejected(old_raw,old_context,state)
    rejected(raw,context,old_state)


@pytest.mark.parametrize("mode", [1,2,3])
def test_successor_retains_denials_and_rejects_old_floor_or_event_rebinding(mode):
    raw,context,initial = r2.make_fixture(mode)
    _,accepted = verify(raw,context,initial)
    rejected(raw,context,replace(accepted,floor=initial.floor))
    next_raw,next_context,_ = r2.make_fixture(mode,previous_package=raw,event_id=b"next-event-000001")
    result,successor = verify(next_raw,next_context,accepted)
    assert result["decision"] == "ACCEPT"
    assert accepted.retained_revocations < successor.retained_revocations
    assert set(accepted.requests) < set(successor.requests)
    rejected(raw,context,successor)
    reused,reused_context,_ = r2.make_fixture(mode,previous_package=raw)
    rejected(reused,reused_context,accepted)


@pytest.mark.parametrize("mode", [1,2,3])
def test_profile_bound_storage_reopen_and_default_rejection(tmp_path,mode):
    raw,context,initial = r2.make_fixture(mode)
    path = tmp_path.resolve()/"r2.db"
    with LocalHistoryStorage.create(path) as storage:
        repo = store.Repository(storage,context_binding=b"C"*32,profile=r2.PROFILE)
        result,snapshot = repo.initialize(raw,context,initial)
        assert result["decision"] == "ACCEPT"
        encoded = store.encode(snapshot)
        assert store.decode(encoded,profile=r2.PROFILE) == snapshot
        with pytest.raises(ValueError):
            store.decode(encoded)
    with LocalHistoryStorage.open(path) as storage:
        assert store.Repository(storage,context_binding=b"C"*32,profile=r2.PROFILE).load(snapshot.digest) == snapshot
        with pytest.raises(ValueError):
            store.Repository(storage,context_binding=b"C"*32).load(snapshot.digest)
    path.rename(path.with_suffix(".closed"))


def test_store_failure_keeps_uncertain_commit_latched():
    raw,context,initial = r2.make_fixture(3)
    backend = MemoryStorage()
    backend.fail = (store.PRIMARY,"before")
    repo = store.Repository(backend,context_binding=b"C"*32,profile=r2.PROFILE)
    with pytest.raises(store.StorageUnavailable):
        repo.initialize(raw,context,initial)
    assert store.WATERMARK in backend.files
    with pytest.raises(store.StorageUnavailable):
        repo.initialize(raw,context,initial)


@pytest.mark.parametrize("mode,enforcement", [(1,1),(1,4),(2,1),(2,4),(3,1)])
def test_signed_alternative_dispatches_exact_existing_owner_effect(tmp_path,mode,enforcement):
    _,_,_,clock,model,owner,work,timer,scope,target = normal_flow.__wrapped__(tmp_path)(enforcement)
    raw,context,initial = r2.make_fixture(mode,enforcement=enforcement,record_changes={6:1750000095})
    with LocalHistoryStorage.create(tmp_path.resolve()/"r2.db") as storage:
        repo = store.Repository(storage,context_binding=timer.context_digest,profile=r2.PROFILE)
        _,snapshot = repo.initialize(raw,context,initial)
        with pytest.raises(ValueError):
            deliver_normal(repo,raw,context,snapshot.digest,timer,scope=scope,target=target)
        result,retained,scheduled = deliver_r2(repo,raw,context,snapshot.digest,timer,
                                              scope=scope,target=target,selection=r2.PROFILE)
        assert scheduled and result["decision"] == "IDEMPOTENT"
        assert repo.load(retained.digest).state.retained_revocations and model.select() is None
        if enforcement == 1:
            assert work.deadline == 1750000115 and not work.cancelled
            _,_,again = deliver_r2(repo,raw,context,retained.digest,timer,scope=scope,target=target,selection=r2.PROFILE)
            assert not again and work.deadline == 1750000115
            clock.now = work.deadline
            timer.poll()
        assert work.cancelled and owner.transport.closed and model._current is None


def test_retained_r2_vectors_and_ci_keep_explicit_selection():
    import json
    from scripts.ci.check import command_groups
    assert json.loads(r2.VECTORS.read_text(encoding="utf-8")) == r2.build_vectors()
    commands = command_groups("python-protocol")
    selected = next(c for c in commands if c.name == "revocation-inclusion-r2")
    assert selected.argv[-3:] == ("--profile",r2.PROFILE,"--check")
    assert any(c.name == "revocation-inclusion-v2" for c in commands)
    assert any("tests/federation" in c.argv for c in commands)
