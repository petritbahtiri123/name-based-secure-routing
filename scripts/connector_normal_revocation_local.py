"""Compose explicitly selected inclusion profiles with the existing model timer.

Supplied scope, custody, owner and clock remain fixtures. This is not a wire
receiver or runtime authority. The normal default and explicit R2 remain separate.
"""
from hashlib import sha256

from nbsr.connector_authority_timer_offline import OfflineAuthorityTimer, SimulatedAuthorityEvent
from nbsr.federation.registry import EnforcementMode
from scripts.connector_anchor_local import dec, enc, need
from scripts.inclusion_persistence import Repository
from scripts.revocation_inclusion_v2 import PROFILE, parse_record


def deliver_normal(repository, raw, context, expected_digest, timer, *, scope, target):
    need(repository.profile == PROFILE)
    return _deliver(repository, raw, context, expected_digest, timer, scope=scope, target=target, parser=parse_record)


def deliver_r2(repository, raw, context, expected_digest, timer, *, scope, target, selection):
    from scripts import revocation_inclusion_all_modes as r2
    need(selection == r2.PROFILE and repository.profile == r2.PROFILE)
    return _deliver(repository, raw, context, expected_digest, timer, scope=scope, target=target, parser=r2.parse_record)


def _deliver(repository, raw, context, expected_digest, timer, *, scope, target, parser):
    """Persist verified input before scheduling its exact typed negative effect.

Caller retains the returned snapshot digest independently. Exceptions after a
store commit require recovery, never permission to ignore the retained negative.
No positive candidate, owner or registration permission is returned.
"""
    need(type(repository) is Repository and type(timer) is OfflineAuthorityTimer)
    need(repository.context_binding == timer.context_digest)
    need(type(scope) is bytes and type(target) is bytes)
    need(enc(dec(scope)) == scope and enc(dec(target)) == target)
    # Restrict the untrusted candidate before touching this owner's retained state;
    # only Repository.apply's complete verification can authorize scheduling.
    need(type(raw) is bytes and len(raw) <= 65536)
    package = dec(raw)
    need(type(package) is dict and type(package.get(3)) is bytes)
    record = parser(package[3])
    need(enc(record[33]) == scope and enc(record[32]) == target)
    dependency = sha256(target).digest()
    need(dependency in timer.dependencies)
    modes = {1:EnforcementMode.DENY_NEW_USE, 4:EnforcementMode.TERMINATE_ACTIVE_USE}
    need(record[36] in modes)
    revision = timer.revision
    timer.poll()
    need(context["validation"]["now"] == timer.model.clock())
    result, snapshot = repository.apply(raw, context, expected_digest)
    if result["decision"] not in ("ACCEPT", "IDEMPOTENT"):
        return result, snapshot, False
    need(snapshot.state.record == package[3] and result["typed_enforcement"] == record[36])
    event = SimulatedAuthorityEvent(sha256(package[3]).digest(), timer.context_digest,
        frozenset({dependency}), revision, record[6], modes[record[36]])
    scheduled = timer.schedule(event)
    # Poll again after storage: time may have advanced; late delivery never resets grace.
    timer.poll()
    return result, snapshot, scheduled
