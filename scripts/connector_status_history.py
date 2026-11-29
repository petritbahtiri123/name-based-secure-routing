"""R1.2 signed history verification with explicit supplied trust/retained state.

No transport, persistence, scheduler or registration permission. Callers must
persist authenticated negatives/conflicts and perform typed serialized dispatch.
"""
from dataclasses import dataclass
import hashlib
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from nbsr.protocol.cose import verify_sign1
from nbsr.protocol.registry import ErrorCode
from scripts.connector_anchor_local import binary, uint, utc, exact, need, enc, dec

PROFILE = "connector-authority-contract-review1"


class StatusConflict(ValueError):
    """Authenticated same-revision conflict; caller must retain an unavailable latch."""



@dataclass(frozen=True)
class SuppliedStatusTrust:
    context: bytes
    grant: bytes
    epoch: int
    kid: bytes
    key: Ed25519PublicKey
    not_before: int
    expires_at: int
    role: str = "status"

    def __post_init__(self):
        need(binary(self.context) and binary(self.grant) and uint(self.epoch) and self.epoch > 0)
        need(self.role == "status" and type(self.kid) is bytes and 1 <= len(self.kid) <= 64)
        need(isinstance(self.key, Ed25519PublicKey))
        need(utc(self.not_before) and utc(self.expires_at) and self.not_before < self.expires_at)


@dataclass(frozen=True)
class RetainedStatus:
    row: bytes
    artifacts: tuple  # (canonical Ref bytes, original verified COSE bytes)


def _refs(values):
    need(type(values) is list and len(values) <= 64)
    result = []
    for ref in values:
        need(type(ref) is list and len(ref) == 3)
        need(ref[0] == PROFILE and type(ref[1]) is int and ref[1] == 3 and binary(ref[2]))
        result.append(enc(ref))
    need(result == sorted(set(result)))
    return set(result)


def _row(row):
    need(type(row) is list and len(row) == 4 and uint(row[0]) and row[0] > 0 and utc(row[1]))
    effective, future = _refs(row[2]), _refs(row[3])
    need(not effective & future)
    return effective, future


def commitment(row, trust):
    _row(row)
    return hashlib.sha256(enc(["NBSR-Connector-Publisher-Ledger-review1", 1,
                              trust.context, trust.grant, trust.epoch, *row])).digest()


def _signed(wire, trust):
    need(type(wire) is bytes and len(wire) <= 65536)
    payload = verify_sign1(wire, {trust.kid:trust.key}, ErrorCode.NBSR_E_RECORD_UNTRUSTED).payload
    return payload, dec(payload)


def _withdrawal(wire, trust):
    payload, value = _signed(wire, trust)
    exact(value, 11)
    need(value[0] == "NBSR-Connector-Publisher-Withdrawal-review1" and type(value[1]) is int and value[1] == 1)
    need(value[2] == trust.context and value[3] == trust.grant)
    need(uint(value[4]) and value[4] == trust.epoch and uint(value[5]) and value[5] > 0 and binary(value[6]))
    need(all(utc(value[k]) for k in (7,8,9)) and value[8] < value[9] <= value[8] + 30)
    need(trust.not_before <= value[8] < trust.expires_at and value[10] == "withdraw")
    ref = enc([PROFILE,3,hashlib.sha256(payload).digest()])
    return ref, value


def verify_history(request_wire, signed_wire, trust, retained, lower, upper):
    need(type(trust) is SuppliedStatusTrust and type(retained) is RetainedStatus)
    need(utc(lower) and utc(upper) and lower <= upper <= lower+2)
    need(trust.not_before <= lower and upper < trust.expires_at)
    need(type(request_wire) is bytes and len(request_wire) <= 4096)
    request = dec(request_wire)
    exact(request, 7)
    need(request[0] == "NBSR-Connector-Status-Query-review1" and type(request[1]) is int and request[1] == 1)
    need(request[2] == trust.context and request[3] == trust.grant and binary(request[4]))
    need(type(retained.row) is bytes and type(retained.artifacts) is tuple)
    base = dec(retained.row)
    old_effective, old_future = _row(base)
    need(uint(request[5]) and request[5] == base[0] and request[6] == commitment(base, trust))
    need(len(retained.artifacts) <= 64)
    enc([[ref, wire] for ref, wire in retained.artifacts])
    prior, revisions = {}, {}

    def retain_revision(ref, value):
        if value[5] in revisions and revisions[value[5]] != ref:
            raise StatusConflict("authenticated status revision conflict")
        revisions[value[5]] = ref

    for item in retained.artifacts:
        need(type(item) is tuple and len(item) == 2 and type(item[0]) is bytes and item[0] not in prior)
        ref, value = _withdrawal(item[1], trust)
        need(ref == item[0] and value[5] <= base[0])
        retain_revision(ref, value)
        prior[ref] = item[1]
    need(set(prior) == old_effective | old_future)
    _, reply = _signed(signed_wire, trust)
    exact(reply, 11)
    need(reply[0] == "NBSR-Connector-Status-History-review1" and type(reply[1]) is int and reply[1] == 1)
    need(reply[2] == hashlib.sha256(request_wire).digest() and reply[3] == request[4])
    need(reply[4] == trust.context and reply[5] == trust.grant and uint(reply[6]) and reply[6] == trust.epoch)
    need(type(reply[7]) is list and 0 < len(reply[7]) <= 256 and reply[7][0] == base)
    need(type(reply[8]) is list and len(reply[8]) <= 64)
    artifacts, withdrawals, ordered = {}, {}, []
    for artifact in reply[8]:
        exact(artifact, 2)
        refs = _refs([artifact[0]])
        ref, value = _withdrawal(artifact[1], trust)
        need(ref in refs and ref not in artifacts)
        if ref in prior:
            need(artifact[1] == prior[ref])
        else:
            need(value[8] <= upper < value[9])
        retain_revision(ref, value)
        artifacts[ref], withdrawals[ref] = artifact[1], value
        ordered.append(ref)
    need(ordered == sorted(ordered))
    used, known = set(), set(prior)
    previous = None
    for row in reply[7]:
        effective, future = _row(row)
        refs = effective | future
        need(refs <= set(artifacts))
        if previous is not None:
            need(row[0] == previous[0]+1 and row[1] >= previous[1])
            need(old_effective <= effective and old_future <= refs)
        for ref in refs:
            value = withdrawals[ref]
            need((value[7] <= row[1]) == (ref in effective))
            if ref not in known:
                need(previous is not None and value[5] == row[0] and value[6] == commitment(previous, trust))
                known.add(ref)
        used |= refs
        previous, old_effective, old_future = row, effective, future
    need(used == set(artifacts))
    need(utc(reply[9]) and utc(reply[10]) and previous[1] <= lower and upper-previous[1] <= 5)
    need(trust.not_before <= reply[9])
    need(previous[1] <= reply[9] <= upper < reply[10] <= min(reply[9]+30, previous[1]+30))
    return RetainedStatus(enc(previous), tuple(sorted(artifacts.items())))


@dataclass(frozen=True)
class PublisherNegativeObservation:
    """A restriction only; blocks_new_use=False is not positive authority."""
    blocks_new_use: bool
    due: tuple  # (canonical withdrawal Ref bytes, original effective UTC second)
    next_effective: int | None


def retained_effects(retained, trust):
    """Recheck signed retained effects without reapplying delivery expiry."""
    need(type(retained) is RetainedStatus and type(trust) is SuppliedStatusTrust)
    need(type(retained.row) is bytes and type(retained.artifacts) is tuple and len(retained.artifacts) <= 64)
    need(all(type(item) is tuple and len(item) == 2 and all(type(x) is bytes for x in item)
             for item in retained.artifacts))
    enc([list(item) for item in retained.artifacts])
    row = dec(retained.row)
    effective, future = _row(row)
    seen, revisions, effects = set(), {}, []
    for item in retained.artifacts:
        need(type(item) is tuple and len(item) == 2 and type(item[0]) is bytes)
        ref, value = _withdrawal(item[1], trust)
        need(ref == item[0] and ref not in seen and value[5] <= row[0])
        need((value[7] <= row[1]) == (ref in effective))
        if value[5] in revisions and revisions[value[5]] != ref:
            raise StatusConflict("retained status revision conflict")
        revisions[value[5]] = ref
        seen.add(ref)
        effects.append((ref, value[7]))
    need(seen == effective | future)
    return tuple(sorted(effects))
