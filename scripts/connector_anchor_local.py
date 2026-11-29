"""R1.4 local anchor ledger over the existing serialized storage interface.

One independently commissioned namespace per dedicated store. Real SQLite tests
exercise persistence; supplied identity/binding is not TLS authentication or M1.
This returns commit data, never a signed response, authority view or permit.
"""
from dataclasses import dataclass
import hashlib

from nbsr.protocol.cbor import decode_deterministic as dec, encode_deterministic as enc
from nbsr.protocol.errors import ProtocolViolation
from nbsr.protocol.fields import require_text_id
from scripts.inclusion_persistence import PRIMARY, WATERMARK, StorageUnavailable

MAX_U64 = (1 << 64) - 1
FORMAT = "NBSR-Connector-Anchor-Ledger-local1"


class AnchorRejected(ValueError):
    pass


def need(ok):
    if not ok:
        raise AnchorRejected("invalid anchor input")


def binary(value):
    return type(value) is bytes and len(value) == 32


def uint(value):
    return type(value) is int and 0 <= value <= MAX_U64


def exact(value, size):
    need(type(value) is dict and all(type(k) is int for k in value) and set(value) == set(range(size)))


@dataclass(frozen=True)
class AnchorBinding:
    cid: bytes
    context: bytes
    namespace: bytes
    scope_digest: bytes
    gateway_id: str

    def __post_init__(self):
        need(all(binary(v) for v in (self.cid, self.context, self.namespace, self.scope_digest)))
        require_text_id(self.gateway_id)

    def fields(self):
        return [self.cid, self.context, self.namespace, self.scope_digest, self.gateway_id]


@dataclass(frozen=True)
class CommittedAnchor:
    status: str
    sequence: int
    digest: bytes
    transaction: bytes | None
    request_digest: bytes
    challenge: bytes


class AnchorLedger:
    def __init__(self, storage, binding):
        need(type(binding) is AnchorBinding)
        self.storage = storage
        self.binding = binding

    def commission(self, genesis_digest):
        """Explicit local provisioning only; never call on a missing request lookup."""
        need(binary(genesis_digest))
        with self.storage.exclusive():
            if self.storage.read(PRIMARY) is not None or self.storage.read(WATERMARK) is not None:
                raise StorageUnavailable("existing store cannot be commissioned")
            self.storage.replace(PRIMARY, enc({0: FORMAT, 1: self.binding.fields(), 2: 0,
                                               3: genesis_digest, 4: None, 5: None, 6: None}))

    def _load(self):
        raw = self.storage.read(PRIMARY)
        if raw is None or self.storage.read(WATERMARK) is not None:
            raise StorageUnavailable("unprovisioned or incompatible anchor store")
        try:
            need(type(raw) is bytes and len(raw) <= 4096)
            state = dec(raw)
            exact(state, 7)
            need(state[0] == FORMAT and state[1] == self.binding.fields())
            need(uint(state[2]) and binary(state[3]))
            if state[2] == 0:
                need(all(state[k] is None for k in (4, 5, 6)))
            else:
                need(binary(state[4]) and uint(state[5]) and state[5] == state[2] - 1 and binary(state[6]))
            return state
        except (AnchorRejected, ProtocolViolation) as exc:
            raise StorageUnavailable("invalid retained anchor state") from exc

    def handle(self, wire, supplied_gateway_id):
        """Caller must authenticate the gateway outside this local prototype."""
        need(supplied_gateway_id == self.binding.gateway_id)
        request = parse_request(wire, self.binding)
        with self.storage.exclusive():
            state = self._load()
            status = "current"
            if request[4] == "advance":
                if request[6] == state[4]:
                    status = "duplicate" if (request[7], request[8], request[9], request[10]) == (state[5], state[6], state[2], state[3]) else "conflict"
                elif (request[7], request[8]) != (state[2], state[3]):
                    status = "conflict"
                else:
                    state = {0: FORMAT, 1: self.binding.fields(), 2: request[9], 3: request[10],
                             4: request[6], 5: request[7], 6: request[8]}
                    self.storage.replace(PRIMARY, enc(state))
                    status = "advanced"
            receipt = CommittedAnchor(status, state[2], state[3], state[4], hashlib.sha256(wire).digest(), request[5])
        # Leaving exclusive must commit successfully before any positive result escapes.
        return receipt


def parse_request(wire, binding):
    need(type(wire) is bytes and len(wire) <= 4096)
    try:
        request = dec(wire)
    except ProtocolViolation as exc:
        raise AnchorRejected("invalid anchor request encoding") from exc
    exact(request, 11)
    need(request[0] == "NBSR-Connector-Anchor-Request-review1" and type(request[1]) is int and request[1] == 1)
    need(request[2] == binding.context and request[3] == binding.namespace and binary(request[5]))
    need(request[4] in ("read", "advance"))
    if request[4] == "read":
        need(all(request[k] is None for k in range(6, 11)))
    else:
        need(all(binary(request[k]) for k in (6, 8, 10)))
        need(uint(request[7]) and uint(request[9]) and request[9] == request[7] + 1)
    return request


MAX_TIME = 253402300799


def utc(value):
    return type(value) is int and 0 <= value <= MAX_TIME


@dataclass(frozen=True)
class SuppliedAnchorTrust:
    """Explicit test/provisioning input; this does not authenticate M1 provenance."""
    binding: AnchorBinding
    kid: bytes
    key: object
    not_before: int
    expires_at: int
    role: str = "recovery-anchor"

    def __post_init__(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        need(type(self.binding) is AnchorBinding and self.role == "recovery-anchor")
        need(type(self.kid) is bytes and 1 <= len(self.kid) <= 64)
        need(isinstance(self.key, Ed25519PublicKey))
        need(utc(self.not_before) and utc(self.expires_at) and self.not_before < self.expires_at)


class AnchorReceiptAttempt:
    """One local verification attempt, not an HTTP client or publication permit.

    Times are supplied: monotonic microseconds and outward-rounded UTC seconds.
    The caller must serialize namespace operations and supply authenticated time.
    """
    def __init__(self, wire, binding, trust, started_us, retained_sequence, retained_digest):
        need(type(trust) is SuppliedAnchorTrust and trust.binding == binding)
        need(uint(started_us) and uint(retained_sequence) and binary(retained_digest))
        self._request = parse_request(wire, binding)
        self._request_digest = hashlib.sha256(wire).digest()
        self._trust = trust
        self._started = self._last = started_us
        self._floor = (retained_sequence, retained_digest)
        self._closed = False

    def accept(self, signed, now_us, lower_utc, upper_utc):
        from nbsr.protocol.cose import verify_sign1
        from nbsr.protocol.registry import ErrorCode
        need(not self._closed)
        if not uint(now_us) or now_us < self._last or now_us - self._started > 3_000_000:
            self._closed = True
            raise AnchorRejected("anchor attempt clock or deadline failure")
        self._last = now_us
        need(utc(lower_utc) and utc(upper_utc) and lower_utc <= upper_utc <= lower_utc + 2)
        trust, request = self._trust, self._request
        need(trust.not_before <= lower_utc and upper_utc < trust.expires_at)
        need(type(signed) is bytes and len(signed) <= 4096)
        try:
            verified = verify_sign1(signed, {trust.kid: trust.key}, ErrorCode.NBSR_E_RECORD_UNTRUSTED)
            response = dec(verified.payload)
        except ProtocolViolation as exc:
            raise AnchorRejected("invalid anchor signature or payload") from exc
        exact(response, 12)
        need(response[0] == "NBSR-Connector-Anchor-Response-review1" and type(response[1]) is int and response[1] == 1)
        need(response[2] == trust.binding.context and response[3] == trust.binding.namespace)
        need(response[4] == self._request_digest and response[5] == request[5])
        need(uint(response[7]) and binary(response[8]))
        need(response[9] is None if response[7] == 0 else binary(response[9]))
        need(utc(response[10]) and utc(response[11]) and response[10] < response[11])
        need(response[10] <= upper_utc < response[11])
        need(response[7] >= self._floor[0])
        need(response[7] != self._floor[0] or response[8] == self._floor[1])
        if request[4] == "read":
            need(response[6] == "current")
        else:
            need(response[6] in ("advanced", "duplicate", "conflict"))
            if response[6] != "conflict":
                need((response[7], response[8], response[9]) == (request[9], request[10], request[6]))
        self._closed = True
        return CommittedAnchor(response[6], response[7], response[8], response[9], response[4], response[5])
