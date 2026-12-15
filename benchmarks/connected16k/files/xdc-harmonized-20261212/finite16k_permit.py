"""One signed transcript for both service processes. No trust key on the wire."""
import os
import re
from threading import Lock

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from finite16k_guest_runtime import consume_release
from finite16k_pair import ROLES, encode, pin

DOMAIN = b"NBSR/SPHERE/16k/readback/v2\x00"


def transcript(pair, inputs_sha, claims, requests, observations, clocks):
    if (type(clocks) is not dict or set(clocks) != {"count", "sha256"}
            or type(clocks["count"]) is not int or not 3 <= clocks["count"] <= 20
            or type(clocks["sha256"]) is not str or not re.fullmatch("[0-9a-f]{64}", clocks["sha256"])):
        raise ValueError("signed clock prefix")
    if (pair["native_admission"] is not False or pair["lease"]["native_admission"] is not False
            or pair["lease"]["mode"] != "OFFLINE_FIXTURE_ONLY"):
        raise ValueError("unrecognized release authority")
    return dict(run=pair["run"], pair_sha256=pin(pair), inputs_sha256=inputs_sha,
                claims_sha256=pin(claims), native_admission=False,
                requests=requests, observations=observations, clocks=clocks)


def burn(fd, statement, role, cutoff, clock):
    consume_release(fd, dict(run=statement["run"], role=role, transcript_sha256=pin(statement),
                             native_admission=False), ready_ns=cutoff, clock=clock)


class Issuer:
    """One process and one preselected pair. Never accept external private key bytes."""
    def __init__(self, pair, inputs_sha):
        self._owner = os.getpid()
        self._scope = pin(pair), inputs_sha
        self._lock = Lock()
        self._key = Ed25519PrivateKey.generate()
        self._public = self._key.public_key().public_bytes_raw()

    def service_args(self, role):
        # Deliver only via the existing authenticated service launch channel.
        with self._lock:
            if os.getpid() != self._owner or role not in ROLES or self._key is None:
                raise ValueError("inactive XDC signer")
            return ("--role", role, "--pair-sha256", self._scope[0], "--xdc-public", self._public.hex())

    def close(self):
        with self._lock:
            self._key = None

    def issue(self, pair, inputs_sha, claims, requests, observations, challenge, fd, watch, cutoff):
        with self._lock:
            key, self._key = self._key, None
        if key is None:
            raise ValueError("issuer consumed")
        if os.getpid() != self._owner or self._scope != (pin(pair), inputs_sha):
            raise ValueError("signer outside original process or pair")
        replies = challenge.answer(requests)
        statement = transcript(pair, inputs_sha, claims, {r:pin(requests[r]) for r in ROLES},
                               {r:observations[r] for r in ROLES}, watch.signing_prefix(pair))
        watch.check(pair, "readiness")
        burn(fd, statement, "xdc", cutoff, watch.clock)
        watch.check(pair, "readiness")
        signature = key.sign(DOMAIN+encode(statement)).hex()
        watch.check(pair, "readiness")
        return {r:dict(statement=statement, signature=signature, reply=replies[r]) for r in ROLES}


def verify(frame, public, pair, inputs_sha, claims, role, request, observed):
    if type(public) is not bytes or len(public) != 32 or set(frame) != {"statement","signature","reply"}:
        raise ValueError("independently pinned XDC key and signed response required")
    statement = frame["statement"]
    requests, observations = statement["requests"], statement["observations"]
    for group, local in ((requests, request), (observations, observed)):
        if (type(group) is not dict or set(group) != set(ROLES) or group[role] != pin(local)
                or any(type(v) is not str or not re.fullmatch("[0-9a-f]{64}", v) for v in group.values())
                or len(set(group.values())) != 2):
            raise ValueError("changed paired observation")
    expected = transcript(pair, inputs_sha, claims, requests, observations, statement["clocks"])
    if (encode(statement) != encode(expected) or type(frame["signature"]) is not str
            or not re.fullmatch("[0-9a-f]{128}", frame["signature"])):
        raise ValueError("wrong signed scope")
    try:
        Ed25519PublicKey.from_public_bytes(public).verify(bytes.fromhex(frame["signature"]),
                                                         DOMAIN+encode(expected))
    except InvalidSignature as exc:
        raise ValueError("invalid XDC signature") from exc
    return expected
