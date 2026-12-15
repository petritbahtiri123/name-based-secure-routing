"""Local XDC freshness experiment. Requires external channel authentication and fencing.

A fresh response establishes ordering relative to the request only. It is
never evidence that a guest was continuously running until its next send.
"""
from copy import deepcopy
import re
import secrets
from threading import Lock

from finite16k_pair import ROLES, encode, pin, _claim_scope


def _request(pair, claims, role, nonce):
    return dict(role=role, run=pair["run"], pair_sha256=pin(pair),
                claim_sha256=pin(claims[role]), nonce=nonce)


def _response(request):
    return dict(status="XDC_READBACK_ONLY", request_sha256=pin(request), native_admission=False)


class GuestChallenge:
    """One outstanding request per service. No authority to restart after a failure."""

    def __init__(self, active):
        self.active = active
        self.pending = None
        self.lock = Lock()

    def issue(self):
        with self.lock:
            try:
                if self.pending is not None or self.active.closed:
                    raise ValueError("challenge already attempted")
                self.active._identity()
                self.active.window.check("readiness")
                request = _request(self.active.pair, self.active.claims, self.active.role,
                                   secrets.token_hex(32))
                self.pending = encode(_response(request))
                return request
            except BaseException:
                self.active.closed = True
                raise

    def consume(self, reply):
        with self.lock:
            try:
                if (self.active.closed or not isinstance(self.pending, bytes)
                        or type(reply) is not dict or set(reply) != {"status","request_sha256","native_admission"}
                        or reply.get("native_admission") is not False
                        or reply.get("status") != "XDC_READBACK_ONLY"
                        or type(reply.get("request_sha256")) is not str
                        or len(reply["request_sha256"]) != 64 or encode(reply) != self.pending):
                    raise ValueError("wrong or consumed XDC response")
                self.pending = False
                self.active._identity()
                self.active.window.check("readiness")
                return {"status": "MATCHING_RESPONSE_ONLY", "native_admission": False}
            except BaseException:
                self.active.closed = True
                raise


class XdcChallenge:
    """Both guest requests precede the original, single-use paired TLS check."""

    def __init__(self, watch, pair, claims, read_pair):
        self.pair, self.claims = deepcopy((pair, claims))
        _claim_scope(self.pair, self.claims)
        self.barrier = watch.readiness_barrier(self.pair, self.claims, read_pair)
        self.watch = watch
        self.lock = Lock()
        self.used = False

    def answer(self, requests):
        with self.lock:
            if self.used:
                raise ValueError("XDC exchange already attempted")
            self.used = True
        try:
            self.watch.check(self.pair, "readiness")
            if type(requests) is not dict or set(requests) != set(ROLES):
                raise ValueError("both requests required")
            selected = {}
            for role in ROLES:
                req = requests[role]
                nonce = req["nonce"]
                if type(nonce) is not str or not re.fullmatch("[a-f0-9]{64}", nonce) or nonce == "0"*64:
                    raise ValueError("challenge nonce")
                expected = _request(self.pair, self.claims, role, nonce)
                if type(req) is not dict or req != expected:
                    raise ValueError("request outside original service")
                selected[role] = expected
            if selected["source"]["nonce"] == selected["destination"]["nonce"]:
                raise ValueError("distinct challenges required")
            result = self.barrier()
            if (result != {"status": "OFFLINE_START_READBACK_VALIDATED", "native_admission": False}
                    or result["native_admission"] is not False):
                raise ValueError("unexpected TLS readback")
            responses = {r: _response(selected[r]) for r in ROLES}
            self.watch.check(self.pair, "readiness")
            return responses
        except BaseException:
            with self.watch.lock:
                self.watch.failed = True
            raise
