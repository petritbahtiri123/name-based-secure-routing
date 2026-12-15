"""Authorization checks for an experimental XDC traffic release.

The installed readback-only service remains immutable. A readback receipt alone
cannot satisfy the release contract. No remote dispatch or key enrollment.
"""
from hashlib import sha256
import os
import re
from threading import Lock
from phases import CUTS
from copy import deepcopy
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from finite16k_guest_runtime import _persist_once, consume_release
from finite16k_pair import ROLES, encode, pin, _claim_scope, _check_claim
from finite16k_service import RUN, observed_policy, _owned_file, _send, _read, _channel_check
from holder_pipe_transport import INPUT_MAX

DOMAIN = b"NBSR/SPHERE/16k/experimental-xdc/traffic/v1\x00"
PURPOSE = "ONE_SHOT_PAIRED_TRAFFIC"
OPS = {"start_tls","start_endpoint","stop_endpoint","stop_tls"}


def _digest(value):
    return type(value) is str and re.fullmatch("[0-9a-f]{64}",value) and value!="0"*64


def release_blockers(index, data, admin, roles, *, experimental):
    blocks = []
    if (index["native_admission"] is not True or index["scope"] != PURPOSE
            or index["run"] != RUN):
        blocks.append("NO_NATIVE_SERVICE_RELEASE")
    if (data["index"]["native_admission"] is not True or set(roles)!=set(ROLES)
            or any(data[r]["native_admission"] is not True or data[r]["role"]!=r
                   or data[r]["run"]!=RUN for r in ROLES)):
        blocks.append("NO_NATIVE_ROLE_INPUTS")
    if (admin["launch_allowed"] is not True or admin["native_enabled"] is not True
            or admin["scope"]!="APPROVED_TRAFFIC_RELEASE" or admin["run"]!=RUN
            or admin.get("tls_seconds")!=75 or admin.get("expected_measurements")!=320000
            or any(roles[r].get("role")!=r or roles[r].get("run")!=RUN for r in ROLES if r in roles)
            or set(roles)!=set(ROLES) or any(roles[r]["native_enabled"] is not True for r in ROLES)):
        blocks.append("NO_APPROVED_ADMIN_RELEASE")
    if experimental and ("live_xdc_watch" not in admin["required"] or "qualified_clock_source" in admin["required"]
            or encode(admin.get("clock_policy"))!=encode(observed_policy())):
        blocks.append("ADMIN_CLOCK_POLICY_MISMATCH")
    return blocks


def record_readback(fd, statement, role, cutoff, clock=time.monotonic_ns):
    """Only for the successor. Never remove or replace a prior release marker."""
    if (role not in (*ROLES,"xdc") or statement.get("native_admission") is not False
            or statement.get("run")!=RUN or not _digest(statement.get("pair_sha256"))):
        raise ValueError("readback scope")
    row=dict(role=role,run=RUN,transcript_sha256=pin(statement),native_admission=False)
    _persist_once(fd,"readback.claim",row,cutoff,clock)


def _verify(frame, expected, public):
    if (type(public) is not bytes or len(public)!=32 or type(frame) is not dict
            or set(frame)!={"statement","signature"} or type(frame["signature"]) is not str
            or not re.fullmatch("[0-9a-f]{128}",frame["signature"])
            or len(encode(frame))+1>INPUT_MAX or encode(frame["statement"])!=encode(expected)
            or expected.get("purpose")!=PURPOSE or expected.get("run")!=RUN
            or expected.get("native_admission") is not True):
        raise ValueError("wrong traffic statement")
    try:
        Ed25519PublicKey.from_public_bytes(public).verify(
            bytes.fromhex(frame["signature"]),DOMAIN+encode(expected))
    except InvalidSignature as exc:
        raise ValueError("invalid traffic signature") from exc


def traffic_statement(pair, claims, readback, stages, action_pins, public):
    """All inputs are from the original owner, never selected by the signed frame."""
    if (pair["run"]!=RUN or encode(pair.get("clock_policy"))!=encode(observed_policy())
            or pair["lease"]["mode"]!="EXPERIMENTAL_XDC_LIVE_V1"
            or pair["lease"]["native_admission"] is not True
            or pair["native_admission"] is not True or type(public) is not bytes or len(public)!=32):
        raise ValueError("live XDC lease required")
    _claim_scope(pair,claims)
    if (readback["run"]!=RUN or readback["pair_sha256"]!=pin(pair)
            or readback["claims_sha256"]!=pin(claims)
            or not _digest(readback["inputs_sha256"])
            or readback["inputs_sha256"]!=pair["administrative"]["inputs_sha256"]
            or readback["native_admission"] is not False):
        raise ValueError("different readback")
    if (set(stages)!=set(ROLES) or set(action_pins)!=set(ROLES)
            or len(set(stages.values()))!=2 or any(not _digest(v) for v in stages.values())
            or any(set(a)!=OPS or any(not _digest(v) for v in a.values()) for a in action_pins.values())):
        raise ValueError("incomplete paired action and stage pins")
    return dict(purpose=PURPOSE,run=RUN,pair_sha256=pin(pair),claims_sha256=pin(claims),
                readback_sha256=pin(readback),stages_sha256=pin(stages),actions_sha256=pin(action_pins),
                signer_sha256=sha256(public).hexdigest(),native_admission=True)

def _consume_verified(fd, role, expected, frame, public, cutoff, check, clock):
    """Persist before returning. A failed final check cannot reopen the attempt."""
    if role not in ROLES or expected.get("signer_sha256")!=sha256(public).hexdigest():
        raise ValueError("guest role or signer identity")
    _verify(frame,expected,public)
    marker=dict(run=RUN,role=role,transcript_sha256=expected["readback_sha256"],native_admission=False)
    if _owned_file(fd,"readback.claim",1024)!=encode(marker):
        raise ValueError("different durable readback")
    check()
    consume_release(fd,dict(run=RUN,role=role,traffic_sha256=pin(expected),
                            pair_sha256=expected["pair_sha256"]),ready_ns=cutoff,clock=clock)
    check()
    if clock()>=cutoff:
        raise TimeoutError("traffic verification exceeded readiness")


def _action_digest(argv):
    if (not 0 < len(argv) <= 128
            or any(type(v) is not str or not v or len(v) > 1024 or "\0" in v for v in argv)):
        raise ValueError("invalid administrative action")
    raw = b"\0".join(v.encode("utf8") for v in argv)
    if len(raw)+1 > 8192:
        raise ValueError("administrative action too large")
    return sha256(raw).hexdigest()


def action_hashes(spec, pair_digest, readback_public):
    if not _digest(pair_digest) or not _digest(readback_public):
        raise ValueError("invalid action binding")
    args = ("--pair-sha256",pair_digest,"--xdc-public",readback_public)
    actions = spec["actions"]
    if set(actions) != {"start_tls","start_endpoint","stop_endpoint","stop_tls"}:
        raise ValueError("action inventory")
    hashes = {}
    for op, template in actions.items():
        if pin(template) != spec["action_template_sha256"][op]:
            raise ValueError("changed administrative template")
        argv = template
        if op == "start_endpoint":
            argv = [*template["systemd"],"--",*template["program"],*args]
        hashes[op] = _action_digest(argv)
    return hashes


ACTION_DOMAIN = b"NBSR/SPHERE/16k/site-actions/v1\x00"


def _action_statement(pair, roles, stages, public, readback, admin):
    site=admin.get("site_public")
    if (not _digest(site) or type(public) is not bytes or len(public)!=32
            or not _digest(public.hex()) or not _digest(readback)
            or len({site,public.hex(),readback})!=3):
        raise ValueError("invalid or reused action signing key")
    digest=pin(pair)
    if (pair["run"]!=RUN or set(roles)!=set(ROLES) or set(stages)!=set(ROLES)
            or not _digest(pair["administrative"]["admin_sha256"])
            or any(not _digest(v) for v in stages.values()) or len(set(stages.values()))!=2
            or any(roles[r]["role"]!=r or roles[r]["run"]!=RUN
                   or pin(roles[r])!=pair["administrative"]["roles"][r]
                   or pin(roles[r])!=admin["sha256"][r+".json"] for r in ROLES)):
        raise ValueError("unbound administrative roles")
    calculated={r:action_hashes(roles[r],digest,readback) for r in ROLES}
    return dict(run=RUN,admin_sha256=pair["administrative"]["admin_sha256"],
                pair_sha256=digest,site_authorized_action_hashes=calculated,
                stages=dict(stages),xdc_public=public.hex(),readback_public=readback)


def verify_actions(pair, roles, stages, actions, public, admin, authorization):
    """The site key must come from the independently pinned release, never the wire."""
    if type(authorization) is not dict or set(authorization)!={"statement","signature"}:
        raise ValueError("missing independent action authorization")
    statement=authorization["statement"]
    signature=authorization["signature"]
    if (type(statement) is not dict or type(signature) is not str
            or not re.fullmatch("[0-9a-f]{128}",signature)):
        raise ValueError("invalid site action envelope")
    expected=_action_statement(pair,roles,stages,public,statement.get("readback_public"),admin)
    if encode(actions)!=encode(expected["site_authorized_action_hashes"]) or encode(statement)!=encode(expected):
        raise ValueError("different site action scope")
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(admin["site_public"])).verify(
            bytes.fromhex(signature),ACTION_DOMAIN+encode(expected))
    except InvalidSignature as exc:
        raise ValueError("invalid site action signature") from exc


def _authorized_statement(pair, claims, readback, stages, actions, public, release, authorization):
    index,data,admin,roles=release
    if release_blockers(index,data,admin,roles,experimental=True):
        raise ValueError("no approved traffic release")
    verify_actions(pair,roles,stages,actions,public,admin,authorization)
    if admin["inputs_sha256"]!=readback["inputs_sha256"]:
        raise ValueError("different service release")
    for field in ("requests","observations"):
        group=readback[field]
        if (type(group) is not dict or set(group)!=set(ROLES)
                or any(not _digest(v) for v in group.values()) or len(set(group.values()))!=2):
            raise ValueError("invalid paired readback")
    return traffic_statement(pair,claims,readback,stages,actions,public)


class TrafficIssuer:
    """One XDC process, session and pair. Authority is supplied by the trusted controller."""
    def __init__(self, session, pair):
        self._owner=os.getpid()
        self._lock=Lock()
        self._session=session
        self._pair=pin(pair)
        self._key=Ed25519PrivateKey.generate()
        self._public=self._key.public_key().public_bytes_raw()

    @property
    def public(self):
        return self._public

    def close(self):
        with self._lock:
            self._key=None

    def issue(self, fd, pair, claims, readback, stages, actions, authorization):
        if os.getpid()!=self._owner:
            raise ValueError("different XDC process")
        with self._lock:
            key,self._key=self._key,None
        if key is None:
            raise ValueError("traffic issuer consumed")
        from launch_sphere16k_75 import _administrative_inputs
        pair,claims,readback,stages,actions,authorization=deepcopy(
            (pair,claims,readback,stages,actions,authorization))
        if pin(pair)!=self._pair:
            raise ValueError("different XDC pair")
        expected=_authorized_statement(pair,claims,readback,stages,actions,self.public,
                                      _administrative_inputs(experimental=True),authorization)
        session=self._session
        watch=session.watch
        cutoff=watch.t0+CUTS["readiness"]*1_000_000_000
        digest=pin(readback)
        def check():
            session.check_active(pair,digest)
            watch.check(pair,"readiness")
            if (session.watch is not watch or encode(watch.signed_prefix)!=encode(readback["clocks"])
                    or watch.clock()>=cutoff):
                raise ValueError("changed XDC clock or expired readiness")
        check()
        marker=dict(run=RUN,role="xdc",transcript_sha256=digest,native_admission=False)
        if _owned_file(fd,"readback.claim",1024)!=encode(marker):
            raise ValueError("different XDC readback")
        consume_release(fd,dict(run=RUN,role="xdc",traffic_sha256=pin(expected),
                               pair_sha256=self._pair),ready_ns=cutoff,clock=watch.clock)
        check()
        frame=dict(statement=expected,signature=key.sign(DOMAIN+encode(expected)).hex())
        _verify(frame,expected,self.public)
        check()
        return frame


def verify_and_consume(supervisor, frame, public, readback, stages, action_pins, release, *, authorization=None):
    """Only call with independently authenticated release inputs and pinned XDC key."""
    active=supervisor.active
    try:
        pair,claims,frame,readback,stages,action_pins,release,authorization=deepcopy(
            (active.pair,active.claims,frame,readback,stages,action_pins,release,authorization))
        expected=_authorized_statement(pair,claims,readback,stages,action_pins,public,release,authorization)
        if (active.closed or supervisor.used or pin(pair)!=supervisor.digest
                or pin(claims)!=supervisor.claim_digest or not _digest(supervisor.observation)
                or readback["observations"][active.role]!=supervisor.observation):
            raise ValueError("different service release")
        def check():
            active.window.check("readiness")
            _check_claim(supervisor.state_fd,claims[active.role])
            supervisor._holder()
            active.window.check("readiness")
        cutoff=pair["roles"][active.role]["scope"]["readiness_ns"]
        _consume_verified(supervisor.state_fd,active.role,expected,frame,public,cutoff,check,time.monotonic_ns)
        supervisor.evidence["traffic_statement_sha256"]=pin(expected)
    except BaseException:
        active.closed=True
        raise


def _receipt(statement,role,claim):
    return dict(status="TRAFFIC_PERMIT_CONSUMED",role=role,claim_sha256=pin(claim),
                statement_sha256=pin(statement),pair_sha256=statement["pair_sha256"])


def _paired_release(frame,links,claims,cutoff,check):
    statement=frame["statement"]
    if set(claims)!=set(ROLES) or statement.get("claims_sha256")!=pin(claims):
        raise ValueError("unbound paired claims")
    for role in ROLES:
        check()
        _send(links[role],frame,cutoff)
    receipts={}
    for role in ROLES:
        check()
        ack=_read(links[role],cutoff)
        if encode(ack)!=encode(_receipt(statement,role,claims[role])):
            raise ValueError("different guest permit receipt")
        receipts[role]=ack
    for role in ROLES:
        check()
        _send(links[role],dict(status="BOTH_PERMITS_CONSUMED",receipts=receipts),cutoff)
    check()
    return pin(statement)


def _check_links(issuer, links, pair):
    from launch_sphere16k_75 import _WatchedLink
    from holder_pipe_transport import HolderPipe
    session=issuer._session
    if (set(links)!=set(ROLES) or pin(pair)!=issuer._pair
            or any(type(v) is not _WatchedLink or v.session is not session
                   or pin(v.pair)!=issuer._pair or type(v.link) is not HolderPipe
                   for v in links.values())
            or links["source"].link is links["destination"].link
            or any(v.link is c for v in links.values() for c in session.links.values())):
        raise ValueError("dedicated original service links required")
    for v in links.values():
        v._check()
        _channel_check(v.link)


def exchange_release(issuer,links,fd,pair,claims,readback,stages,actions,authorization):
    """Require both original channels to confirm before releasing the pair."""
    session=issuer._session
    try:
        pair,claims,readback=deepcopy((pair,claims,readback))
        links=dict(links)
        _check_links(issuer,links,pair)
        frame=issuer.issue(fd,pair,claims,readback,stages,actions,authorization)
        cutoff=session.watch.t0+CUTS["readiness"]*1_000_000_000
        def check():
            session.check_active(pair,pin(readback))
            session.watch.check(pair,"readiness")
            for v in links.values():
                v._check()
                _channel_check(v.link)
        return _paired_release(frame,links,claims,cutoff,check)
    except BaseException:
        issuer.close()
        session._abort()
        raise


def receive_release(supervisor,link,public,readback_public,readback,stages,actions,release,authorization):
    """Guest side, on the original service pipe after authenticated readback."""
    active=supervisor.active
    role=active.role
    try:
        cutoff=active.pair["roles"][role]["scope"]["readiness_ns"]
        authorization=deepcopy(authorization)
        if (type(readback_public) is not bytes or len(readback_public)!=32
                or authorization["statement"]["readback_public"]!=readback_public.hex()):
            raise ValueError("different initial service key")
        active.window.check("readiness")
        _channel_check(link)
        frame=_read(link,cutoff)
        verify_and_consume(supervisor,frame,public,readback,stages,actions,release,
                           authorization=authorization)
        statement=frame["statement"]
        if statement["claims_sha256"]!=pin(active.claims):
            raise ValueError("changed claims after verification")
        receipts={r:_receipt(statement,r,active.claims[r]) for r in ROLES}
        _send(link,receipts[role],cutoff)
        expected=dict(status="BOTH_PERMITS_CONSUMED",receipts=receipts)
        if encode(_read(link,cutoff))!=encode(expected):
            raise ValueError("unconfirmed peer consumption")
        _channel_check(link)
        supervisor._holder()
        active.window.check("readiness")
        return pin(statement)
    except BaseException:
        active.closed=True
        raise
