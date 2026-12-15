"""Continue a signed, verified XDC readback inside the original paired session."""
from copy import deepcopy
import os
import re
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey, Ed25519PrivateKey
from finite16k_freshness import GuestChallenge

from finite16k_pair import ROLES, encode, pin, _check_claim
from finite16k_service import _read, _send, _channel_check, NS
from finite16k_traffic import (
    release_blockers, verify_actions, TrafficIssuer, _check_links, _authorized_statement, record_readback, exchange_release, receive_release,
)
from phases import CUTS


READBACK_DOMAIN=b"NBSR/SPHERE/16k/experimental-xdc/readback/v1\x00"


class PairedIssuer(TrafficIssuer):
    def __init__(self,session,pair):
        super().__init__(session,pair)
        self._requested=False
        self._read_key=Ed25519PrivateKey.generate()
        self.readback_public=self._read_key.public_key().public_bytes_raw()

    def authorize(self,pair,stage_bytes,sign):
        """Request one detached site signature. No site key material is imported."""
        from launch_sphere16k_75 import _administrative_inputs, _control_stage, XDC_ADMIN_SHA
        from finite16k_traffic import ACTION_DOMAIN, _action_statement
        from hashlib import sha256
        if os.getpid()!=self._owner:
            raise ValueError("different XDC process")
        with self._lock:
            if self._requested or self._key is None or self._read_key is None:
                raise ValueError("inactive administrative request")
            self._requested=True
        try:
            release=_administrative_inputs(experimental=True)
            if release_blockers(*release,experimental=True):
                raise ValueError("no approved traffic release")
            pair=deepcopy(pair)
            stage_bytes=dict(stage_bytes)
            if (pin(pair)!=self._pair or pair["native_admission"] is not True
                    or pair["lease"]["native_admission"] is not True
                    or pair["lease"]["mode"]!="EXPERIMENTAL_XDC_LIVE_V1"
                    or encode(pair["clock_policy"])!=encode(release[2]["clock_policy"])
                    or pair["administrative"]["admin_sha256"]!=XDC_ADMIN_SHA
                    or pair["administrative"]["inputs_sha256"]!=release[2]["inputs_sha256"]
                    or set(stage_bytes)!=set(ROLES)
                    or any(type(v) is not bytes or not 0<len(v)<=2097152 for v in stage_bytes.values())):
                raise ValueError("wrong administrative request")
            for r in ROLES:
                args=("--role",r,"--pair-sha256",self._pair,"--xdc-public",self.readback_public.hex())
                if _control_stage(pair,r,release[3][r],args)!=stage_bytes[r]:
                    raise ValueError("unreviewed service stage")
            stages={r:sha256(stage_bytes[r]).hexdigest() for r in ROLES}
            statement=_action_statement(pair,release[3],stages,self.public,
                                        self.readback_public.hex(),release[2])
            watch=self._session.watch
            watch.check(pair,"readiness")
            signature=sign(ACTION_DOMAIN+encode(statement))
            if type(signature) is not bytes or len(signature)!=64:
                raise ValueError("invalid detached signature")
            authorization=dict(statement=statement,signature=signature.hex())
            actions=statement["site_authorized_action_hashes"]
            verify_actions(pair,release[3],stages,actions,self.public,release[2],authorization)
            watch.check(pair,"readiness")
            return stages,actions,authorization
        except BaseException:
            self.close()
            self._session._abort()
            raise

    def close(self):
        with self._lock:
            self._read_key=self._key=None

    def sign_readback(self,readback):
        if os.getpid()!=self._owner:
            raise ValueError("different XDC process")
        with self._lock:
            key,self._read_key=self._read_key,None
        if key is None or readback["pair_sha256"]!=self._pair or readback["native_admission"] is not False:
            raise ValueError("wrong or consumed readback")
        signature=key.sign(READBACK_DOMAIN+encode(readback)).hex()
        _verify_readback(self.readback_public,readback,signature)
        return signature


def _verify_readback(public, readback, signature):
    if (type(public) is not bytes or len(public)!=32 or type(signature) is not str
            or not re.fullmatch("[0-9a-f]{128}",signature)
            or readback["native_admission"] is not False):
        raise ValueError("invalid signed readback")
    try:
        Ed25519PublicKey.from_public_bytes(public).verify(
            bytes.fromhex(signature),READBACK_DOMAIN+encode(readback))
    except InvalidSignature as exc:
        raise ValueError("invalid readback signature") from exc


def _ack(role, claims, readback):
    return dict(status="MATCHING_RESPONSE_ONLY", native_admission=False,
                role=role, claim_sha256=pin(claims[role]), transcript_sha256=pin(readback))


def _tls_digest(pair, role, claim, item, before, after, now):
    lease=pair["lease"]
    proof=lease[role]
    holder=proof["binding"]
    row=pair["roles"][role]
    reserve=lease["reserve_ns"]
    lo,hi=proof["t0_remote_lo_ns"],proof["t0_remote_hi_ns"]
    expiry=proof["not_after_ns"]
    public=item["public"]
    start,end=public["before"]["observed_ns"],public["after"]["observed_ns"]
    first,last=item["guest_bracket_ns"]
    if (any(type(x) is not int for x in (lo,hi,reserve,expiry,start,end,first,last,before,after,now))
            or not 0<reserve or not 0<=lo<=hi or not pair["prepared"]<=before<after<=now
            or now-before>NS or now>=pair["t0"]+CUTS["readiness"]*NS
            or proof["active_cutoff_ns"]!=lo+CUTS["active"]*NS
            or proof["coverage_until_ns"]!=hi+CUTS["active"]*NS
            or expiry<=proof["coverage_until_ns"]+max(NS,reserve)
            or not lo+before-pair["t0"]<=first<=start<end<=last<=hi+after-pair["t0"]
            or not 0<=expiry-75*NS<=start<end<expiry):
        raise ValueError("stale or uncovered TLS observation")
    fields=dict(unit=holder["unit"],invocation=holder["invocation"],directory=row["directory"],
                origin_ns=expiry-75*NS,runtime_ns=75*NS)
    expected=dict(role=role,native_admission=False,
                  digests={"ca.der":holder["ca"],role+".der":holder[role+"_cert"]},
                  before=dict(fields,observed_ns=start),after=dict(fields,observed_ns=end))
    if encode(item)!=encode(dict(claim=claim,holder_pid=row["pid"],public=expected,
                                 guest_bracket_ns=[first,last])):
        raise ValueError("changed TLS holder, certificate or claim")
    return pin(item)


def _collect_readback(watch, pair, claims, links, cutoff):
    from finite16k_freshness import _request
    from finite16k_pair import _claim_scope
    _claim_scope(pair,claims)
    if (pair["t0"]!=watch.t0 or pair["native_admission"] is not True
            or pair["lease"]["native_admission"] is not True
            or pair["lease"]["mode"]!="EXPERIMENTAL_XDC_LIVE_V1"):
        raise ValueError("live pair on original XDC clock required")
    holders=[pair["lease"][r]["binding"] for r in ROLES]
    for key in ("ca","source_cert","destination_cert"):
        if holders[0][key]!=holders[1][key] or not re.fullmatch("[0-9a-f]{64}",holders[0][key]):
            raise ValueError("different TLS pairs")
    for key in ("invocation","challenge"):
        if not all(h[key] for h in holders) or holders[0][key]==holders[1][key]:
            raise ValueError("reused TLS holder")
    requests={r:_read(links[r],cutoff) for r in ROLES}
    nonces=set()
    for r in ROLES:
        nonce=requests[r]["nonce"]
        if (type(nonce) is not str or not re.fullmatch("[a-f0-9]{64}",nonce)
                or nonce=="0"*64 or nonce in nonces
                or encode(requests[r])!=encode(_request(pair,claims,r,nonce))):
            raise ValueError("wrong guest challenge")
        nonces.add(nonce)
    with watch._guard() as now:
        watch._running(pair,now)
        watch._check_probes(pair)
        if watch.barrier_issued or watch.signed_prefix is not None or watch.transcript is not None:
            raise ValueError("original TLS barrier already attempted")
        watch.barrier_issued=True
    before,after,items={},{},{}
    for r in ROLES:
        before[r]=watch.clock()
        _send(links[r],{"read":pin(requests[r])},cutoff)
    for r in ROLES:
        items[r]=_read(links[r],cutoff)
        after[r]=watch.clock()
        watch.check_readback(pair,r,before[r],after[r],items[r]["guest_bracket_ns"])
    now=watch.clock()
    observations={r:_tls_digest(pair,r,claims[r],items[r],before[r],after[r],now) for r in ROLES}
    return dict(run=pair["run"],pair_sha256=pin(pair),claims_sha256=pin(claims),
                inputs_sha256=pair["administrative"]["inputs_sha256"],native_admission=False,
                requests={r:pin(requests[r]) for r in ROLES},observations=observations,
                clocks=watch.signing_prefix(pair))


def continue_xdc(issuer, links, fd, pair, claims, stages, actions, authorization):
    """Collect the original observations and keep both channels open through release."""
    from launch_sphere16k_75 import _administrative_inputs
    session=issuer._session
    watch=session.watch
    checked=False
    try:
        pair,claims,stages,actions,authorization=deepcopy((pair,claims,stages,actions,authorization))
        links=dict(links)
        release=_administrative_inputs(experimental=True)
        if release_blockers(*release,experimental=True):
            raise ValueError("no approved traffic release")
        verify_actions(pair,release[3],stages,actions,issuer.public,release[2],authorization)
        cutoff=watch.t0+CUTS["readiness"]*NS
        _check_links(issuer,links,pair)
        checked=True
        readback=_collect_readback(watch,pair,claims,links,cutoff)
        _authorized_statement(pair,claims,readback,stages,actions,issuer.public,release,authorization)
        if (watch.transcript is not None or watch.signed_prefix is None
                or encode(readback["clocks"])!=encode(watch.signed_prefix)):
            raise ValueError("missing or consumed original signed clock prefix")
        if (authorization["statement"]["readback_public"]!=issuer.readback_public.hex()
                or watch.digest!=pin(pair) or not watch.barrier_issued):
            raise ValueError("missing bound readback signer or TLS barrier")
        signature=issuer.sign_readback(readback)
        for role in ROLES:
            _check_links(issuer,links,pair)
            reply=dict(status="XDC_READBACK_ONLY",native_admission=False,
                       request_sha256=readback["requests"][role])
            _send(links[role],dict(statement=readback,signature=signature,reply=reply),cutoff)
        for role in ROLES:
            ack=_read(links[role],cutoff)
            if encode(ack)!=encode(_ack(role,claims,readback)):
                raise ValueError("unconfirmed paired readback")
        _check_links(issuer,links,pair)
        watch.acknowledge(pair,pin(readback))
        session.check_active(pair,pin(readback))
        record_readback(fd,readback,"xdc",cutoff,watch.clock)
        return exchange_release(issuer,links,fd,pair,claims,readback,stages,actions,authorization)
    except BaseException as failure:
        issuer.close()
        session._abort()
        if checked:
            for link in links.values():
                try:
                    link.close_input()
                except OSError as error:
                    failure.add_note("service channel closure unconfirmed: "+type(error).__name__)
        raise


def continue_guest(supervisor, link, public, readback_public, stages,
                   actions, release, authorization, challenge):
    """Verify the original guest challenge and signature before acknowledging the pair."""
    active=supervisor.active
    try:
        with supervisor.lock:
            role=active.role
            stages,actions,release,authorization=deepcopy((stages,actions,release,authorization))
            cutoff=active.pair["roles"][role]["scope"]["readiness_ns"]
            active.window.check("readiness")
            _channel_check(link)
            frame=_read(link,cutoff)
            if set(frame)!={"statement","signature","reply"}:
                raise ValueError("invalid readback frame")
            readback,reply,signature=frame["statement"],frame["reply"],frame["signature"]
            if (active.closed or supervisor.used or supervisor.observation is None
                    or pin(active.pair)!=supervisor.digest or pin(active.claims)!=supervisor.claim_digest
                    or readback["observations"][role]!=supervisor.observation
                    or type(challenge) is not GuestChallenge or challenge.active is not active
                    or reply["request_sha256"]!=readback["requests"][role]):
                raise ValueError("original guest challenge required")
            _authorized_statement(active.pair,active.claims,readback,stages,actions,public,
                                  release,authorization)
            if (type(readback_public) is not bytes or len(readback_public)!=32
                    or authorization["statement"]["readback_public"]!=readback_public.hex()):
                raise ValueError("different initial service key")
            _verify_readback(readback_public,readback,signature)
            challenge.consume(reply)
            _channel_check(link)
            active.window.check("readiness")
            _check_claim(supervisor.state_fd,active.claims[role])
            supervisor._holder()
            record_readback(supervisor.state_fd,readback,role,cutoff,time.monotonic_ns)
            active.window.check("readiness")
            _send(link,_ack(role,active.claims,readback),cutoff)
            result=receive_release(supervisor,link,public,readback_public,readback,stages,
                                   actions,release,authorization)
            supervisor.used=True
            supervisor.evidence["transcript_sha256"]=pin(readback)
            return result
    except BaseException:
        active.closed=True
        raise

def guest_exchange(supervisor,link,public,readback_public,stages,actions,release,authorization):
    """Exchange challenges and fresh TLS evidence on the original service pipe."""
    active=supervisor.active
    try:
        if release_blockers(*release,experimental=True):
            raise ValueError("no approved traffic release")
        verify_actions(active.pair,release[3],stages,actions,public,release[2],authorization)
        if authorization["statement"]["readback_public"]!=readback_public.hex():
            raise ValueError("different initial service key")
        cutoff=active.pair["roles"][active.role]["scope"]["readiness_ns"]
        _channel_check(link)
        challenge=GuestChallenge(active)
        request=challenge.issue()
        _send(link,request,cutoff)
        if _read(link,cutoff)!={"read":pin(request)}:
            raise ValueError("different guest challenge")
        active.window.check("readiness")
        observation=supervisor.observe()
        if pin(observation)!=supervisor.observation:
            raise ValueError("changed local TLS observation")
        _send(link,observation,cutoff)
        return continue_guest(supervisor,link,public,readback_public,stages,actions,
                              release,authorization,challenge)
    except BaseException:
        active.closed=True
        raise
