"""16k pair preparation and guest claims. Transport and clock provenance remain external.

No native transfer. Numeric drift inputs to prepare_fixture are simulation only.
"""
from copy import deepcopy
from datetime import timedelta
from hashlib import sha256
import json
import os
import re
import stat
import time

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from finite16k_deadline import GuestDeadline, anchors
from finite16k_guest_gate import check_guest_entry, TARGETS, NS
from finite16k_guest_runtime import linux_facts, claim_once
from holder_finite_readiness_gate import gate, PROFILE, ROLES
from holder_guest_observer import manager
from role_key_offline import verify_published_role_key
from tls_public_collector import linux_public_reader, collect_public, LIFETIME


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def pin(value):
    return sha256(encode(value)).hexdigest()


def prepare(archive, proposal, *, run, directories, pids, ca, leaves, earliest, latest, initial_frames):
    from finite16k_launch_plan import guest_scope, prepare_plan
    from tls_public_chain import verify_pair
    from xdc_load_lease_binding import prepare_fixture
    if latest - earliest < timedelta(seconds=60):
        raise ValueError("full active UTC interval")
    hashes = verify_pair(ca, leaves, utc_earliest=earliest, utc_latest=latest)["digests"]
    lease = prepare_fixture(**proposal)
    first = anchors(initial_frames, run, proposal["t0_ns"], proposal["now_ns"], lease)
    holders = {r: lease[r]["binding"] for r in ROLES}
    plan = prepare_plan(archive, run=run, holders=holders)
    if any(set(m) != set(ROLES) for m in (directories, pids)):
        raise ValueError("exact original holder pair")
    if any(len({holders[r][k] for r in ROLES}) != 2 for k in ("invocation", "challenge")):
        raise ValueError("distinct role bindings")
    pair = dict(lease=lease, t0=proposal["t0_ns"], prepared=proposal["now_ns"],
                roles={}, run=run, native_admission=False)
    for r in ROLES:
        h = holders[r]
        dev, ino = directories[r]
        if (h["boot"] != TARGETS[r][1] or not re.fullmatch("[a-f0-9]{32}", h["invocation"])
                or h["invocation"] == "0"*32 or type(pids[r]) is not int or pids[r] <= 0
                or any(type(n) is not int or n < 0 for n in (dev, ino)) or not ino
                or any(h[k] != hashes[f] for k, f in (("ca", "ca.der"),
                    ("source_cert", "source.der"), ("destination_cert", "destination.der")))):
            raise ValueError("original holder identity and certificate pair")
        scope = guest_scope(archive, run=run, holders=holders, role=r,
                            origin_ns=lease[r]["t0_remote_lo_ns"])
        pair["roles"][r] = dict(scope=scope, first_sample=first[r], argv=plan["roles"][r]["argv"],
                                pid=pids[r], directory=(dev, ino))
    # Apply the original reserve before creating either durable claim.
    gate(lease, run=run, profile=PROFILE, t0_ns=pair["t0"], read_pair=None)
    return pair


def _holder(fd, path, row, proof, role):
    binding = proof["binding"]
    unit = binding["unit"]
    directory = tuple(row["directory"])
    origin = proof["not_after_ns"] - LIFETIME
    expected = dict(Id=unit, LoadState="loaded", ActiveState="active", SubState="running",
                    RuntimeDirectory=os.path.basename(path), ControlGroup="/system.slice/"+unit,
                    RuntimeMaxUSec="1min 15s", ControlPID="0", InvocationID=binding["invocation"],
                    MainPID=str(row["pid"]), ActiveEnterTimestampMonotonic=str(origin//1000))
    public = linux_public_reader(role, fd)
    pinned = dict(unit=unit, invocation=binding["invocation"], origin_ns=origin,
                  runtime_ns=LIFETIME, directory=directory)

    def snapshot():
        facts = manager(unit)
        d = os.lstat(path)
        if (origin % 1000 or facts.get("Job") not in ("", "0")
                or any(facts.get(k) != v for k, v in expected.items())
                or (d.st_dev, d.st_ino) != directory):
            raise ValueError("changed live TLS holder")
        return dict(pinned, observed_ns=time.monotonic_ns())

    def read(name, identity):
        raw = public(name, identity)
        if name == role+".der":
            # Verify the private file and the public leaf between manager observations.
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
            with os.fdopen(os.open(role+"-key.der", flags, dir_fd=fd), "rb") as stream:
                meta = os.fstat(stream.fileno())
                if (not stat.S_ISREG(meta.st_mode) or not 0 < meta.st_size <= 512
                        or (meta.st_uid, meta.st_gid, stat.S_IMODE(meta.st_mode), meta.st_nlink)
                        != (60002, 60002, 0o600, 1)):
                    raise ValueError("role key metadata")
                key_bytes = stream.read(513)
            key = serialization.load_der_private_key(key_bytes, None)
            verify_published_role_key(role, fd, identity, key)
            if key.public_key() != x509.load_der_x509_certificate(raw).public_key():
                raise ValueError("role key mismatch")
        return raw

    return collect_public(role, pinned, {"ca.der": binding["ca"], role+".der": binding[role+"_cert"]},
                          snapshot, read)


def _start_ticks():
    # /proc/<pid>/stat field 22. The parenthesized comm may itself contain spaces or ')'.
    with open("/proc/self/stat", "rb") as stream:
        raw = stream.read(4097)
    head, sep, tail = raw.rpartition(b") ")
    if (not sep or len(raw) > 4096 or not head.startswith(str(os.getpid()).encode()+b" (")
            or len(tail.split()) < 20 or not re.fullmatch(rb"[1-9][0-9]{0,19}", tail.split()[19])):
        raise ValueError("service process identity")
    return int(tail.split()[19])


def _check_claim(fd, claim):
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK | os.O_NOFOLLOW
    with os.fdopen(os.open("load-entry.claim", flags, dir_fd=fd), "rb") as saved:
        st = os.fstat(saved.fileno())
        if (not stat.S_ISREG(st.st_mode) or (st.st_uid, st.st_gid, st.st_nlink,
                stat.S_IMODE(st.st_mode)) != (60002, 60002, 1, 0o600)
                or saved.read(1025) != encode(claim)):
            raise ValueError("changed durable claim or service")


def _guest(pair, expected_pin, role, argv, original, state_fd=None):
    """The original holder directory is the unique claim namespace, never caller-selected."""
    pair = deepcopy(pair)
    if pin(pair) != expected_pin or pair["native_admission"] is not False:
        raise ValueError("pair pin")
    row = pair["roles"][role]
    scope = row["scope"]
    proof = pair["lease"][role]
    path = "/run/nbsr-load-"+pair["run"]+"-"+role+"-tls"
    if scope["role"] != role or proof["binding"]["unit"] != os.path.basename(path)+"-expiry.service":
        raise ValueError("role scope")
    deadline = GuestDeadline(row)
    receipt = {}

    def consume(claim):
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            deadline.check("readiness")
            public = _holder(fd, path, row, proof, role)
            deadline.check("readiness")
            claim.update(pair_sha256=expected_pin, pid=os.getpid(), start_ticks=_start_ticks(),
                         holder_invocation=proof["binding"]["invocation"])
            if original is None:
                if state_fd is not None:
                    claim_once(state_fd, claim, ready_ns=scope["readiness_ns"], clock=time.monotonic_ns)
                    deadline.check("readiness")
                claim_once(fd, claim, ready_ns=scope["readiness_ns"], clock=time.monotonic_ns)
            else:
                if encode(original) != encode(claim):
                    raise ValueError("changed durable claim or service")
                _check_claim(fd, claim)
                if time.monotonic_ns() >= scope["readiness_ns"]:
                    raise TimeoutError("late final observation")
            deadline.check("readiness")
            receipt.update(claim=claim, public=public)
        finally:
            os.close(fd)

    check_guest_entry(encode(scope), pin(scope), argv=argv, facts=linux_facts(),
                      now_ns=deadline.check("readiness"), claim=consume)
    return receipt


def claim_guest(pair, expected_pin, role, argv, *, state_fd=None):
    return _guest(pair, expected_pin, role, argv, None, state_fd)


def refresh_guest(pair, expected_pin, role, argv, original):
    """Recheck from the same service process after both claims, without renewing either."""
    if type(original) is not dict:
        raise ValueError("original claim required")
    observed = _guest(pair, expected_pin, role, argv, original)
    observed["holder_pid"] = pair["roles"][role]["pid"]
    return observed


def _claim_scope(pair, claims):
    """Derive the independent observer scope from the two bound service claims."""
    pair, claims = deepcopy((pair, claims))
    digest = pin(pair)
    if set(claims) != set(ROLES):
        raise ValueError("both guest claims required")
    expected = {}
    for r in ROLES:
        row = pair["roles"][r]
        scope = row["scope"]
        claim = claims[r]
        invocation = claim["invocation"]
        if (type(claim["pid"]) is not int or claim["pid"] <= 0
                or type(claim["start_ticks"]) is not int or claim["start_ticks"] <= 0
                or not re.fullmatch("[0-9a-f]{32}", invocation) or invocation == "0"*32
                or encode(claim) != encode(dict(run=pair["run"], role=r, service=scope["service"],
                                 invocation=invocation, pid=claim["pid"], start_ticks=claim["start_ticks"], scope_sha256=pin(scope),
                                 readiness_ns=scope["readiness_ns"], active_ns=scope["active_ns"],
                                 native_admission=False, pair_sha256=digest,
                                 holder_invocation=pair["lease"][r]["binding"]["invocation"]))):
            raise ValueError("original guest claim")
        holder = pair["lease"][r]["binding"]
        expected[r] = dict(run=pair["run"], boot=scope["boot"], unit=scope["service"],
                           invocation=invocation, pid=claim["pid"], start_ticks=claim["start_ticks"],
                           cgroup="/system.slice/"+scope["service"], tls_unit=holder["unit"],
                           tls_invocation=holder["invocation"])
    if len({claims[r]["invocation"] for r in ROLES}) != 2:
        raise ValueError("distinct services")

    return expected


class ActiveChecks:
    """Local cancellation and final identity checks only. Cannot issue a transfer."""

    def __init__(self, pair, expected_pin, claims, role, cancel):
        self.pair, self.claims = deepcopy((pair, claims))
        if pin(self.pair) != expected_pin or self.pair["native_admission"] is not False:
            raise ValueError("pair pin")
        self.expected = _claim_scope(self.pair, self.claims)[role]
        self.role = role
        self.cancel = cancel
        self.window = GuestDeadline(self.pair["roles"][role])
        self.closed = False
        self._identity()
        self.window.check("readiness")

    def _identity(self):
        facts = linux_facts()
        scope = self.expected
        if (facts != dict(host=TARGETS[self.role][0], boot=scope["boot"], uid=60002, gid=60002,
                          cgroup=scope["cgroup"], invocation=scope["invocation"])
                or os.getpid() != scope["pid"] or _start_ticks() != scope["start_ticks"]):
            raise ValueError("active service replaced")

    def check_cancelled(self):
        if self.closed:
            raise RuntimeError("active checks closed")
        try:
            self.window.check("active")
            self.cancel()
            self.window.check("active")
        except BaseException:
            self.closed = True
            raise

    def postflight(self):
        try:
            self.check_cancelled()
            self._identity()
            role = self.role
            row = self.pair["roles"][role]
            proof = self.pair["lease"][role]
            path = "/run/nbsr-load-"+self.pair["run"]+"-"+role+"-tls"
            fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                _check_claim(fd, self.claims[role])
                public = _holder(fd, path, row, proof, role)
            finally:
                os.close(fd)
            self.check_cancelled()
            from xdc_load_lease_binding import check_postflight
            observed = dict(proof["binding"], role=role, run=self.expected["run"],
                            boot=self.expected["boot"], unit=public["after"]["unit"],
                            invocation=public["after"]["invocation"], ca=public["digests"]["ca.der"])
            observed[role+"_cert"] = public["digests"][role+".der"]
            check_postflight(proof, binding=observed, now_ns=self.window.last_mono)
            return dict(public=public, role=role, native_admission=False)
        finally:
            self.closed = True


def confirm_cleanup(pair, claims, observed):
    from load_finalize import independent
    expected = _claim_scope(pair, claims)
    for r in ROLES:
        item = observed[r]
        deadline = pair["lease"][r]["t0_remote_lo_ns"] + 119*NS
        if (type(item["lifecycle_deadline_ns"]) is not int or item["lifecycle_deadline_ns"] > deadline
                or type(item["observed_monotonic_ns"]) is not int
                or not pair["lease"][r]["admitted_now_lo_ns"] <= item["observed_monotonic_ns"] < deadline
                or any(item[k] is not True for k in ("original_pid_absent", "cgroup_absent",
                                                      "tls_runtime_absent", "mounts_restored"))):
            raise ValueError("original cleanup deadline or absence")
    return independent(expected, observed)


def readiness(pair, claims, read_pair, *, clock=time.monotonic_ns):
    """Join both original process receipts to a fresh XDC-bracketed TLS observation."""
    pair, claims = deepcopy((pair, claims))
    _claim_scope(pair, claims)
    dirs = {r: tuple(pair["roles"][r]["directory"]) for r in ROLES}

    def read(deadline):
        frames, observed = read_pair(deadline)
        for r in ROLES:
            if (encode(observed[r]) != encode(claims[r]) or frames[r]["xdc_bracket_ns"][0] < pair["prepared"]
                    or frames[r]["holder_pid"] != pair["roles"][r]["pid"]):
                raise ValueError("changed guest or holder process")
        return frames, dirs

    return gate(pair["lease"], run=pair["run"], profile=PROFILE, t0_ns=pair["t0"],
                read_pair=read, clock=clock)
