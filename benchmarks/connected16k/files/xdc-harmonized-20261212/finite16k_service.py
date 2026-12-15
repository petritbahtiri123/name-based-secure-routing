"""Fixed two-role SPHERE service boundary. Never promote fixture receipts to traffic."""
from copy import deepcopy
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import re
import stat
import sys
import time
from zipfile import ZipFile

import finite16k_pair as binding
import finite16k_permit as permit
from finite16k_deadline import GuestDeadline
from finite16k_supervisor75 import Supervisor75
from finite16k_freshness import GuestChallenge, XdcChallenge
from finite16k_guest_gate import TARGETS, NS, argv_pin
from finite16k_guest_runtime import claim_once
from finite16k_inputs import MAX_PACKAGE, PROGRAMS, verify_program
from holder_pipe_transport import HolderPipe, INPUT_MAX

RUN = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
INPUT_SHA = "bc278fd12184bde4a5644365156816da9166e5806a8fdcbf43ae824ef1b1c1fc"
PACKAGE = f"sphere16k-inputs-{RUN}.zip"
ROLES = binding.ROLES


EXPERIMENTAL = "experimental-xdc-v1"


def observed_policy():
    from holder_clock_lane import BRACKET_NS
    from phases import CUTS
    return dict(profile=EXPERIMENTAL, period_ns=NS, bracket_ns=BRACKET_NS,
                rounds=128, horizon_ns=CUTS["publication"]*NS, future_drift_guarantee=False)


def _observed(pair):
    if "clock_policy" not in pair:
        return False
    if binding.encode(pair["clock_policy"]) != binding.encode(observed_policy()):
        raise ValueError("unsupported XDC service clock policy")
    return True


def _channel_check(link):
    # Linux only. Poll for loss without taking bytes from the authenticated reader.
    import select
    if type(link) is not HolderPipe:
        raise ValueError("original XDC pipe required")
    poller = select.poll()
    for stream in (link._stdin, link._stdout):
        poller.register(stream, select.POLLHUP | select.POLLERR | select.POLLNVAL)
    if poller.poll(0):
        raise InterruptedError("XDC channel disconnected")


def _paired_end(digest, transcript, claims, role):
    return dict(status="END_OBSERVED_READBACK", pair_sha256=digest,
                transcript_sha256=transcript, claims_sha256=binding.pin(claims),
                role=role, native_admission=False)


def inputs(raw):
    if type(raw) is not bytes or len(raw) > MAX_PACKAGE or sha256(raw).hexdigest() != INPUT_SHA:
        raise ValueError("original 16k input package required")
    with ZipFile(BytesIO(raw)) as z:
        return {name[:-5]: json.loads(z.read(name)) for name in z.namelist()}


def validate_pair(data, pair, digest):
    if (pair["run"] != RUN or binding.pin(pair) != digest or pair["native_admission"] is not False
            or set(pair["roles"]) != set(ROLES) or pair["lease"]["native_admission"] is not False
            or pair["lease"]["mode"] != "OFFLINE_FIXTURE_ONLY"):
        raise ValueError("unbound pair or unsupported authority")
    for r in ROLES:
        fixed, row, proof = data[r], pair["roles"][r], pair["lease"][r]
        h = proof["binding"]
        start = proof["t0_remote_lo_ns"]
        expected = dict(run=RUN, role=r, host=TARGETS[r][0], boot=TARGETS[r][1],
                        service=fixed["service"], argv_sha256=fixed["argv_sha256"],
                        origin_ns=start, readiness_ns=start+20*NS, active_ns=start+60*NS)
        if (binding.encode(row["scope"]) != binding.encode(expected)
                or row["argv"] != fixed["argv"] or argv_pin(row["argv"]) != fixed["argv_sha256"]
                or (h["run"], h["role"], h["unit"], h["boot"]) !=
                (RUN, r, fixed["holder_unit"], TARGETS[r][1])
                or proof["active_cutoff_ns"] != expected["active_ns"]):
            raise ValueError("fixed service and holder binding")
    src, dst = (pair["lease"][r]["binding"] for r in ROLES)
    for key in ("ca", "source_cert", "destination_cert"):
        if not re.fullmatch("[0-9a-f]{64}", src[key]) or src[key] != dst[key]:
            raise ValueError("different TLS pair")
    if any(not src[key] or not dst[key] or src[key] == dst[key]
           for key in ("invocation", "challenge")):
        raise ValueError("repeated holder identity")
    from holder_finite_readiness_gate import gate, PROFILE
    gate(pair["lease"], run=RUN, profile=PROFILE, t0_ns=pair["t0"], read_pair=None)


def _send(link, value, cutoff):
    raw = binding.encode(value)+b"\n"
    if len(raw) > INPUT_MAX or link.write_frame(raw, cutoff) != len(raw):
        raise ValueError("short service frame")


def _read(link, cutoff):
    raw = link.read_line(cutoff)
    if type(raw) is not bytes or not 1 < len(raw) <= INPUT_MAX:
        raise ValueError("service frame size")
    value = json.loads(raw)
    if type(value) is not dict or binding.encode(value)+b"\n" != raw:
        raise ValueError("noncanonical service frame")
    return value


def _identity(role, fixed):
    service = fixed["service"]
    actual = binding.manager(service)
    facts = binding.linux_facts()
    if (actual.get("Id") != service or actual.get("InvocationID") != facts["invocation"]
            or actual.get("MainPID") != str(os.getpid()) or actual.get("ActiveState") != "active"
            or actual.get("SubState") != "running" or actual.get("LoadState") != "loaded"
            or actual.get("ControlGroup") != "/system.slice/"+service
            or actual.get("ControlPID") != "0" or actual.get("Job") not in ("", "0")
            or (facts["host"], facts["boot"]) != TARGETS[role]):
        raise ValueError("service manager identity")


def serve(raw, pair, digest, role, state_fd, link, *, public):
    """Run inside the original service process. State lives outside the TLS directory."""
    data = inputs(raw)
    pair = deepcopy(pair)
    validate_pair(data, pair, digest)
    experimental = _observed(pair)
    if experimental:
        _channel_check(link)
    fixed = data[role]
    window = GuestDeadline(pair["roles"][role])
    cutoff = pair["roles"][role]["scope"]["readiness_ns"]
    window.check("readiness")
    _identity(role, fixed)
    claim = binding.claim_guest(pair, digest, role, fixed["argv"], state_fd=state_fd)["claim"]
    # A crash or refusal after either exclusive write must not reopen the attempt.
    binding._check_claim(state_fd, claim)
    window.check("readiness")
    _send(link, claim, cutoff)
    claims = _read(link, cutoff)
    if binding.encode(claims[role]) != binding.encode(claim):
        raise ValueError("changed service claim")
    def cancel():
        if experimental:
            _channel_check(link)
        window.check("active")
    active = binding.ActiveChecks(pair, digest, claims, role, cancel)
    supervisor = Supervisor75(active, raw, state_fd)
    guest = GuestChallenge(active)
    request = guest.issue()
    _send(link, request, cutoff)
    if _read(link, cutoff) != {"read": binding.pin(request)}:
        raise ValueError("wrong readback request")
    binding._check_claim(state_fd, claim)
    window.check("readiness")
    observed = supervisor.observe()
    window.check("readiness")
    _send(link, observed, cutoff)
    frame = _read(link, cutoff)
    statement = permit.verify(frame, public, pair, INPUT_SHA, claims, role, request, observed)
    result = guest.consume(frame["reply"])
    permit.burn(state_fd, statement, role, cutoff, time.monotonic_ns)
    result["transcript_sha256"] = supervisor.confirm_readback(statement)
    _identity(role, fixed)
    binding._check_claim(state_fd, claim)
    window.check("readiness")
    if experimental:
        active.check_cancelled()
    _send(link, dict(result, role=role, claim_sha256=binding.pin(claim)), cutoff)
    if experimental:
        try:
            expected = _paired_end(digest, result["transcript_sha256"], claims, role)
            if binding.encode(_read(link, cutoff)) != binding.encode(expected):
                raise ValueError("unconfirmed XDC pair")
            window.check("readiness")
            binding._check_claim(state_fd, claim)
        finally:
            active.closed = True
    return result


def coordinate(raw, pair, digest, watch, links, state_fd, *, issuer):
    """Use existing supervised channels. No new transport, remote commands or retries."""
    if set(links) != set(ROLES) or links["source"] is links["destination"]:
        issuer.close()
        raise ValueError("two independent service channels required")
    try:
        pair = deepcopy(pair)
        validate_pair(inputs(raw), pair, digest)
        cutoff = pair["t0"]+20*NS
        watch.check(pair, "readiness")
        claim_once(state_fd, dict(run=RUN, pair_sha256=digest, inputs_sha256=INPUT_SHA,
                                  native_admission=False), ready_ns=cutoff, clock=watch.clock)
        claims = {r: _read(links[r], cutoff) for r in ROLES}
        binding._claim_scope(pair, claims)
        for r in ROLES:
            _send(links[r], claims, cutoff)
        requests = {r: _read(links[r], cutoff) for r in ROLES}

        observations = {}

        def read_pair(deadline):
            frames, observed, before = {}, {}, {}
            for r in ROLES:
                before[r] = watch.clock()
                _send(links[r], {"read": binding.pin(requests[r])}, deadline)
            for r in ROLES:
                item = _read(links[r], deadline)
                after = watch.clock()
                watch.check_readback(pair, r, before[r], after, item["guest_bracket_ns"])
                observations[r] = binding.pin(item)
                observed[r] = item["claim"]
                public = item["public"]
                for sample in ("before", "after"):
                    public[sample]["directory"] = tuple(public[sample]["directory"])
                frames[r] = dict(origin_xdc_ns=pair["t0"], xdc_bracket_ns=(before[r], after),
                                 holder_pid=item["holder_pid"], public=public,
                                 binding=pair["lease"][r]["binding"])
            return frames, observed

        challenge = XdcChallenge(watch, pair, claims, read_pair)
        replies = issuer.issue(pair, INPUT_SHA, claims, requests, observations, challenge,
                               state_fd, watch, cutoff)
        transcript_sha = binding.pin(replies["source"]["statement"])
        for r in ROLES:
            watch.check(pair, "readiness")
            _send(links[r], replies[r], cutoff)
        for r in ROLES:
            ack = _read(links[r], cutoff)
            expected = dict(status="MATCHING_RESPONSE_ONLY", native_admission=False,
                            role=r, claim_sha256=binding.pin(claims[r]), transcript_sha256=transcript_sha)
            if binding.encode(ack) != binding.encode(expected):
                raise ValueError("missing service acknowledgement")
        watch.acknowledge(pair, transcript_sha)
        if _observed(pair):
            for r in ROLES:
                watch.check(pair, "readiness")
                _send(links[r], _paired_end(digest, transcript_sha, claims, r), cutoff)
            watch.check(pair, "readiness")
        return dict(run=RUN, pair_sha256=digest, claims=claims, transcript_sha256=transcript_sha,
                    native_admission=False, status="PAIRED_SERVICE_READBACK_ONLY")
    except BaseException:
        with watch.lock:
            watch.failed = True
        raise
    finally:
        issuer.close()
        try:
            links["source"].close_input()
        finally:
            links["destination"].close_input()


def _owned_file(root, name, maximum):
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(name, flags, dir_fd=root), "rb") as f:
        s = os.fstat(f.fileno())
        if (not stat.S_ISREG(s.st_mode) or s.st_uid != 60002 or s.st_nlink != 1
                or s.st_mode & 0o022 or not 0 < s.st_size <= maximum):
            raise ValueError("staged file metadata")
        raw = f.read(maximum+1)
        if len(raw) != s.st_size or len(raw) > maximum:
            raise ValueError("staged input extent")
        return raw


def _selection(data, pair, role, root, stage):
    from finite16k_selection import selected_sources
    from contextlib import nullcontext
    if not _observed(pair):
        if "delta_receipts" in pair:
            raise ValueError("unexpected experimental selection")
        return nullcontext()
    raw = _owned_file(root, "collector.zip", 1141566)
    if sha256(raw).hexdigest() != pair["collector_sha256"]:
        raise ValueError("wrong collector")
    with ZipFile(BytesIO(raw)) as archive:
        expected = {n:sha256(archive.read(n)).hexdigest() for n in archive.namelist()}
    return selected_sources(Path(data["config"][role]["checkout"]), stage, expected,
                            pair["delta_receipts"][role], role)


def entry(role, digest, link, *, public):
    # Stage and executable roots are determined by the fixed package, never by an argv path.
    if role not in ROLES or not re.fullmatch("[0-9a-f]{64}", digest):
        raise ValueError("exact service arguments")
    stage = Path(__file__).resolve().parent
    flags = os.O_DIRECTORY | os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
    root = os.open(stage, flags)
    try:
        from finite16k_guest_runtime import _scope_dir
        _scope_dir(root)
        raw = _owned_file(root, PACKAGE, MAX_PACKAGE)
        data = inputs(raw)
        target = data["config"][role]
        manifest = Path(target["build_manifest"])
        if stage != manifest.parent or Path.cwd() != Path(target["checkout"]):
            raise ValueError("fixed service root")
        if sha256(_owned_file(root, manifest.name, 65536)).hexdigest() != data["index"]["sha256"][manifest.name]:
            raise ValueError("staged manifest mismatch")
        binary = Path(target["binaries"])/PROGRAMS[role]
        if (binary.resolve(strict=True) != binary or binary.stat().st_uid != 60002
                or stat.S_IMODE(binary.stat().st_mode) != 0o500
                or verify_program(binary, data["release-build-manifest"], role) != data[role]["binary"]):
            raise ValueError("staged role binary mismatch")
        original = _owned_file(root, "pair.json", 16384)
        if sha256(original).hexdigest() != digest:
            raise ValueError("pair file digest")
        pair = json.loads(original)
        if binding.encode(pair) != original:
            raise ValueError("noncanonical staged pair")
        state = os.open("entry-state", flags, dir_fd=root)
        try:
            _scope_dir(state)
            if os.fstat(root).st_dev != os.fstat(state).st_dev:
                raise ValueError("separate claim mount")
            validate_pair(data, pair, digest)
            with _selection(data, pair, role, root, stage) as selected:
                if selected is not None:
                    from finite16k_selection import check_import
                    _identity(role, data[role])
                    window = GuestDeadline(pair["roles"][role])
                    window.check("readiness")
                    check_import(selected, Path(target["checkout"]), sys.executable, data[role]["argv"], role)
                    window.check("readiness")
                return serve(raw, pair, digest, role, state, link, public=public)
        finally:
            os.close(state)
    finally:
        os.close(root)



class ServiceClocks:
    """Supervise preopened pinned clock channels throughout one service exchange."""

    def __init__(self, t0, links, processes):
        from threading import Event, Thread
        from finite16k_clock import ClockWatch
        from holder_clock_settlement import settlement
        self.watch = ClockWatch(RUN, t0, clock=time.monotonic_ns)
        self.stop = Event()
        self.links = dict(links)
        self.processes = dict(processes)
        self.settle = settlement(self.links, self.processes)
        for r in ROLES:
            proc, link = self.processes[r], self.links[r]
            if (proc.stdin is not link._stdin or proc.stdout is not link._stdout
                    or proc.stderr is None or proc.poll() is not None):
                raise ValueError("original clock process pipes required")
        self.error = None
        self.thread = Thread(target=self._collect, name="sphere16k-clock-pair")

    def _collect(self):
        try:
            self.watch.collect(self.links, self.stop, self.settle)
        except BaseException as exc:
            self.error = exc

    def __enter__(self):
        self.thread.start()
        return self

    def exchange(self, raw, pair, digest, links, state_fd, *, issuer):
        try:
            if any(a is b for a in links.values() for b in self.links.values()):
                raise ValueError("dedicated clock links required")
            self.watch.bind_service(pair)
            return coordinate(raw, pair, digest, self.watch, links, state_fd, issuer=issuer)
        except BaseException:
            issuer.close()
            self.stop.set()
            raise

    def finish(self, report, phases, persist):
        try:
            return self._finish(report, phases, persist)
        except BaseException:
            with self.watch.lock:
                self.watch.failed = True
            self.stop.set()
            raise

    def _finish(self, report, phases, persist):
        w = self.watch
        if (not w.transcript or report["transcript_sha256"] != w.transcript
                or report["run"] != RUN or report["pair_sha256"] != w.digest):
            raise ValueError("wrong service receipt")
        if not w.publishable.wait(max(0, (w.t0+127*NS-w.clock())/NS)):
            raise TimeoutError("missing publication samples")
        saved = persist(w.pending())
        w.begin_archive(saved, phases)
        self.thread.join(max(0, (w.t0+129*NS-w.clock())/NS))
        if self.thread.is_alive() or self.error:
            raise RuntimeError("clock collection incomplete") from self.error
        return w.finish(saved)

    def __exit__(self, kind, value, traceback):
        self.stop.set()
        self.thread.join(1)
        for proc in self.processes.values():
            if proc.poll() is None:
                proc.kill()
        for proc in self.processes.values():
            proc.wait(timeout=1)
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                stream.close()
        self.thread.join(1)
        if self.thread.is_alive() or (kind is None and not self.watch.finished):
            raise RuntimeError("unfinished clock session") from self.error


if __name__ == "__main__":
    if (len(sys.argv) != 7 or sys.argv[1::2] != ["--role", "--pair-sha256", "--xdc-public"]
            or not re.fullmatch("[0-9a-f]{64}", sys.argv[6])):
        raise SystemExit("expected fixed service role, pair digest and independent XDC public key")
    entry(sys.argv[2], sys.argv[4], HolderPipe(sys.stdout.buffer, sys.stdin.buffer),
          public=bytes.fromhex(sys.argv[6]))
    raise SystemExit("NATIVE_DISABLED: readback is not launch authority")
