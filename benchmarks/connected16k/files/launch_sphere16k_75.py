"""Controller-side prerequisites for the fixed SPHERE 16k pair and 75-second holders.

No clock dictionary, local check or readback receipt is a traffic capability.
"""
from contextlib import ExitStack
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import sys
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT/"xdc-harmonized-20261212"))
sys.path.append(str(ROOT.parent/"connected16k-t0-binding01"))
sys.path.append(str(ROOT.parent/"connected16k-lease-review01/continuation01"))
from finite16k_service import EXPERIMENTAL, observed_policy, ServiceClocks, NS, ROLES, RUN, TARGETS, PACKAGE, inputs
from finite16k_pair import encode, pin
from phases import CUTS

TIME_SEAL = "957570c7971ad56495fb2d91005a87be8e8c57c809da563b9bd3d71a92aee0f4"
XDC_ADMIN_SHA = "daa71b877fc850851c5d7f3323155e105989842bf4ce13937f655842f80afdfe"
ADMIN_SHA = "9cbf4768757acb443df2093599be9385af58d1dda43f217b114beaea265fb89b"
SERVICE_SHA = "439a4146a6e1c0aa84de50fa32601e1663ac6e94b72b915f03e722572183b034"


PAYLOADS = {
    "source": (6902196, "2147ae42bcc8e0afd6dcee9520dbd559b4b46a73caa799d7ea3b7e7340066f29"),
    "destination": (6236912, "15a5b22fc7d513cebe30132816538288ebfdd37ea448edc307bd74c3379348de"),
}


def _role_payload(role, spec, config):
    size, digest = PAYLOADS[role]
    path = ROOT/f"sphere16k-selected-payload-{role}-{RUN}.zip"
    raw = _verified(path, digest, size)
    if len(raw) != size:
        raise ValueError("role payload length")
    with ZipFile(BytesIO(raw)) as z:
        name = "bin/"+spec["binary"]["name"]
        if sorted(z.namelist()) != [name, "payload.json", "role.json", "service.zip"]:
            raise ValueError("role payload inventory")
        meta = json.loads(z.read("payload.json"))
        if ((meta["run"], meta["role"], meta["host"], meta["boot"]) != (RUN,role,*TARGETS[role])
                or meta["admin_sha256"] != ADMIN_SHA or meta["native_admission"] is not False
                or meta["required_commit"] != config["source_sha"]
                or meta["checkout"] != config[role]["checkout"]
                or meta["binary_directory"] != config[role]["binaries"]
                or meta["sha256"] != {name:spec["binary"]["sha256"],"role.json":pin(spec),
                                      "service.zip":SERVICE_SHA}
                or z.getinfo(name).file_size != spec["binary"]["bytes"]
                or z.getinfo(name).external_attr >> 16 != 0o100500):
            raise ValueError("role payload binding")
        for member, expected in meta["sha256"].items():
            if sha256(z.read(member)).hexdigest() != expected:
                raise ValueError("role payload member")
    return raw


def _verified(path, digest, maximum):
    if path.is_symlink() or not path.is_file() or path.stat().st_size > maximum:
        raise ValueError("invalid input: "+path.name)
    with path.open("rb") as stream:
        raw = stream.read(maximum+1)
    if len(raw) > maximum or sha256(raw).hexdigest() != digest:
        raise ValueError("digest mismatch: "+path.name)
    return raw


def _authority():
    base = ROOT.parent/"connected16k-time-source01-02f54d5f"
    seal = json.loads(_verified(base/"SEAL.json", TIME_SEAL, 4096))
    path = base/"binding.py"
    raw = _verified(path, seal[path.name], 16384)
    scope = dict(__file__=str(path), __name__="_qualified_time_source")
    exec(compile(raw, str(path), "exec"), scope)
    return scope["APPROVED_SOURCES"], scope["compose"]


def _service():
    raw = _verified(ROOT/f"sphere16k-service-selected75-{RUN}.zip", SERVICE_SHA, 262144)
    with ZipFile(BytesIO(raw)) as z:
        index = json.loads(z.read("service-index.json"))
        package = z.read(PACKAGE)
        for name in ("finite16k_selection.py", "finite16k_stop75.py", "finite16k_runtime75.py", "finite16k_supervisor75.py", "finite16k_service.py"):
            local = ROOT/"xdc-harmonized-20261212"/name
            if z.read(name) != _verified(local, index["sha256"][name], 65536):
                raise ValueError("supervised service source mismatch")
    data = inputs(package)
    if (index["run"] != RUN or data["index"]["run"] != RUN
            or data["index"]["expected_measurements"] != 320000
            or package != (ROOT/PACKAGE).read_bytes()):
        raise ValueError("different service inputs")
    return raw, index, data


def _admin_package(raw, data, *, experimental=False):
    from sphere16k_admin75 import build
    profile = "xdc-v1" if experimental else "selected"
    return (ROOT/f"sphere16k-admin75-{profile}-{RUN}.zip",
            build(raw, SERVICE_SHA, RUN, data, TARGETS, CUTS, experimental=experimental))


def admin_package(*, experimental=False):
    raw, _, data = _service()
    return _admin_package(raw, data, experimental=experimental)


def _package_inputs():
    from sphere16k_admin75 import verify
    raw, index, data = _service()
    path, expected = _admin_package(raw, data)
    admin_sha = verify(path, expected)
    if admin_sha != ADMIN_SHA:
        raise ValueError("unreviewed administrative package identity")
    with ZipFile(BytesIO(expected)) as z:
        approval = json.loads(z.read("admin-index.json"))
        roles = {r:json.loads(z.read(r+".json")) for r in ROLES}
        if z.read("service.zip") != raw:
            raise ValueError("service differs from administrative release")
    return index, data, approval, roles


def _administrative_inputs(*, experimental=False):
    if type(experimental) is not bool:
        raise ValueError("explicit clock profile required")
    if experimental:
        from sphere16k_session import current_native
        native=current_native()
        if native is not None:
            return native.check()
    index, data, approval, roles = _package_inputs()
    if experimental:
        from sphere16k_admin75 import verify
        path, expected = admin_package(experimental=True)
        if verify(path,expected) != XDC_ADMIN_SHA:
            raise ValueError("unreviewed XDC administrative package")
        with ZipFile(BytesIO(expected)) as archive:
            selected = json.loads(archive.read("admin-index.json"))
        parent = dict(approval)
        parent["qualified_parent_sha256"] = ADMIN_SHA
        parent["clock_policy"] = observed_policy()
        parent["required"] = ["live_xdc_watch" if item=="qualified_clock_source" else item
                              for item in approval["required"]]
        if encode(selected) != encode(parent):
            raise ValueError("experimental change outside clock policy")
        from sphere16k_session import bind_session
        approval = bind_session(selected)
    for role in ROLES:
        _role_payload(role, roles[role], data["config"])
    return index, data, approval, roles


def preflight(*, experimental=False):
    if type(experimental) is not bool:
        raise ValueError("explicit clock profile required")
    index, data, approval, roles = _administrative_inputs(experimental=experimental)
    registry, _ = _authority()
    sources = [key for key, value in registry.items() if value["clock_ids"]["run"] == RUN
               and all(value["clock_ids"][r] == TARGETS[r][1] for r in ROLES)]
    blocks = []
    if experimental:
        _collector()
        _delta_receipts()
        _installed_services()
        blocks.append("LIVE_XDC_WATCH_REQUIRED")
    elif not sources:
        blocks.append("NO_APPROVED_CLOCK_SOURCE_FOR_PAIR")
    from finite16k_traffic import release_blockers
    blocks.extend(release_blockers(index,data,approval,roles,experimental=experimental))
    return dict(clock_profile=EXPERIMENTAL if experimental else "qualified",
                run=RUN, admin_sha256=XDC_ADMIN_SHA if experimental else ADMIN_SHA, service_sha256=SERVICE_SHA, service_scope=index["scope"],
                payload_sha256={r:PAYLOADS[r][1] for r in ROLES},
                blockers=blocks, tls_seconds=75, horizon_seconds=CUTS["publication"],
                native_admission=False, traffic_started=False)


INSTALL_SHA = "d9c242c61e94e1fdc4ba4236052dd9ee741171682aacbc1d8038bbc0d5b8acbf"


def _installed_services():
    """Pin past readback only. Live identity must be checked again before start."""
    path = ROOT/f"service-install-{RUN}-{SERVICE_SHA[:12]}.json"
    record = json.loads(_verified(path,INSTALL_SHA,16384))
    rows = record["readback"]
    if (record["run"] != RUN or record["admin_sha256"] != ADMIN_SHA
            or record["service_sha256"] != SERVICE_SHA or record["profile"] != EXPERIMENTAL
            or record["verified"] is not True or record["traffic_started"] is not False
            or record["service_started"] is not False or set(rows) != set(ROLES)
            or rows != record["written"] or set(record["imports"]) != set(ROLES)):
        raise ValueError("unconfirmed service installation")
    for role, row in rows.items():
        expected = dict(role=role,sha=SERVICE_SHA,imports=True,native_admission=False)
        if (encode(record["imports"][role]) != encode(expected)
                or (row["role"],row["digest"],row["count"]) != (role,SERVICE_SHA,34)
                or any(type(row[k]) is not int or row[k]<=0 for k in ("device","inode"))):
            raise ValueError("service receipt identity")
    return rows


def _delta_receipts():
    from finite16k_selection import DELTA
    raw = _verified(ROOT/f"transfer19-{RUN}.json",
                    "4f6cc2162597225a9f12e9e6f65e3a3791e97ef76954d112f6994b3976af3314",16384)
    record = json.loads(raw)
    rows = record["readback"]
    if (record["run"] != RUN or record["sha256"] != DELTA or record["verified"] is not True
            or set(rows) != set(ROLES) or rows != record["written"]
            or any((rows[r]["role"],rows[r]["count"],rows[r]["digest"]) != (r,19,DELTA) for r in ROLES)):
        raise ValueError("unconfirmed delta transfer")
    return rows


def bind_administrative_pair(pair, *, experimental=False):
    """Include the exact administrative proposal in both claims and the XDC signature."""
    from copy import deepcopy
    from finite16k_service import validate_pair
    _, data, approval, roles = _administrative_inputs(experimental=experimental)
    if type(experimental) is not bool:
        raise ValueError("explicit clock profile required")
    bound = deepcopy(pair)
    if experimental:
        if "collector_sha256" in bound and bound["collector_sha256"] != COLLECTOR_SHA:
            raise ValueError("different collector")
        bound["collector_sha256"] = COLLECTOR_SHA
        receipts = _delta_receipts()
        if "delta_receipts" in bound and encode(bound["delta_receipts"]) != encode(receipts):
            raise ValueError("changed archive identity")
        bound["delta_receipts"] = receipts
        installed = _installed_services()
        if "service_receipts" in bound and encode(bound["service_receipts"]) != encode(installed):
            raise ValueError("changed service archive identity")
        bound["service_receipts"] = installed
        if "clock_policy" in bound and encode(bound["clock_policy"]) != encode(observed_policy()):
            raise ValueError("changed experimental clock policy")
        bound["clock_policy"] = observed_policy()
    elif any(k in bound for k in ("clock_policy","collector_sha256","delta_receipts","service_receipts")):
        raise ValueError("experimental pair outside XDC profile")
    validate_pair(data, bound, pin(bound))
    if (approval["run"] != bound["run"] or approval["tls_seconds"] != 75
            or approval["deadlines_seconds"] != CUTS or approval["launch_allowed"] is not False):
        raise ValueError("unexpected administrative scope")
    for r in ROLES:
        scope = bound["roles"][r]["scope"]
        holder = bound["lease"][r]["binding"]
        spec = roles[r]
        if ((scope["role"], scope["host"], scope["boot"], scope["service"],
             scope["argv_sha256"], holder["unit"]) !=
                (spec["role"], spec["host"], spec["boot"], spec["unit"],
                 spec["argv_sha256"], spec["tls_unit"])
                or spec["native_enabled"] is not False or spec["binary"] != data[r]["binary"]):
            raise ValueError("administrative and service roles differ")
    pins = dict(admin_sha256=XDC_ADMIN_SHA if experimental else ADMIN_SHA, service_sha256=SERVICE_SHA,
                payload_sha256={r:PAYLOADS[r][1] for r in ROLES},
                roles={r:pin(roles[r]) for r in ROLES})
    if "administrative" in bound and encode(bound["administrative"]) != encode(pins):
        raise ValueError("different administrative binding")
    bound["administrative"] = pins
    if len(encode(bound)) > 16384:
        raise ValueError("administrative pair exceeds staged input limit")
    return bound


COLLECTOR = ROOT/f"sphere16k-collector-{RUN}.zip"
COLLECTOR_SHA = "8a8f1d6a6da05963d95df1167700c8e3200882b395ee97832fad88e59b84734b"


def _collector():
    raw = _verified(COLLECTOR,COLLECTOR_SHA,1141566)
    with ZipFile(BytesIO(raw)) as archive:
        scripts = {name:sha256(archive.read(name)).hexdigest() for name in archive.namelist()}
    if len(scripts) != 123:
        raise ValueError("incomplete collector")
    return raw, scripts


def _control_stage(pair, role, spec, args):
    """Prepare role-specific reviewed bytes, without authority or transport."""
    from sphere16k_session import current_native
    native=current_native()
    if native is not None:
        return native.stage(pair,role,spec,args)
    import re
    from zipfile import ZipInfo
    if (role not in ROLES or spec["role"] != role or spec["run"] != RUN
            or pin(spec) != pair["administrative"]["roles"][role]
            or (spec["host"],spec["boot"]) != TARGETS[role]
            or args[:5] != ("--role",role,"--pair-sha256",pin(pair),"--xdc-public")
            or len(args) != 6 or not re.fullmatch("[0-9a-f]{64}",args[5])
            or args[5] == "0"*64):
        raise ValueError("control stage identity")
    from finite16k_traffic import action_hashes
    hashes = action_hashes(spec,pin(pair),args[5])
    service, _, _ = _service()
    if sha256(service).hexdigest() != pair["administrative"]["service_sha256"]:
        raise ValueError("changed staged service")
    metadata = dict(role=role, run=RUN, pair_sha256=pin(pair), action_sha256=hashes,
                    binary=spec["binary"], payload_sha256=PAYLOADS[role][1],
                    xdc_public=args[5], native_admission=False)
    out = BytesIO()
    with ZipFile(BytesIO(service)) as source, ZipFile(out,"w") as target:
        def add(name, data, mode=0o100600):
            entry = ZipInfo(name)
            entry.create_system = 3
            entry.external_attr = mode << 16
            target.writestr(entry, data)
        for name in source.namelist():
            if Path(name).name != name or name in ("pair.json","stage.json","entry-state",".",".."):
                raise ValueError("unexpected control member")
            add(name, source.read(name))
        if "clock_policy" in pair:
            collector, scripts = _collector()
            if pair.get("collector_sha256") != sha256(collector).hexdigest():
                raise ValueError("collector not bound to pair")
            with ZipFile(BytesIO(_role_payload(role,spec,inputs(source.read(PACKAGE))["config"]))) as payload:
                if json.loads(payload.read("payload.json"))["reference_scripts"] != scripts:
                    raise ValueError("collector differs from role inventory")
            add("collector.zip",collector,0o100400)
        add("pair.json", encode(pair))
        add("stage.json", encode(metadata))
        add("entry-state/", b"", 0o40700)
    if out.tell() > 2097152:
        raise ValueError("control stage exceeds 2 MiB")
    return out.getvalue()


class AdministrativeSession:
    """Bind the pinned package to one existing two-role service readback."""
    def __init__(self, pair, *, experimental=False):
        from finite16k_service import INPUT_SHA, permit
        from threading import Lock
        self._lock = Lock()
        self._experimental = experimental
        self._pair = bind_administrative_pair(pair, experimental=experimental)
        if encode(pair) != encode(self._pair):
            raise ValueError("stage the bound pair before creating the issuer")
        self._issuer = permit.Issuer(self._pair, INPUT_SHA)
        self._issued = False
        self._stages = {}
        self._stage_pins = {}

    def close(self):
        with self._lock:
            if self._issuer is not None:
                self._issuer.close()
                self._issuer = None

    def control_stages(self):
        """Only expose immutable control bytes during the original session."""
        with self._lock:
            if not self._issued or self._issuer is None:
                raise ValueError("control stages unavailable")
            return dict(self._stages)

    def service_arguments(self):
        with self._lock:
            if self._issued or self._issuer is None:
                raise ValueError("service arguments already issued")
            try:
                _, _, _, roles = _administrative_inputs(experimental=self._experimental)
                result = {}
                for r in ROLES:
                    start = roles[r]["actions"]["start_endpoint"]
                    args = self._issuer.service_args(r)
                    if (tuple(start["program"][-2:]) != args[:2]
                            or tuple(v[0] for v in start["required_arguments"]) != args[2::2]
                            or args[3] != pin(self._pair)):
                        raise ValueError("service arguments differ from administrative scope")
                    result[r] = args
                if result["source"][-1] != result["destination"][-1]:
                    raise ValueError("different XDC public keys")
                self._stages = {r:_control_stage(self._pair,r,roles[r],result[r]) for r in ROLES}
                self._stage_pins = {r:sha256(raw).hexdigest() for r,raw in self._stages.items()}
                self._issued = True
                return result
            except BaseException:
                self._issuer.close()
                self._issuer = None
                raise

    def exchange(self, session, links, state_fd):
        with self._lock:
            if not self._issued or self._issuer is None:
                raise ValueError("service exchange unavailable")
            issuer, self._issuer = self._issuer, None
        try:
            with ExitStack() as cleanup:
                for role in ROLES:
                    if role in links:
                        cleanup.callback(links[role].close_input)
                if self._experimental != isinstance(session, ObservedSession):
                    raise ValueError("wrong XDC session profile")
                pair = bind_administrative_pair(self._pair, experimental=self._experimental)
                if (set(self._stages) != set(ROLES)
                        or any(sha256(self._stages[r]).hexdigest() != self._stage_pins[r] for r in ROLES)):
                    raise ValueError("control stage changed before exchange")
                report = session.exchange((ROOT/PACKAGE).read_bytes(), pair, pin(pair), links,
                                          state_fd, issuer=issuer)
                if (report["pair_sha256"] != pin(pair) or report["native_admission"] is not False
                        or report["status"] != "PAIRED_SERVICE_READBACK_ONLY"):
                    raise ValueError("unexpected service acknowledgement")
                return dict(report, administrative=pair["administrative"], local_stage_sha256=dict(self._stage_pins))
        except BaseException:
            with session.watch.lock:
                session.watch.failed = True
            session.stop.set()
            raise
        finally:
            issuer.close()


class _WatchedLink:
    """Check the original watch while waiting for a partial service frame."""
    def __init__(self, session, pair, link):
        self.session, self.pair, self.link = session, pair, link

    def _check(self):
        if self.session.stop.is_set() or any(v.is_set() for v in self.session.veto.values()):
            raise InterruptedError("XDC cancellation")
        self.session.watch.check(self.pair, "readiness")

    def read_line(self, cutoff):
        import time
        while True:
            self._check()
            # HolderPipe keeps incomplete bytes in its bounded pending buffer.
            until = min(cutoff, time.monotonic_ns()+50_000_000)
            try:
                line = self.link.read_line(until)
            except TimeoutError:
                if until >= cutoff or time.monotonic_ns() < until:
                    raise
                continue
            self._check()
            return line

    def write_frame(self, frame, cutoff):
        self._check()
        count = self.link.write_frame(frame, cutoff)
        self._check()
        return count

    def close_input(self):
        self.link.close_input()


class ObservedSession(ServiceClocks):
    """XDC-owned supervision, with no prediction of guest clock behavior."""
    def __init__(self, t0, links, processes):
        super().__init__(t0, links, processes)
        from threading import Event
        self.veto = {r:Event() for r in ROLES}

    def _abort(self):
        with self.watch.lock:
            self.watch.failed = True
        self.stop.set()
        for event in self.veto.values():
            event.set()

    def _collect(self):
        super()._collect()
        if self.error is not None:
            self._abort()

    def exchange(self, raw, pair, digest, links, state_fd, *, issuer):
        try:
            if (encode(pair.get("clock_policy")) != encode(observed_policy())
                    or self.thread is not self.watch.collector or not self.thread.is_alive()
                    or self.stop.is_set() or self.watch.run != RUN
                    or any(proc.poll() is not None for proc in self.processes.values())):
                raise ValueError("original running XDC streams required")
            from holder_pipe_transport import HolderPipe
            if (set(links) != set(ROLES) or links["source"] is links["destination"]
                    or any(type(link) is not HolderPipe or any(link is c for c in self.links.values())
                           for link in links.values())):
                raise ValueError("dedicated original service pipes required")
            watched = {r:_WatchedLink(self, pair, links[r]) for r in ROLES}
            return super().exchange(raw, pair, digest, watched, state_fd, issuer=issuer)
        except BaseException:
            self._abort()
            issuer.close()
            raise

    def check_active(self, pair, transcript):
        """Veto both roles on the first failed check. No signed readback grants traffic."""
        w = self.watch
        try:
            with w._guard() as now:
                w._fresh(now)
                if (self.stop.is_set() or self.thread is not w.collector or not self.thread.is_alive()
                        or any(proc.poll() is not None for proc in self.processes.values())
                        or w.settled or w.digest != pin(pair) or not w.transcript
                        or w.transcript != transcript or w.signed_prefix is None
                        or encode(pair.get("clock_policy")) != encode(observed_policy())
                        or len(w.rows["source"]) != len(w.rows["destination"])
                        or now >= w.t0+CUTS["active"]*NS):
                    raise ValueError("inactive XDC pair")
                w._verify_signed_prefix()
                w._check_probes(pair)
        except BaseException:
            self._abort()
            raise

    def finish(self, report, phases, persist):
        try:
            result = super().finish(report, phases, persist)
            return dict(result, clock_policy=observed_policy())
        except BaseException:
            self._abort()
            raise


def _windows(mapped, holder, *, t0, now, reserve):
    """Apply both sides of the uncertainty interval. No conversion through wall time."""
    if (set(mapped) != set(ROLES) or set(holder) != set(ROLES)
            or any(type(v) is not int for v in (t0,now,reserve)) or reserve <= 0
            or not 0 <= t0 <= now < t0+CUTS["readiness"]*NS):
        raise ValueError("original controller window")
    out = {}
    for r in ROLES:
        m, h = mapped[r], holder[r]
        lo, hi, drift = m["offset_lo_ns"], m["offset_hi_ns"], m["drift_ns"]
        origin = h["origin_ns"]
        unit = f"nbsr-load-{RUN}-{r}-tls-expiry.service"
        if (any(type(v) is not int for v in (lo,hi,drift,origin,m["t0_ns"],m["valid_through_ns"],h["runtime_ns"]))
                or (m["run"],m["role"],m["boot"],m["t0_ns"]) != (RUN,r,TARGETS[r][1],t0)
                or (h["run"],h["role"],h["boot"],h["unit"]) != (RUN,r,TARGETS[r][1],unit)
                or lo > hi or drift < 0 or m["valid_through_ns"] < t0+CUTS["publication"]*NS
                or origin < 0 or origin % 1000 or h["runtime_ns"] != 75*NS):
            raise ValueError("clock or 75-second holder scope")
        earliest, latest = t0+lo-drift, t0+hi+drift
        expiry = origin+75*NS
        coverage = latest+CUTS["active"]*NS
        if (earliest < 0 or origin > now+lo-drift
                or now+hi+drift >= earliest+CUTS["readiness"]*NS
                or expiry <= coverage+max(NS,reserve)):
            raise ValueError("insufficient paired TLS coverage")
        out[r] = dict(origin_ns=earliest, readiness_ns=earliest+CUTS["readiness"]*NS,
                      active_ns=earliest+CUTS["active"]*NS, coverage_until_ns=coverage,
                      not_after_ns=expiry)
    return out


def qualified_windows(watch, pair, *, identity, t0, now, controller_xdc, source_id, holders):
    """Join original controller brackets to the actual XDC streams before any transfer."""
    registry, compose = _authority()
    if type(source_id) is not str or source_id not in registry:
        raise ValueError("no approved clock source")
    bound = bind_administrative_pair(pair)
    if pin(bound) != pin(pair):
        raise ValueError("clock proof missing administrative binding")
    pair = bound
    expected = dict(identity)
    if (expected["run"] != RUN or any(expected[r] != TARGETS[r][1] for r in ROLES)
            or pair["run"] != RUN or pair["t0"] != watch.t0):
        raise ValueError("clock identity")
    with watch._guard() as instant:
        watch._running(pair, instant)
        watch._check_probes(pair)
        probes = {r:[dict(send_ns=b, remote_ns=g, receive_ns=a)
                     for b,a,g,*_ in watch.rows[r][:3]] for r in ROLES}
    raw = encode(dict(identity=expected, t0_ns=t0, now_ns=now,
                      controller_xdc=controller_xdc, roles=probes))
    mapped = compose(raw, expected, registry[source_id])
    # Project the original cutoff onto XDC using the earliest possible offset.
    ctrl = controller_xdc
    drift = registry[source_id]["limits_ns"]["controller_xdc"]
    minimum_offset = max(x["remote_ns"]-x["receive_ns"] for x in ctrl)-drift
    if watch.t0 > t0+minimum_offset:
        raise ValueError("XDC deadline later than controller cutoff")
    windows = _windows(mapped, holders, t0=t0, now=now, reserve=pair["lease"]["reserve_ns"])
    for r in ROLES:
        proof, window = pair["lease"][r], windows[r]
        h = holders[r]
        if (any(h[k] != v for k,v in proof["binding"].items())
                or proof["not_after_ns"] != window["not_after_ns"]
                or proof["coverage_until_ns"] < window["coverage_until_ns"]
                or any(pair["roles"][r]["scope"][k] > window[k]
                       for k in ("origin_ns","readiness_ns","active_ns"))):
            raise ValueError("guest deadline or TLS identity differs from qualified mapping")
    with watch._guard() as instant:
        watch._running(pair, instant)
        latest_now = max(now, instant-minimum_offset)
        if latest_now >= t0+CUTS["readiness"]*NS:
            raise TimeoutError("controller readiness expired")
    _windows(mapped, holders, t0=t0, now=latest_now, reserve=pair["lease"]["reserve_ns"])
    return dict(pair_sha256=pin(pair), source_id=source_id, evidence_sha256=sha256(raw).hexdigest(),
                windows=windows, native_admission=False)


if __name__ == "__main__":
    if sys.argv[1:] not in (["--check"], ["--check","--experimental-xdc"]):
        raise SystemExit("expected --check [--experimental-xdc]")
    result = preflight(experimental=len(sys.argv)==3)
    print(json.dumps(result, sort_keys=True))
    raise SystemExit(2 if result["blockers"] else 0)
