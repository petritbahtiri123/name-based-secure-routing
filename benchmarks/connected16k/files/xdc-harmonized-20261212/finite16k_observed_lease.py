"""Derive conservative work and coverage bounds from the current XDC collector."""
from copy import deepcopy
from hashlib import sha256
import json
import re
import time

from finite16k_service import NS, RUN, TARGETS, ROLES, observed_policy
from finite16k_pair import encode,pin
from finite16k_owner import validate_scope
from finite16k_deadline import anchors
from holder_initial_clock import BRACKET_NS, xdc_utc_window
from phases import CUTS


def _map(raw,digest,binding,t0,prepared,origin,reserve):
    if (type(raw) is not bytes or not 0<len(raw)<=16384 or sha256(raw).hexdigest()!=digest
            or any(type(x) is not int for x in (t0,prepared,origin,reserve))
            or not 0<=t0<=prepared<t0+CUTS["readiness"]*NS
            or origin<0 or origin%1000 or reserve<NS):
        raise ValueError("invalid clock evidence or reserve")
    obj=json.loads(raw)
    if (set(obj)!={"binding","probes"} or obj["binding"]!=binding
            or encode(obj)!=raw or type(obj["probes"]) is not list or len(obj["probes"])!=3):
        raise ValueError("different holder or probe inventory")
    lows,highs=[],[]
    for index,row in enumerate(obj["probes"]):
        before,remote,after=(row[k] for k in ("before_ns","remote_ns","after_ns"))
        target=t0+index*NS
        if (set(row)!={"before_ns","remote_ns","after_ns","seq"}
                or any(type(v) is not int or v<0 for v in (row["seq"],before,remote,after))
                or row["seq"]!=index or not target<=before<after<=min(prepared,target+BRACKET_NS)):
            raise ValueError("probe outside original clock round")
        lows.append(t0+remote-after)
        highs.append(t0+remote-before)
    if max(lows)>min(highs):
        raise ValueError("inconsistent original XDC probes")
    # Keep one full observation bracket on each side. This is not a drift guarantee.
    lo,hi=max(lows)-BRACKET_NS,min(highs)+BRACKET_NS
    expiry=origin+75*NS
    coverage=hi+CUTS["active"]*NS
    now=lo+prepared-t0
    if (lo<0 or not origin<=now<=hi+prepared-t0<expiry or expiry<=coverage+reserve
            or hi+prepared-t0>=lo+CUTS["readiness"]*NS):
        raise ValueError("insufficient original TLS coverage or readiness")
    return dict(binding=deepcopy(binding),evidence_sha256=digest,t0_remote_lo_ns=lo,
                t0_remote_hi_ns=hi,admitted_now_lo_ns=now,not_after_ns=expiry,
                active_cutoff_ns=lo+CUTS["active"]*NS,coverage_until_ns=coverage)


def prepare(session,package,holders,ca,leaves,guests,*,reserve_ns):
    """Use only the caller's original live holder receipts and authenticated guest reports."""
    import launch_sphere16k_75 as launch
    from tls_public_chain import verify_pair
    from sphere16k_session import current_native
    watch=session.watch
    try:
        if (type(session) is not launch.ObservedSession or session.thread is not watch.collector
                or not session.thread.is_alive() or session.stop.is_set() or watch.run!=RUN
                or any(p.poll() is not None for p in session.processes.values())
                or current_native() is not package or set(holders)!=set(ROLES) or set(guests)!=set(ROLES)):
            raise ValueError("live XDC owner and signed guest pair required")
        release=package.check()
        _,data,admin,specs=release
        holders,guests=deepcopy((holders,guests))
        t0=watch.t0
        sample=(watch.clock(),time.time_ns(),watch.clock())
        first,last=xdc_utc_window(sample,t0_ns=t0,clock_ns=watch.clock(),reserve_seconds=60)
        hashes=verify_pair(ca,leaves,utc_earliest=first,utc_latest=last)["digests"]
        bindings={}
        for r in ROLES:
            h,guest=holders[r],guests[r]
            host,boot=TARGETS[r]
            if ((guest["host"],guest["boot"],guest["check"]["role"])!=(host,boot,r)
                    or guest["statement"]!=admin["release_sha256"]
                    or guest["archive"]!=sha256(package.raw).hexdigest()
                    or guest["public_sha256"]!=sha256(package.public).hexdigest()
                    or guest["check"]["blockers"] or guest["check"]["traffic_started"] is not False
                    or (h["run"],h["role"],h["boot"],h["unit"])!=(RUN,r,boot,specs[r]["tls_unit"])
                    or type(h["pid"]) is not int or h["pid"]<=0 or h["runtime_ns"]!=75*NS
                    or len(h["directory"])!=2 or any(type(n) is not int or n<0 for n in h["directory"])
                    or not h["directory"][1] or not re.fullmatch("[a-f0-9]{32}",h["invocation"])
                    or not re.fullmatch("[a-f0-9]{64}",h["challenge"])
                    or not re.fullmatch("[a-f0-9]{64}",h["route_pin"])
                    or h["invocation"]=="0"*32 or h["challenge"]=="0"*64 or h["route_pin"]=="0"*64):
                raise ValueError("wrong live deployment or holder")
            bindings[r]={k:h[k] for k in ("run","role","boot","unit","invocation","route_pin","challenge")}
            bindings[r].update(ca=hashes["ca.der"],source_cert=hashes["source.der"],
                               destination_cert=hashes["destination.der"])
        for name in ("invocation","challenge"):
            if bindings["source"][name]==bindings["destination"][name]:
                raise ValueError("repeated holder identity")
        frames,records=watch.lease_inputs(bindings)
        prepared=records["now_ns"]
        lease=dict(mode="EXPERIMENTAL_XDC_LIVE_V1",native_admission=True,reserve_ns=reserve_ns)
        for r in ROLES:
            lease[r]=_map(records["records"][r],records["expected_digests"][r],bindings[r],t0,
                          prepared,holders[r]["origin_ns"],reserve_ns)
        first_rows=anchors(frames,RUN,t0,prepared,lease)
        pair=dict(run=RUN,t0=t0,prepared=prepared,roles={},lease=lease,native_admission=True,
                  clock_policy=observed_policy(),administrative=package.binding(),
                  collector_sha256=launch.COLLECTOR_SHA,delta_receipts=launch._delta_receipts(),
                  service_receipts=launch._installed_services())
        for r in ROLES:
            fixed=data[r]
            lo=lease[r]["t0_remote_lo_ns"]
            scope=dict(run=RUN,role=r,host=TARGETS[r][0],boot=TARGETS[r][1],
                       service=fixed["service"],argv_sha256=fixed["argv_sha256"],origin_ns=lo,
                       readiness_ns=lo+CUTS["readiness"]*NS,active_ns=lease[r]["active_cutoff_ns"])
            pair["roles"][r]=dict(scope=scope,first_sample=first_rows[r],argv=fixed["argv"],
                                  pid=holders[r]["pid"],directory=holders[r]["directory"],
                                  host_namespaces=guests[r]["namespaces"])
        if len(encode(pair))>16384:
            raise ValueError("native pair extent")
        validate_scope(pair,pin(pair),release)
        watch.bind_service(pair)
        watch.check(pair,"readiness")
        return pair
    except BaseException:
        session._abort()
        raise
