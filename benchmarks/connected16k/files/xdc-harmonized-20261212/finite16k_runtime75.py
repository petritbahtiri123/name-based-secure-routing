"""Linux service resource observations for the fixed 75-second TLS profile."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import time

from finite16k_guest_runtime import linux_facts


def _counters(path):
    rows = [line.split() for line in path.read_text("ascii").splitlines()]
    result = {k:int(v) for k,v in rows}
    if len(result) != len(rows) or any(v < 0 for v in result.values()):
        raise ValueError("invalid kernel counters")
    return result


def _limits(cgroup):
    limits = {"cpu.max":"100000 100000", "memory.max":"536870912",
              "memory.swap.max":"0", "pids.max":"128"}
    for name, expected in limits.items():
        if (cgroup/name).read_text("ascii").strip() != expected:
            raise ValueError("changed service limit "+name)
    return limits["cpu.max"]


def _isolation(fields, private, host):
    if fields["NoNewPrivs"] != "1" or any(int(fields[key], 16) != 0 for key in
            ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")):
        raise ValueError("service privilege boundary")
    for name in ("mnt","user"):
        for value in (host[name], private[name]):
            if type(value) is not str or not re.fullmatch(name+r":\[[1-9][0-9]*\]", value):
                raise ValueError("namespace identity")
        if host[name] == private[name]:
            raise ValueError("missing private namespace")


class Resources:
    """Input is the original service monitor and independently captured host namespaces."""

    def __init__(self, supervisor, host_namespaces):
        from benchmark_contract import Guard
        from throttle_intervals import CounterWatch
        self.owner = supervisor
        self.role = supervisor.role
        self.host = dict(host_namespaces)
        self.group = "/system.slice/"+supervisor.fixed["service"]
        self.cgroup = Path("/sys/fs/cgroup")/self.group.lstrip("/")
        self.root = Path(supervisor.authority).name
        run = supervisor.active.pair["run"]
        argv = supervisor.fixed["argv"]
        self.output = Path(argv[argv.index("--output")+1])
        self.evidence = self.output.parent.parent
        if (self.root != "nbsr-load-"+run+"-"+self.role+"-tls"
                or self.output != self.evidence/("runload-"+run)/self.role
                or self.evidence.name != "evidence" or not self.evidence.is_absolute()):
            raise ValueError("wrong resource scope")
        self.system = self.evidence/("systemload-"+run)
        self.guard = Guard(connections=1, t0=supervisor.active.window.origin/1e9,
                           monitor_progress=False, artifact_mib=406 if self.role=="source" else 600)
        self.counters = CounterWatch({"service":self.cgroup/"cpu.stat",
                                      "system":self.cgroup.parent/"cpu.stat",
                                      "root":self.cgroup.parent.parent/"cpu.stat"})

    def security_snapshot(self, role):
        facts = linux_facts()
        scope = self.owner.active.expected
        if (role != self.role or facts["uid"] != 60002 or facts["gid"] != 60002
                or facts["cgroup"] != self.group or facts["boot"] != scope["boot"]
                or facts["invocation"] != scope["invocation"]):
            raise ValueError("service owner changed")
        fields = {k:v.strip() for k,v in (line.split(":",1) for line in
                  Path("/proc/self/status").read_text("ascii").splitlines() if ":" in line)}
        private = {k:os.readlink("/proc/self/ns/"+k) for k in ("mnt","user")}
        _isolation(fields, private, self.host)
        _limits(self.cgroup)

    def sample(self, role):
        from fresh_output import count_output
        if role != self.role:
            raise ValueError("wrong sampling role")
        for root in (self.output.parent,self.system):
            if root.resolve(strict=True) != root or root.stat().st_uid != 60002:
                raise ValueError("changed evidence root")
        quota = _limits(self.cgroup)
        ips = {"source":"192.0.2.2","destination":"192.0.2.1"}
        peer = ips["destination" if role=="source" else "source"]
        result = subprocess.run(["/usr/sbin/ip","-j","route","get",peer], check=True,
                                timeout=.5, stdin=subprocess.DEVNULL, capture_output=True)
        if result.stderr or not 0 < len(result.stdout) <= 4096:
            raise ValueError("route response")
        route, = json.loads(result.stdout)
        if route.get("prefsrc") != ips[role] or route.get("dev") != "eth1":
            raise ValueError("wrong experiment interface")
        mem = _counters(self.cgroup/"memory.events")
        pids = _counters(self.cgroup/"pids.events")
        net = Path("/sys/class/net/eth1/statistics")
        def read(path):
            return int(path.read_text("ascii"))
        available, = [int(line.split()[1])*1024 for line in
                      Path("/proc/meminfo").read_text("ascii").splitlines() if line.startswith("MemAvailable:")]
        return dict(cpu_max=quota, now=time.monotonic(), memory=read(self.cgroup/"memory.current"),
                    tasks=read(self.cgroup/"pids.current"), available=available,
                    disk_free=shutil.disk_usage(self.evidence).free if shutil.disk_usage("/run").free>=32*1024**2 else 0,
                    task_bytes=count_output(self.output.parent)+count_output(self.system),
                    tx=read(net/"tx_bytes"), rx=read(net/"rx_bytes"),
                    drops=read(net/"tx_dropped")+read(net/"rx_dropped"),
                    errors=read(net/"tx_errors")+read(net/"rx_errors"),
                    oom=mem["oom"]+mem["oom_kill"], pids_denied=pids["max"], route=route["dev"])
