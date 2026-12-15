"""Interactive SPHERE login check. No shell input before a verified login prompt."""
import datetime
import shlex
import subprocess
import threading

import sphere16k_transport as transport
import sphere16k_delta as delta
import launch_sphere16k_75 as launch


def command(role):
    host, boot = launch.TARGETS[role]
    prefix = host.split(".")[0]
    if (role, prefix) not in (("source","client"), ("destination","server")):
        raise ValueError("role host mismatch")
    argv = transport.route(role)
    if argv.count("-T") != 1 or argv[-1] != {"source":"source.example.invalid","destination":"destination.example.invalid"}[role]:
        raise ValueError("unexpected SSH route")
    argv[argv.index("-T")] = "-tt"
    checks = [
        'test "$(/usr/bin/hostname)" = '+shlex.quote(host),
        'test "$(/usr/bin/cat /proc/sys/kernel/random/boot_id)" = '+shlex.quote(boot),
        'test "$(/usr/bin/id -u)" = 60002', 'test "$(/usr/bin/id -g)" = 60002',
        'echo NBSR_HOST_OK', 'exec /usr/bin/timeout --kill-after=1s 14s /usr/bin/sudo -i']
    return argv+[" && ".join(checks)]


def prompt(role, raw):
    host = launch.TARGETS[role][0]
    short = host.split(".")[0]
    return (len(raw)<=4096 and b"password" not in raw.lower()
            and b"NBSR_HOST_OK\n" in raw.replace(b"\r",b"")
            and raw.endswith(("root@"+short+":~# ").encode()))


def inspect(role):
    host, boot = launch.TARGETS[role]
    with subprocess.Popen(command(role), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, bufsize=0) as proc:
        timer = threading.Timer(25, proc.kill)
        timer.start()
        try:
            raw = bytearray()
            while len(raw)<4096:
                c = proc.stdout.read(1)
                if not c or b"password" in raw.lower():
                    raise RuntimeError("unconfirmed login")
                raw.extend(c)
                if prompt(role,raw):
                    break
            if not prompt(role,raw):
                raise RuntimeError("no verified prompt")
            query = (b'echo NBSR_ID "$(/usr/bin/hostname)" "$(/usr/bin/id -u)" '
                     b'"$(/usr/bin/cat /proc/sys/kernel/random/boot_id)"; exit\n')
            if proc.stdin.write(query)!=len(query):
                raise RuntimeError("incomplete query")
            tail = proc.communicate(timeout=8)[0].replace(b"\r",b"")
            marker = ("NBSR_ID "+host+" 0 "+boot).encode()
            if proc.returncode or len(tail)>4096 or tail.splitlines().count(marker)!=1:
                raise RuntimeError("root identity or exit unconfirmed")
            return dict(role=role,interactive_root=True,exit=0)
        finally:
            timer.cancel()
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=3)


if __name__=="__main__":
    import sys
    if sys.argv[1:]!=["--inspect"]:
        raise SystemExit("expected --inspect")
    results=delta.paired(inspect)
    stamp=datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    path=launch.ROOT/f"interactive-{launch.RUN}-{stamp}.json"
    with path.open("xb") as out:
        out.write(launch.encode(dict(utc=stamp,roles=results,traffic_started=False,run=launch.RUN)))
    print(path.name,results)
    raise SystemExit(0 if all(results[r].get("interactive_root") is True for r in launch.ROLES) else 2)
