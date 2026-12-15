from concurrent.futures import ThreadPoolExecutor
import json,secrets,time

def challenge(links,clock=time.monotonic_ns):
    if set(links)!={"source","destination"} or links["source"] is links["destination"]:
        raise ValueError("two original channels required")
    for i in range(3):
        if i:
            time.sleep(1)
        frames={r:(r+"-"+secrets.token_hex(16)+"\n").encode() for r in links}
        deadline=clock()+250000000
        for r,link in links.items():
            if link.write_frame(frames[r],deadline)!=len(frames[r]):
                raise ValueError("short challenge")
        for r,link in links.items():
            if link.read_line(deadline)!=frames[r] or clock()>=deadline:
                raise ValueError("unconfirmed paired channel")

def paired_baseline(roles,open_guest):
    """Both guest workers must finish before the caller can clean up their pipes."""
    if set(roles)!={"source","destination"} or len(roles)!=2:
        raise ValueError("wrong preflight roles")
    def probe(role):
        try:
            row=open_guest(role)
        except EOFError:
            return "closed"
        except TimeoutError:
            return "deadline"
        except (ValueError,UnicodeError):
            return "invalid-response"
        except Exception:
            return "transport-error"
        if type(row) is not dict or row.get("role")!=role:
            return "identity-mismatch"
        checks=row.get("checks")
        expected={"units","memory","disk","cpu","route","private","evidence","fresh"}
        if type(checks) is not dict or set(checks)!=expected or not all(v is True for v in checks.values()):
            return "baseline-rejected"
        return "ready"
    with ThreadPoolExecutor(2) as pool:
        results=dict(zip(roles,pool.map(probe,roles)))
    if any(v!="ready" for v in results.values()):
        raise RuntimeError("baseline "+" ".join(r+"="+results[r] for r in sorted(results)))


def gate():
    extra="""
for _ in range(3):
    line=sys.stdin.buffer.readline(64)
    if not line.endswith(b'\\n'):
        raise ValueError('incomplete challenge')
    sys.stdout.buffer.write(line)
    sys.stdout.buffer.flush()
"""
    procs={}
    links={}
    with armed_binding.PublicPins() as pins:
        def open_guest(role):
            host,boot=targets[role]
            scope=json.dumps(dict(role=role,host=host,boot=boot))
            cmd=shlex.join(["/usr/bin/timeout","--kill-after=1s","9s","/usr/bin/python3","-IBuc",helper+extra,scope])
            argv=xdc_direct_transport._frame(role,s,pins,"-T",cmd)
            proc=procs[role]=subprocess.Popen(argv,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,bufsize=0)
            link=links[role]=HolderPipe(proc.stdin,proc.stdout)
            return json.loads(link.read_line(time.monotonic_ns()+9_000_000_000))
        try:
            paired_baseline(tuple(targets),open_guest)
            challenge(links)
            for r,p in procs.items():
                p.stdin.close()
                if p.wait(timeout=2)!=0 or p.stderr.read(1) or p.stdout.read(1) or links[r]._pending:
                    raise ValueError("unsettled channel")
        finally:
            for p in procs.values():
                if p.poll() is None:
                    p.kill()
                p.wait(timeout=2)
                for stream in (p.stdin,p.stdout,p.stderr):
                    stream.close()
    if not pins.removed:
        raise ValueError("pin cleanup")
    print("BOTH_READY")
