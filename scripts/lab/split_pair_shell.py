"""Isolated NBSR two-terminal fixture. Not the installed NBSR CLI."""
from contextlib import contextmanager, nullcontext
from datetime import datetime, timezone
import ipaddress
import stat
import time
from typing import NamedTuple
import base64, hashlib, json, os, queue, re, secrets, socket, subprocess, sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT=Path(__file__).resolve().parent
LISTEN,DIAL=os.environ.get("NBSR_LAB_LISTEN",""),os.environ.get("NBSR_LAB_DIAL","")
WORKER_ENV=dict(S11_HOME_LISTEN=LISTEN,S11_HOME_DIAL=DIAL,NBSR_SPLIT_PAIR_CONSOLE="isolated-manual")
SOCK=str(ROOT/"control.sock")


class AdminProfile(NamedTuple):
    root: Path
    listen: str
    dial: str
    peer: str
    host: str
    port: int


class MultiAdminConfig(NamedTuple):
    listen: str
    dial: str
    peers: tuple[str, ...]
    capacity: int
    pending_limit: int
    host: str
    port: int


class MultiAdminProfile(NamedTuple):
    root: Path
    listen: str
    dial: str
    peers: tuple[str, ...]
    capacity: int
    pending_limit: int
    host: str
    port: int


def parse_multi_admin_config(cfg):
    from pairing_https import private_peer_allowlist, LAB_MAX_DEVICES
    if (type(cfg) is not dict or set(cfg) != {"mode", "listen", "dial", "peers", "capacity", "pending_limit"}
            or cfg["mode"] != "multi-client-lab" or type(cfg["listen"]) is not str or type(cfg["dial"]) is not str
            or type(cfg["capacity"]) is not int or type(cfg["pending_limit"]) is not int
            or not 2 <= cfg["pending_limit"] <= cfg["capacity"] <= LAB_MAX_DEVICES or type(cfg["peers"]) is not list):
        raise ValueError("explicit bounded multi-client lab profile required")
    _, port = private_endpoints(cfg["listen"], cfg["dial"])
    host = cfg["listen"].rpartition(":")[0]
    private_peer_allowlist(host, cfg["peers"])
    return MultiAdminConfig(cfg["listen"], cfg["dial"], tuple(cfg["peers"]), cfg["capacity"], cfg["pending_limit"], host, port)


def load_admin_profile(path):
    """Explicit, single-use, private lab placement; no production configuration."""
    from pairing_https import private_v4, unique_json

    path = Path(path).absolute()
    if os.name != "posix" or path.name != "admin.json" or path.is_symlink():
        raise ValueError("explicit Linux lab admin.json required")
    root = path.parent.resolve(strict=True)
    if root != path.parent or root.stat().st_uid != os.getuid() or root.stat().st_mode & 0o077:
        raise ValueError("owned private lab directory required")
    for name in ("admin.json", "worker", "lab-tls.pem", "lab-tls.key"):
        info = (root / name).lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022:
            raise ValueError("owned regular lab files required")
        if name in ("admin.json", "lab-tls.key") and info.st_mode & 0o077:
            raise ValueError("private admin profile and TLS key required")
    if path.stat().st_size > 2048 or any(os.path.lexists(root / name) for name in ("control.sock", "manual-shell-proof.json")):
        raise ValueError("fresh single-use lab directory required")
    cfg = unique_json(path.read_bytes())
    if type(cfg) is dict and cfg.get("mode") == "multi-client-lab":
        if os.path.lexists(root / "multi-run.lock"):
            raise ValueError("fresh single-use multi-client profile required")
        return MultiAdminProfile(root, *parse_multi_admin_config(cfg))
    index_info = (root / "lab-index.html").lstat()
    if not stat.S_ISREG(index_info.st_mode) or index_info.st_uid != os.getuid() or index_info.st_mode & 0o022:
        raise ValueError("owned regular lab index required")
    if not isinstance(cfg, dict) or set(cfg) != {"listen", "dial", "peer"} or not all(isinstance(v, str) for v in cfg.values()):
        raise ValueError("exact private lab placement required")

    _, port = private_endpoints(cfg["listen"], cfg["dial"])
    host = cfg["listen"].rpartition(":")[0]
    peer = private_v4(cfg["peer"])
    if ipaddress.IPv4Address(peer).is_loopback:
        raise ValueError("private routed lab peer required")
    return AdminProfile(root, cfg["listen"], cfg["dial"], peer, host, port)


class ClientProfile(NamedTuple):
    root: Path
    listen: str
    dial: str
    host: str
    port: int


class MultiClientProfile(NamedTuple):
    root: Path
    listen: str
    dial: str
    host: str
    port: int


def private_endpoints(listen, dial):
    from pairing_https import private_v4

    def endpoint(value):
        host, sep, port = value.rpartition(":")
        if not sep or not re.fullmatch(r"[1-9][0-9]{3,4}", port):
            raise ValueError("explicit nonprivileged IPv4 endpoint required")
        host, port = private_v4(host), int(port)
        if not 1024 <= port <= 65535 or ipaddress.IPv4Address(host).is_loopback:
            raise ValueError("private routed lab endpoint required")
        return host, port

    bind_host, port = endpoint(listen)
    dial_host, dial_port = endpoint(dial)
    if bind_host == dial_host or port != dial_port:
        raise ValueError("distinct private addresses with matching lab ports required")
    return dial_host, port


def load_client_profile(path):
    from pairing_https import unique_json

    path = Path(path).absolute()
    if path.name != "client.json" or path.is_symlink() or not path.is_file() or path.stat().st_size > 2048:
        raise ValueError("explicit client.json required")
    root = path.parent.resolve(strict=True)
    if root != path.parent:
        raise ValueError("canonical client directory required")
    cert = root / "lab-tls.pem"
    if cert.is_symlink() or not cert.is_file():
        raise ValueError("provisioned public lab certificate required")
    cfg = unique_json(path.read_bytes())
    if type(cfg) is dict and set(cfg) == {"mode", "listen", "dial"} and cfg["mode"] == "multi-client-lab" and all(type(cfg[k]) is str for k in ("listen", "dial")):
        host, port = private_endpoints(cfg["listen"], cfg["dial"])
        return MultiClientProfile(root, cfg["listen"], cfg["dial"], host, port)
    if not isinstance(cfg, dict) or set(cfg) != {"listen", "dial"} or not all(isinstance(v, str) for v in cfg.values()):
        raise ValueError("exact client lab placement required")
    host, port = private_endpoints(cfg["listen"], cfg["dial"])
    return ClientProfile(root, cfg["listen"], cfg["dial"], host, port)


@contextmanager
def admin_https(profile, bridge, lock):
    from pairing_https import PairingBridge, PrivateServer, server_tls

    context = server_tls(profile.root / "lab-tls.pem", profile.root / "lab-tls.key")
    stopping = threading.Event()
    def local(message):
        with lock:
            if stopping.is_set():
                return {"Op": "unavailable"}
            return bridge(message)
    server = PrivateServer((profile.host, profile.port), profile.peer, context, PairingBridge(local))
    server.timeout = .3
    def serve():
        try:
            end = time.monotonic() + 600
            while not stopping.is_set() and time.monotonic() < end:
                server.handle_request()
        finally:
            server.server_close()
    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield server.server_port
    finally:
        stopping.set()
        thread.join(timeout=18)
        if thread.is_alive():
            server.server_close()
            raise RuntimeError("TLS pairing adapter did not shut down cleanly")

class Worker:
    def __init__(self, binary, role, worker_env=None):
        self.p=subprocess.Popen([str(binary),"-test.run=^TestSplitEnrollmentWorker$","-test.timeout=10m"],
            env={**os.environ,**(WORKER_ENV if worker_env is None else worker_env),"NBSR_SPLIT_PAIR_LAB":role},
            stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=None,text=True,encoding="utf-8")
        self.q=queue.Queue()
        self.exited=False
        def reader():
            for line in self.p.stdout: self.q.put(line)
            self.q.put("")
        threading.Thread(target=reader,daemon=True).start()
    def read(self):
        line=self.q.get(timeout=10)
        if not line.startswith("{"): raise RuntimeError("Isolated worker stopped or did not respond.")
        return json.loads(line)
    def call(self, op, **fields):
        self.p.stdin.write(json.dumps(dict(Op=op,**fields))+"\n")
        self.p.stdin.flush()
        return self.read()
    def finish(self):
        if not self.exited:
            self.exited=True
            if self.p.poll() is None:
                try:
                    self.p.stdin.write('{"Op":"exit"}\n')
                    self.p.stdin.flush()
                    self.p.wait(timeout=8)
                except (OSError,subprocess.TimeoutExpired):
                    self.p.kill();self.p.wait(timeout=3)
            if self.p.returncode:
                raise RuntimeError("Worker failed to shut down cleanly.")

def admin(profile=None, operator_policy=None):
    if isinstance(profile, MultiAdminProfile):
        from multi_pair_shell import admin_multi
        return admin_multi(profile, operator_policy)
    root = ROOT if profile is None else profile.root
    if os.name!="posix" or root.stat().st_uid!=os.getuid() or root.stat().st_mode & 0o077:
        raise RuntimeError("Run only from the owned private Ubuntu lab directory.")
    worker_env = dict(WORKER_ENV, NBSR_SPLIT_PAIR_ORIGIN=str(root/"lab-index.html"))
    if profile is not None:
        worker_env.update(S11_HOME_LISTEN=profile.listen, S11_HOME_DIAL=profile.dial)
    worker=Worker(root/"worker","admin",worker_env)
    lock=threading.Lock()
    phase="absent"
    grant=None
    receipts=0
    origin=[]
    artifact=root/"manual-shell-proof.json"
    events=[]
    operator_audit = []
    try:
        ready=worker.read()
        if ready.get("Op")!="ready" or not re.fullmatch(r"[0-9a-f]{64}",ready.get("PageDigest","")):
            raise RuntimeError("Worker did not return a verified lab bootstrap")
        def bridge(m):
            nonlocal phase,grant
            if m.get("op")=="ready": return ready
            if m.get("op")=="submit" and phase=="absent":
                p=worker.call("submit",Pair=m.get("pair"))
                if p["Op"]=="pending": phase="pending";events.append("windows_pair_pending")
                return p
            if m.get("op")=="take" and phase=="granted" and grant is not None:
                value=grant; grant=None;return value
            return dict(Op="unavailable")
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
            s.bind(str(root/"control.sock"))
            s.listen(2)
            s.settimeout(.3)
            stopping=threading.Event()
            def serve():
                while not stopping.is_set():
                    try: conn,_=s.accept()
                    except TimeoutError: continue
                    except OSError: break
                    with conn:
                        try:
                            conn.settimeout(12)
                            inp=conn.makefile("rb")
                            raw=inp.readline(16385)
                            if len(raw)>16384: raise ValueError()
                            with lock:
                                result=bridge(json.loads(raw))
                            conn.sendall((json.dumps(result)+"\n").encode())
                        except Exception:
                            try: conn.sendall(b'{"Op":"unavailable"}\n')
                            except OSError: pass
            thread=threading.Thread(target=serve,daemon=True)
            thread.start()
            try:
                with (admin_https(profile, bridge, lock) if profile is not None else nullcontext()):
                    def dispatch(words):
                        nonlocal phase, grant, receipts, origin
                        with lock:
                            if words == ["help"]:
                                return "pending | status | approve C CODE | grant C service.example | revoke C | receipts | logs | exit. Details: help COMMAND or COMMAND --help"
                            from operator_access import operator_help
                            detail = operator_help(words)
                            if detail is not None:
                                return detail
                            if words in (["pending"], ["status"]):
                                return "Device C: " + phase
                            if len(words) == 3 and words[:2] == ["approve", "C"] and re.fullmatch(r"[0-9]{8}", words[2]):
                                if worker.call("approve", Code=words[2])["Op"] == "enrolled_no_access":
                                    phase = "enrolled"
                                    events.append("operator_approved")
                                    return "C enrolled. No application access yet."
                                return "Pairing rejected."
                            if words == ["grant", "C", "service.example"]:
                                g = worker.call("grant", Service=words[2])
                                if g["Op"] == "grant":
                                    grant = g
                                    phase = "granted"
                                    events.append(dict(action="grant_applied", utc=g["At"], revision=g["Revision"]))
                                    return "C: gateway applied grant for service.example."
                                return "Grant rejected."
                            if words == ["revoke", "C"] and phase == "granted":
                                rev = worker.call("revoke")
                                if rev["Op"] == "revoked":
                                    grant = None
                                    phase = "revoked"
                                    events.append(dict(action="revoke_applied", utc=rev["At"], revision=rev["Revision"]))
                                    return "C revoked. Active stream cancelled."
                                return "Revoke rejected."
                            if words == ["receipts"]:
                                audit = worker.call("receipts")
                                receipts = audit["Receipts"]
                                origin = audit["Audit"] or []
                                return f"private index index receipts: {receipts}"
                            if words == ["logs"]:
                                return f"Lab lifecycle events: {len(events)}"
                            return "Command not available. Type help."
                    if operator_policy is not None:
                        from operator_access import serve_operator
                        with serve_operator(operator_policy, dispatch) as access:
                            print("NBSR isolated RBAC operator service. Owner lifecycle: exit.", flush=True)
                            while True:
                                try:
                                    words = input("service> ").split()
                                except EOFError:
                                    break
                                if words == ["exit"]:
                                    break
                                if words:
                                    print("Use the authenticated operator socket for shell commands.")
                        operator_audit = access.audit
                    else:
                        print("NBSR isolated Ubuntu admin shell. Type help.", flush=True)
                        while True:
                            try:
                                words = input("nbsr> ").split()
                            except EOFError:
                                break
                            if words == ["exit"]:
                                break
                            if words:
                                print(dispatch(words))
            finally:
                stopping.set()
                thread.join(timeout=12)
    finally:
        # The socket belongs to this console only.
        if 'thread' in locals():
            (root/"control.sock").unlink(missing_ok=True)
        try:
            audit=worker.call("receipts");receipts=audit["Receipts"];origin=audit["Audit"] or []
        finally:
            worker.finish()
        proof = dict(mode="isolated-private-index-ubuntu-shell", events=events, last_receipts=receipts, origin=origin)
        if operator_policy is not None:
            proof["mode"] = "isolated-private-index-ubuntu-rbac"
            proof["operator_audit"] = operator_audit
        artifact.write_text(json.dumps(proof, indent=2)+"\n", encoding="utf-8")

def bridge():
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
        s.settimeout(12)
        s.connect(SOCK)
        raw=sys.stdin.buffer.readline(16385)
        if not raw or len(raw)>16384: raise RuntimeError("Invalid lab request.")
        s.sendall(raw)
        out=s.makefile("rb").readline(16385)
        if not out or len(out)>16384: raise RuntimeError("Invalid lab response.")
        sys.stdout.buffer.write(out)

def client(remote=None, ssh=None, *, desktop=False, transport=None, profile=None):
    if transport is None:
        if not isinstance(remote,str) or not re.fullmatch(r"/tmp/nbsr-split-lab\.[A-Za-z0-9]{8}",remote):
            raise RuntimeError("Invalid private lab directory.")
        def call(**m):
            p=subprocess.run([*ssh,f"python3 -B {remote}/split_pair_shell.py bridge"],input=json.dumps(m)+"\n",
                             encoding="utf-8",stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=15)
            if p.returncode: raise RuntimeError("Is the Ubuntu nbsr> prompt open?")
            return json.loads(p.stdout)
    else:
        call=transport
    ready=call(op="ready")
    if ready.get("Op")!="ready" or not re.fullmatch(r"[0-9a-f]{64}",ready.get("PageDigest","")):
        raise RuntimeError("Ubuntu private index fixture not ready.")
    binary="client" if transport is not None and os.name=="posix" else "client.exe"
    root = ROOT if profile is None else profile.root
    if profile is None:
        worker=Worker(root/binary,"client")
    else:
        worker_path = root / binary
        if worker_path.is_symlink() or not worker_path.is_file():
            raise RuntimeError("packaged lab worker unavailable")
        worker=Worker(worker_path,"client",dict(WORKER_ENV, S11_HOME_LISTEN=profile.listen,
                                              S11_HOME_DIAL=profile.dial))
    granted=False
    paired=False
    closing=False
    events=[]
    nonce=secrets.token_hex(16)
    lock=threading.Lock()
    expected=ready["PageDigest"]
    def load_page(request_id):
        nonlocal granted
        if closing:
            return 502,b"NBSR: Test session closed."
        if not granted:
            g=call(op="take")
            if g.get("Op")=="grant":
                ack=worker.call("grant",Service=g["Service"],Grant=g["Grant"],Epoch=g["Epoch"])
                if ack.get("Op")!="browser_ready": raise RuntimeError("Grant not loaded")
                granted=True
        m=worker.call("browser",RequestID=request_id)
        if m.get("Op")=="denied": return 403,b"NBSR: Application access denied."
        if m.get("Op")=="unavailable": return 502,b"NBSR: Connection timed out."
        if m.get("Op")!="page": raise RuntimeError("Unexpected page status.")
        data=base64.b64decode(m["Body"],validate=True)
        if len(data)>16384 or hashlib.sha256(data).hexdigest()!=expected:
            raise RuntimeError("Index digest mismatch")
        return 200,data
    def request_pair():
        nonlocal paired
        with lock:
            if closing or paired:
                return None
            x=worker.call("pair")
            code=x.get("Code")
            if x.get("Op")!="windows_code" or not isinstance(code,str) or not re.fullmatch(r"[0-9]{8}",code):
                return None
            if call(op="submit",pair=x["Pair"]).get("Op")!="pending":
                return None
            paired=True
            events.append(dict(event="code_generated"))
            return code

    def check_page(phase):
        request_id=secrets.token_hex(16)
        with lock:
            if closing:
                return request_id,502,b"NBSR: Test session closed."
            start=datetime.now(timezone.utc).isoformat()
            try: status,data=load_page(request_id)
            except Exception: status,data=502,b"NBSR: Test request could not be verified."
            events.append(dict(request_id=request_id,started_utc=start,finished_utc=datetime.now(timezone.utc).isoformat(),phase=phase,http=status,index_sha256=expected if status==200 else None))
        return request_id,status,data

    class Browser(BaseHTTPRequestHandler):
        def log_message(self,*args): pass
        def do_GET(self):
            allowed_host=f"127.0.0.1:{self.server.server_port}"
            matched=re.fullmatch(r"/"+nonce+r"/private-index\?step=(before|allowed|revoked)",self.path)
            if self.headers.get("Host")!=allowed_host or not matched:
                self.send_error(404)
                return
            phase=matched[1]
            request_id,status,data=check_page(phase)
            print(f"Browser {phase}: HTTP {status}",flush=True)
            self.send_response(status)
            self.send_header("Content-Type","text/html; charset=utf-8" if status==200 else "text/plain; charset=utf-8")
            self.send_header("Cache-Control","no-store, max-age=0")
            self.send_header("X-NBSR-Lab-Request-ID",request_id)
            self.send_header("Content-Security-Policy","default-src 'none'; style-src 'unsafe-inline'; sandbox; base-uri 'none'; form-action 'none'")
            self.send_header("X-Content-Type-Options","nosniff")
            self.send_header("Content-Length",str(len(data)))
            self.end_headers()
            self.wfile.write(data)
    httpd=ThreadingHTTPServer(("127.0.0.1",0),Browser)
    server=threading.Thread(target=httpd.serve_forever,daemon=True)
    try:
        worker.p.stdin.write(json.dumps(ready)+"\n");worker.p.stdin.flush()
        server.start()
        home=f"http://127.0.0.1:{httpd.server_port}/{nonce}/private-index"
        if desktop:
            from desktop_client import run_desktop
            run_desktop(home, request_pair, lambda: check_page("desktop-check")[1])
        else:
            print("NBSR isolated Windows browser lab. Three fresh URLs:",flush=True)
            for phase in ("before","allowed","revoked"): print(home+"?step="+phase,flush=True)
            while True:
                try: words=input("nbsr-client> ").split()
                except EOFError: break
                if not words: continue
                if words==["exit"]: break
                if words==["help"]: print("pair | exit (use the printed browser URLs to test the application)")
                elif words==["pair"] and not paired:
                    code=request_pair()
                    if code is not None:
                        print("Windows pairing code (2 minutes): "+code)
                    else: print("Pairing submission rejected.")
                else: print("Command not available. Type help.")
    finally:
        with lock:
            closing=True
        if server.is_alive(): httpd.shutdown();server.join(timeout=3)
        httpd.server_close()
        worker.finish()
        import tempfile
        with tempfile.NamedTemporaryFile(mode="w",prefix="private-index-proof-",suffix=".json",dir=root,delete=False,encoding="utf-8") as f:
            json.dump(dict(mode="isolated-private-index-https-desktop" if transport is not None else "isolated-private-index-windows-browser",events=events),f,indent=2)
        print("Client evidence: "+f.name)

if __name__=="__main__":
    try:
        role=sys.argv[1]
        if role in {"admin","client","desktop","desktop-https"} and not (LISTEN and DIAL):
            raise RuntimeError("Set the explicit private NBSR_LAB_LISTEN and NBSR_LAB_DIAL addresses.")
        if role=="admin": admin()
        elif role=="admin-https":
            if len(sys.argv)!=3: raise RuntimeError("Use admin-https PROFILE.")
            admin(load_admin_profile(sys.argv[2]))
        elif role == "admin-https-rbac":
            if len(sys.argv) != 4:
                raise RuntimeError("Use admin-https-rbac PROFILE POLICY.")
            from operator_access import load_policy
            profile = load_admin_profile(sys.argv[2])
            admin(profile, load_policy(sys.argv[3], profile.root))
        elif role=="bridge": bridge()
        elif role in {"client","desktop"}: client(sys.argv[2],sys.argv[3:],desktop=role=="desktop")
        elif role=="desktop-https":
            if len(sys.argv)!=5: raise RuntimeError("Use desktop-https HOST PORT CA_FILE.")
            from pairing_https import HttpsBridgeClient
            client(desktop=True,transport=HttpsBridgeClient(sys.argv[2],int(sys.argv[3]),sys.argv[4]))
        elif role=="desktop-https-profile":
            if len(sys.argv)!=3: raise RuntimeError("Use desktop-https-profile CLIENT_JSON.")
            from pairing_https import HttpsBridgeClient
            profile=load_client_profile(sys.argv[2])
            if isinstance(profile, MultiClientProfile):
                from multi_pair_shell import desktop_multi
                desktop_multi(profile)
            else:
                client(desktop=True,transport=HttpsBridgeClient(profile.host,profile.port,profile.root/"lab-tls.pem"),profile=profile)
        else: raise RuntimeError("Use admin, client, desktop, desktop-https or desktop-https-profile.")
    except (RuntimeError,OSError,ValueError,queue.Empty,subprocess.SubprocessError) as e:
        print("NBSR lab: "+str(e),file=sys.stderr)
        sys.exit(1)
