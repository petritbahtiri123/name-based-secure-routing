"""Isolated NBSR two-terminal fixture. Not the installed NBSR CLI."""
from datetime import datetime, timezone
import base64, hashlib, json, os, queue, re, secrets, socket, subprocess, sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT=Path(__file__).resolve().parent
LISTEN,DIAL=os.environ.get("NBSR_LAB_LISTEN",""),os.environ.get("NBSR_LAB_DIAL","")
WORKER_ENV=dict(S11_HOME_LISTEN=LISTEN,S11_HOME_DIAL=DIAL,NBSR_SPLIT_PAIR_CONSOLE="isolated-manual")
SOCK=str(ROOT/"control.sock")

class Worker:
    def __init__(self, binary, role):
        self.p=subprocess.Popen([str(binary),"-test.run=^TestSplitEnrollmentWorker$","-test.timeout=10m"],
            env={**os.environ,**WORKER_ENV,"NBSR_SPLIT_PAIR_LAB":role},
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

def admin():
    if os.name!="posix" or ROOT.stat().st_uid!=os.getuid() or ROOT.stat().st_mode & 0o077:
        raise RuntimeError("Run only from the owned private Ubuntu lab directory.")
    os.environ["NBSR_SPLIT_PAIR_ORIGIN"]=str(ROOT/"lab-index.html")
    worker=Worker(ROOT/"worker","admin")
    lock=threading.Lock()
    phase="absent"
    grant=None
    receipts=0
    origin=[]
    artifact=ROOT/"manual-shell-proof.json"
    events=[]
    try:
        ready=worker.read()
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
            s.bind(SOCK)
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
            print("NBSR isolated Ubuntu admin shell. Type help.",flush=True)
            try:
                while True:
                    try: words=input("nbsr> ").split()
                    except EOFError: break
                    if not words: continue
                    if words==["exit"]: break
                    with lock:
                        if words==["help"]:
                            print("pending | approve C CODE | grant C service.example | revoke C | receipts | exit")
                        elif words==["pending"]:
                            print("Device C: "+phase)
                        elif len(words)==3 and words[:2]==["approve","C"] and re.fullmatch(r"[0-9]{8}",words[2]):
                            if worker.call("approve",Code=words[2])["Op"]=="enrolled_no_access":
                                phase="enrolled";events.append("operator_approved");print("C enrolled. No application access yet.")
                            else: print("Pairing rejected.")
                        elif words==["grant","C","service.example"]:
                            g=worker.call("grant",Service=words[2])
                            if g["Op"]=="grant": grant=g;phase="granted";events.append(dict(action="grant_applied",utc=g["At"],revision=g["Revision"]));print("C: gateway applied grant for service.example.")
                            else: print("Grant rejected.")
                        elif words==["revoke","C"] and phase=="granted":
                            rev=worker.call("revoke")
                            if rev["Op"]=="revoked":
                                grant=None;phase="revoked";events.append(dict(action="revoke_applied",utc=rev["At"],revision=rev["Revision"]));print("C revoked. Active stream cancelled.")
                        elif words==["receipts"]:
                            audit=worker.call("receipts");receipts=audit["Receipts"];origin=audit["Audit"] or [];print(f"private index index receipts: {receipts}")
                        else: print("Command not available. Type help.")
            finally:
                stopping.set()
                thread.join(timeout=12)
    finally:
        # The socket belongs to this console only.
        if 'thread' in locals():
            (ROOT/"control.sock").unlink(missing_ok=True)
        try:
            audit=worker.call("receipts");receipts=audit["Receipts"];origin=audit["Audit"] or []
        finally:
            worker.finish()
        artifact.write_text(json.dumps(dict(mode="isolated-private-index-ubuntu-shell",events=events,last_receipts=receipts,origin=origin),indent=2)+"\n",encoding="utf-8")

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

def client(remote, ssh):
    if not re.fullmatch(r"/tmp/nbsr-split-lab\.[A-Za-z0-9]{8}",remote):
        raise RuntimeError("Invalid private lab directory.")
    def call(**m):
        p=subprocess.run([*ssh,f"python3 -B {remote}/split_pair_shell.py bridge"],input=json.dumps(m)+"\n",
                         encoding="utf-8",stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=15)
        if p.returncode: raise RuntimeError("Is the Ubuntu nbsr> prompt open?")
        return json.loads(p.stdout)
    ready=call(op="ready")
    if ready.get("Op")!="ready" or not re.fullmatch(r"[0-9a-f]{64}",ready.get("PageDigest","")):
        raise RuntimeError("Ubuntu private index fixture not ready.")
    worker=Worker(ROOT/"client.exe","client")
    granted=False
    paired=False
    events=[]
    nonce=secrets.token_hex(16)
    lock=threading.Lock()
    expected=ready["PageDigest"]
    def load_page(request_id):
        nonlocal granted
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
    class Browser(BaseHTTPRequestHandler):
        def log_message(self,*args): pass
        def do_GET(self):
            allowed_host=f"127.0.0.1:{self.server.server_port}"
            matched=re.fullmatch(r"/"+nonce+r"/private-index\?step=(before|allowed|revoked)",self.path)
            if self.headers.get("Host")!=allowed_host or not matched:
                self.send_error(404)
                return
            phase=matched[1]
            request_id=secrets.token_hex(16)
            with lock:
                start=datetime.now(timezone.utc).isoformat()
                try: status,data=load_page(request_id)
                except Exception: status,data=502,b"NBSR: Test request could not be verified."
                events.append(dict(request_id=request_id,started_utc=start,finished_utc=datetime.now(timezone.utc).isoformat(),phase=phase,http=status,index_sha256=expected if status==200 else None))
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
        print("NBSR isolated Windows browser lab. Three fresh URLs:",flush=True)
        for phase in ("before","allowed","revoked"): print(home+"?step="+phase,flush=True)
        while True:
            try: words=input("nbsr-client> ").split()
            except EOFError: break
            if not words: continue
            if words==["exit"]: break
            if words==["help"]: print("pair | exit (use the printed browser URLs to test the application)")
            elif words==["pair"] and not paired:
                with lock:
                    x=worker.call("pair")
                    if call(op="submit",pair=x["Pair"])["Op"]=="pending":
                        paired=True;events.append(dict(event="code_generated"))
                        print("Windows pairing code (2 minutes): "+x["Code"])
                    else: print("Pairing submission rejected.")
            else: print("Command not available. Type help.")
    finally:
        if server.is_alive(): httpd.shutdown();server.join(timeout=3)
        httpd.server_close()
        worker.finish()
        import tempfile
        with tempfile.NamedTemporaryFile(mode="w",prefix="private-index-proof-",suffix=".json",dir=ROOT,delete=False,encoding="utf-8") as f:
            json.dump(dict(mode="isolated-private-index-windows-browser",events=events),f,indent=2)
        print("Windows evidence: "+f.name)

if __name__=="__main__":
    try:
        role=sys.argv[1]
        if role in {"admin","client"} and not (LISTEN and DIAL):
            raise RuntimeError("Set the explicit private NBSR_LAB_LISTEN and NBSR_LAB_DIAL addresses.")
        if role=="admin": admin()
        elif role=="bridge": bridge()
        elif role=="client": client(sys.argv[2],sys.argv[3:])
        else: raise RuntimeError("Use admin or client.")
    except (RuntimeError,OSError,ValueError,queue.Empty,subprocess.SubprocessError) as e:
        print("NBSR lab: "+str(e),file=sys.stderr)
        sys.exit(1)
