"""Explicit multi-client synthetic lab transport; no production authority.

The Go binary owns verified device identities, grants and gateway state. This
controller separates the private operator socket from remote pairing HTTPS.
"""
import base64
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import queue
import re
import secrets
import subprocess
import tempfile
import threading

from pairing_https import MAX_BODY, MultiPairingBridge, MultiPrivateServer, server_tls, unique_json, pairing_metadata, multi_device_number, LAB_MAX_DEVICES, LAB_INVENTORY_PAGE_SIZE, renewal_bootstrap_fields


class MultiWorker:
    """One bounded, private IPC pipe; timeout makes the worker unusable."""

    def __init__(self, binary, role, profile, *, test_loopback=False, test_renewal=False):
        if type(test_renewal) is not bool or (test_renewal and test_loopback is not True):
            raise ValueError("renewal requires explicit synthetic loopback")
        self._dir = tempfile.TemporaryDirectory(prefix="nbsr-multi-worker-", dir=profile.root)
        self._lock = threading.RLock()
        self._queue = queue.Queue(maxsize=1)
        self._failed = False
        self._closed = False
        env = {key: os.environ[key] for key in ("SystemRoot", "WINDIR") if key in os.environ}
        env.update({key: self._dir.name for key in ("HOME", "TMPDIR", "TEMP", "TMP")})
        env["NBSR_MULTI_LAB_ROLE"] = role
        if test_loopback is True:
            env["NBSR_MULTI_LAB_LOOPBACK"] = "1"
            if test_renewal:
                env["NBSR_MULTI_LAB_RENEWAL"] = "1"
        else:
            env.update(NBSR_MULTI_LAB_PRIVATE="1", S11_HOME_LISTEN=profile.listen, S11_HOME_DIAL=profile.dial)
        if role == "admin":
            env.update(NBSR_MULTI_LAB_CAPACITY=str(profile.capacity), NBSR_MULTI_LAB_PENDING=str(profile.pending_limit))
        path = Path(binary)
        if path.is_symlink() or not path.is_file():
            self._dir.cleanup()
            raise ValueError("explicit lab worker required")
        try:
            self.process = subprocess.Popen([str(path.resolve()), "-test.run=^TestMultiEnrollmentWorker$", "-test.timeout=10m"],
                cwd=self._dir.name, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, shell=False, creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
        except BaseException:
            self._dir.cleanup()
            raise
        self._reader = threading.Thread(target=self._read, daemon=True)
        self._reader.start()

    def _read(self):
        try:
            while True:
                raw = self.process.stdout.readline(MAX_BODY + 1)
                if not raw or len(raw) > MAX_BODY or not raw.endswith(b"\n"):
                    break
                self._queue.put_nowait(unique_json(raw))
        except (OSError, ValueError, UnicodeError, queue.Full):
            pass
        finally:
            try:
                self._queue.put_nowait(None)
            except queue.Full:
                pass

    def read(self):
        with self._lock:
            if self._failed or self._closed:
                raise RuntimeError("multi-worker unavailable")
            try:
                reply = self._queue.get(timeout=8)
                if type(reply) is not dict or type(reply.get("Op")) is not str:
                    raise ValueError("invalid private worker reply")
                return reply
            except (queue.Empty, ValueError):
                self._failed = True
                raise RuntimeError("private worker reply not verified") from None

    def call(self, message):
        with self._lock:
            if self._failed or self._closed or self.process.poll() is not None:
                raise RuntimeError("multi-worker unavailable")
            data = json.dumps(message, separators=(",", ":")).encode() + b"\n"
            if len(data) > MAX_BODY:
                raise ValueError("private command too large")
            try:
                self.process.stdin.write(data)
                self.process.stdin.flush()
                return self.read()
            except (OSError, RuntimeError):
                self._failed = True
                raise

    def close(self):
        with self._lock:
            if self._closed:
                return
            try:
                if self.process.poll() is None and not self._failed:
                    if self.call({"Op":"exit"}).get("Op") != "bye":
                        self._failed = True
                self.process.stdin.close()
                self.process.wait(timeout=4)
            except (OSError, RuntimeError, subprocess.TimeoutExpired):
                self._failed = True
                if self.process.poll() is None:
                    self.process.kill()
                    self.process.wait(timeout=4)
            finally:
                self._closed = True
                self._reader.join(timeout=2)
                self.process.stdout.close()
                self._dir.cleanup()
            if self._failed or self.process.returncode != 0:
                raise RuntimeError("multi-worker cleanup not verified")


class MultiAdminController:
    """Private operator commands never pass through the remote pairing bridge."""

    def __init__(self, call, ready):
        if type(ready) is not dict or ready.get("Op") != "ready":
            raise ValueError("verified worker bootstrap required")
        self._call, self._ready = call, ready
        self._audit = []
        self._metadata = {}
        self._metadata_lock = threading.RLock()

    def remote(self, message):
        if message == {"Op":"ready"}:
            return self._ready
        op = message.get("Op") if type(message) is dict else None
        if op == "submit" and set(message) == {"Op", "Pair", "Capability", "Metadata"}:
            try:
                metadata = pairing_metadata(message["Metadata"])
            except ValueError:
                return {"Op":"unavailable"}
            # The labels are UI hints, not authority. Bind them only after the
            # private worker accepted the verified proof and gave us an identity.
            with self._metadata_lock:
                if len(self._metadata) >= LAB_MAX_DEVICES:
                    return {"Op":"unavailable"}
                reply = self._call({key: message[key] for key in ("Op", "Pair", "Capability")})
                label = reply.get("Device") if type(reply) is dict and reply.get("Op") == "pending" else None
                if multi_device_number(label) and label not in self._metadata:
                    self._metadata[label] = metadata
                    return reply
                return {"Op":"unavailable"}
        if op == "take" and set(message) == {"Op", "Device", "Capability"}:
            return self._call(message)
        return {"Op":"unavailable"}

    @staticmethod
    def _format_expiry(value):
        if type(value) is not int or value <= 0:
            raise ValueError("grant deadline not verified")
        try:
            return datetime.fromtimestamp(value, timezone.utc).isoformat(timespec="seconds")
        except (OverflowError, OSError, ValueError):
            raise ValueError("grant deadline not verified") from None

    def dispatch(self, words):
        from operator_access import command_action, operator_help, short_grant_ttl, group_name
        action = command_action(words, multi_client=True)
        if action == "help":
            if words == ["help"]:
                return "pending [PAGE] | get clients [PAGE] | get groups [PAGE] | group assign DEVICE GROUP | grant-group GROUP service.example [--ttl SECONDSs] | revoke-group GROUP | status [DEVICE] | approve DEVICE CODE FINGERPRINT | grant DEVICE service.example [--ttl SECONDSs] | revoke DEVICE | receipts | logs | pulse REQUEST_ID (synthetic only) | exit. Details: help COMMAND or COMMAND --help"
            detail = operator_help(words, multi_client=True)
            if detail is None:
                raise ValueError("unsupported help topic")
            return detail
        if action == "logs":
            return f"Verified operator mutations: {len(self._audit)}"
        if action in ("pending", "clients", "status", "groups"):
            request = {"Op": "list" if action in ("clients", "groups") else action}
            if action == "status" and len(words) == 2:
                request["Device"] = words[1]
            with self._metadata_lock:
                reply = self._call(request)
                claimed = dict(self._metadata)
            rows = reply.get("Clients", []) if reply.get("Op") == "clients" else None
            if type(rows) is not list or len(rows) > LAB_MAX_DEVICES:
                raise ValueError("client status unavailable")
            if action == "status" and len(words) == 2 and (len(rows) != 1 or type(rows[0]) is not dict or rows[0].get("Label") != words[1]):
                raise ValueError("targeted status not verified")
            lines = []
            groups = {}
            seen = set()
            for row in rows:
                if (type(row) is not dict or not multi_device_number(row.get("Label"))
                        or row.get("State") not in {"pending", "enrolled", "granted", "revoked", "expired", "rejected", "absent", "unverified"}
                        or type(row.get("Fingerprint")) is not str or (row["Fingerprint"] and not re.fullmatch(r"[0-9a-f]{16}", row["Fingerprint"]))):
                    raise ValueError("client status unavailable")
                if row["Label"] in seen:
                    raise ValueError("duplicate client label")
                seen.add(row["Label"])
                group = row.get("Group", "")
                if group != "":
                    if not group_name(group):
                        raise ValueError("group status unavailable")
                    counts = groups.setdefault(group, [0, 0])
                    counts[0] += 1
                    counts[1] += int(row["State"] == "granted")
                full = row.get("FullFingerprint", "")
                targeted_pending = action == "status" and len(words) == 2 and row["State"] == "pending"
                if targeted_pending:
                    if (row["Label"] != words[1] or type(full) is not str or not re.fullmatch(r"[0-9a-f]{64}", full)
                            or not full.startswith(row["Fingerprint"])):
                        raise ValueError("pending fingerprint not verified")
                elif full != "":
                    raise ValueError("unexpected full fingerprint")
                line = f'{row["Label"]} {full or row["Fingerprint"] or "-"}: {row["State"]}'
                if action == "status" and len(words) == 2 and row["State"] == "granted":
                    line += " expires " + self._format_expiry(row.get("GrantExpires"))
                if action == "pending" or targeted_pending:
                    info = claimed.get(row["Label"])
                    if info is None:
                        raise ValueError("pending metadata unavailable")
                    limit = 32 if targeted_pending else 10
                    def shorten(value):
                        return value if len(value) <= limit else value[:limit-3] + "..."
                    line += f' claimed {shorten(info["device"])} / {shorten(info["user"])}'
                if group and action != "pending":
                    line += " group=" + (group if action == "status" and len(words) == 2 else group[:10] + ("..." if len(group)>10 else ""))
                lines.append((multi_device_number(row["Label"]), line))
            if action == "groups":
                lines = [(i, f"{name}: {counts[0]} assigned, {counts[1]} granted") for i,(name,counts) in enumerate(sorted(groups.items()))]
            lines.sort()
            if action == "status" and len(words) == 2:
                return lines[0][1]
            page = int(words[-1]) if (action == "pending" and len(words) == 2) or (action in ("clients", "groups") and len(words) == 3) else 1
            pages = max(1, (len(lines)+LAB_INVENTORY_PAGE_SIZE-1)//LAB_INVENTORY_PAGE_SIZE)
            if page > pages:
                raise ValueError("inventory page not available")
            start = (page-1)*LAB_INVENTORY_PAGE_SIZE
            result = "\n".join(line for _,line in lines[start:start+LAB_INVENTORY_PAGE_SIZE]) or "No clients"
            if pages > 1:
                command = "pending" if action == "pending" else "get groups" if action == "groups" else "get clients"
                result += f"\nPage {page}/{pages}; {len(lines)} {'groups' if action == 'groups' else 'devices'}. Use {command} PAGE."
            return result
        if action == "receipts":
            reply = self._call({"Op":"receipts"})
            if reply.get("Op") != "receipts" or type(reply.get("Receipts")) is not int or not 0 <= reply["Receipts"] <= 128:
                raise ValueError("receipt count unavailable")
            return f'Synthetic origin receipts: {reply["Receipts"]}'
        if action == "pulse":
            reply = self._call({"Op":"pulse", "RequestID":words[1]})
            if reply.get("Op") != "pulsed" or type(reply.get("Digest")) is not str or not re.fullmatch(r"[0-9a-f]{64}", reply["Digest"]) or type(reply.get("Revision")) is not int:
                raise ValueError("synthetic progress unavailable")
            return f'Synthetic pulse: revision {reply["Revision"]}; digest {reply["Digest"]}'
        if action in ("assign_group", "grant_group", "revoke_group"):
            if len(self._audit) >= 256:
                raise ValueError("operator audit full")
            if action == "assign_group":
                message = {"Op":action,"Device":words[2],"Group":words[3]}
            else:
                message = {"Op":action,"Group":words[1]}
                if action == "grant_group":
                    message["Service"] = words[2]
                    if len(words) == 5:
                        message["TTLSeconds"] = short_grant_ttl(words[4])
            reply = self._call(message)
            expected = {"assign_group":"group_assigned","grant_group":"group_grant_applied","revoke_group":"group_revoked"}[action]
            if reply.get("Op") != expected or reply.get("Group") != message["Group"] or reply.get("Grant"):
                raise ValueError("group operation not verified")
            if action == "assign_group":
                if reply.get("Device") != message["Device"]:
                    raise ValueError("group assignment device not verified")
                self._audit.append({"action":action,"device":message["Device"],"group":message["Group"]})
                return f'{message["Device"]} assigned to {message["Group"]}; no access granted'
            revision, count = reply.get("Revision"), reply.get("Count")
            if type(revision) is not int or revision < 1 or type(count) is not int or not 1 <= count <= LAB_MAX_DEVICES:
                raise ValueError("group applied result not verified")
            expiry = self._format_expiry(reply.get("GrantExpires")) if action == "grant_group" else None
            self._audit.append({"action":action,"group":message["Group"],"revision":revision,"count":count})
            return f'{message["Group"]}: {expected}; {count} devices; revision {revision}' + (f"; earliest expiry {expiry}" if expiry else "")
        if action not in ("approve", "grant", "revoke") or len(self._audit) >= 256:
            raise ValueError("unsupported or full operator command")
        message = {"Op":action,"Device":words[1]}
        if action == "approve":
            with self._metadata_lock:
                if words[1] not in self._metadata:
                    raise ValueError("pending device metadata unavailable")
            message["Code"] = words[2]
            message["ApprovalFingerprint"] = words[3]
        if action == "grant":
            message["Service"] = words[2]
            if len(words) == 5:
                message["TTLSeconds"] = short_grant_ttl(words[4])
        reply = self._call(message)
        expected = {"approve":"enrolled_no_access", "grant":"grant_applied", "revoke":"revoked"}[action]
        if reply.get("Op") != expected or reply.get("Device") != words[1] or reply.get("Grant"):
            raise ValueError("operator action not verified")
        revision = reply.get("Revision")
        if action != "approve" and (type(revision) is not int or revision < 1):
            raise ValueError("policy revision not verified")
        expiry = self._format_expiry(reply.get("GrantExpires")) if action == "grant" else None
        self._audit.append({"action":action,"device":words[1],"revision":revision})
        if action == "approve":
            return f"{words[1]} enrolled; no application access"
        return f"{words[1]}: {expected}; revision {revision}" + (f"; expires {expiry}" if expiry else "")


def admin_multi(profile, operator_policy=None):
    from operator_access import serve_operator
    # A fresh run, including a failed launch, must never silently reuse identity.
    with (profile.root / "multi-run.lock").open("x", encoding="utf-8") as marker:
        marker.write("isolated multi-client lab\n")
    worker = MultiWorker(profile.root / "worker", "admin", profile)
    server = None
    thread = None
    try:
        ready = worker.read()
        if ready.get("Endpoint") != profile.dial:
            raise ValueError("worker endpoint not verified")
        controller = MultiAdminController(worker.call, ready)
        tls = server_tls(profile.root / "lab-tls.pem", profile.root / "lab-tls.key")
        server = MultiPrivateServer((profile.host, profile.port), profile.peers, tls,
                                    MultiPairingBridge(controller.remote, capacity=profile.capacity))
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval":0.25}, daemon=True)
        thread.start()
        if operator_policy is not None:
            with serve_operator(operator_policy, controller.dispatch, multi_client=True):
                print("NBSR multi-client RBAC service; lifecycle exit only.", flush=True)
                while True:
                    try:
                        words = input("service> ").split()
                    except EOFError:
                        break
                    if words == ["exit"]:
                        break
                    if words:
                        print("Use the authenticated operator socket.")
        else:
            print("NBSR isolated multi-client admin shell. Type help.", flush=True)
            while True:
                try:
                    words = input("nbsr> ").split()
                except EOFError:
                    break
                if words == ["exit"]:
                    break
                if words:
                    try:
                        print(controller.dispatch(words))
                    except (RuntimeError, ValueError, OSError):
                        print("Operator action not verified.")
    finally:
        try:
            if thread is not None:
                server.shutdown()
                thread.join(timeout=3)
            if server is not None:
                server.server_close()
        finally:
            worker.close()

class MultiClientController:
    """One independently commissioned GUI process, never an authority cache."""

    def __init__(self, call, remote, dial, *, test_renewal=False):
        if type(test_renewal) is not bool:
            raise ValueError("explicit renewal profile required")
        self._renewal = test_renewal
        self._channel_proof = None
        self._call, self._remote = call, remote
        self._lock = threading.RLock()
        self.label = ""
        self._attempted = False
        self._loaded = False
        self._failed = False
        self._held = None
        ready = remote(op="ready")
        if (type(ready) is not dict or ready.get("Op") != "ready" or type(ready.get("PageDigest")) is not str
                or not re.fullmatch(r"[0-9a-f]{64}", ready["PageDigest"])):
            raise ValueError("verified lab bootstrap unavailable")
        self._expected = ready["PageDigest"]
        # Never take deployment addressing from the remote bootstrap.
        public = {key: ready[key] for key in ("Op", "Server", "Issuer", "Installation", "PageDigest", "Instance")}
        public["Endpoint"] = dial
        if self._renewal:
            match = re.fullmatch(r"127\.0\.0\.1:([1-9][0-9]{0,4})", dial) if type(dial) is str else None
            if not match or int(match[1]) > 65535 or ready.get("Endpoint") != dial:
                raise ValueError("renewal control requires pinned loopback")
            public.update(renewal_bootstrap_fields(ready))
        if call(public).get("Op") != "client_ready":
            raise ValueError("private client worker bootstrap not verified")

    def pair(self, device_name, requester):
        try:
            metadata = pairing_metadata({"device": device_name, "user": requester})
        except ValueError:
            return None
        with self._lock:
            if self._attempted or self._failed:
                return None
            self._attempted = True
            try:
                pair = self._call({"Op":"pair"})
                if pair.get("Op") != "pair" or type(pair.get("Code")) is not str or not re.fullmatch(r"[0-9]{8}",pair["Code"]):
                    return None
                leaf = base64.b64decode(pair["Pair"]["Leaf"],validate=True)
                if not 0 < len(leaf) <= 4096:
                    return None
                submitted = self._remote(op="submit",pair=pair["Pair"],metadata=metadata)
                label = submitted.get("Device")
                if submitted.get("Op") != "pending" or not multi_device_number(label):
                    return None
                self.label = label
                return {"code":pair["Code"],"fingerprint":hashlib.sha256(leaf).hexdigest(),"ttl_seconds":120,"label":label}
            except (OSError, RuntimeError, ValueError, KeyError, TypeError):
                return None

    def _load_grant(self):
        if self._failed:
            raise RuntimeError("client state unverified")
        if self._loaded or not self.label:
            return
        grant = self._remote(op="take")
        if grant.get("Op") == "unavailable":
            return
        if grant.get("Op") != "grant" or grant.get("Device") != self.label or grant.get("Service") != "service.example":
            self._failed = True
            raise RuntimeError("pickup identity not verified")
        try:
            if self._call(grant).get("Op") != "grant_loaded":
                raise RuntimeError("grant load not verified")
            self._loaded = True
        except Exception:
            self._failed = True
            raise

    def _verify_channel(self, response):
        if not self._renewal:
            return True
        proof = response.get("ChannelProof")
        if type(proof) is not str or not re.fullmatch(r"[0-9a-f]{64}", proof) or (self._channel_proof is not None and proof != self._channel_proof):
            self._failed = True
            return False
        self._channel_proof = proof
        return True

    def fetch(self):
        with self._lock:
            try:
                self._load_grant()
                r = self._call({"Op":"fetch","RequestID":"f"+secrets.token_hex(16)[1:]})
                if r.get("Op") == "denied":
                    return 403, b"NBSR: Application access denied."
                if r.get("Op") != "page" or r.get("Digest") != self._expected or not self._verify_channel(r):
                    return 502, b"NBSR: Access not verified."
                data = base64.b64decode(r["Body"],validate=True)
                if not 0 < len(data) <= 8192 or hashlib.sha256(data).hexdigest() != self._expected:
                    return 502, b"NBSR: Response digest not verified."
                return 200, data
            except (OSError, RuntimeError, ValueError, KeyError, TypeError):
                return 502, b"NBSR: Access not verified."

    def check(self):
        return self.fetch()[0]

    def hold(self):
        with self._lock:
            if self._held is not None:
                return None
            try:
                self._load_grant()
                if not self._loaded:
                    return None
                request_id="0"+secrets.token_hex(16)[1:]
                result=self._call({"Op":"hold","RequestID":request_id})
                proof=result.get("StreamProof")
                if (result.get("Op") != "held" or type(proof) is not str or not re.fullmatch(r"[0-9a-f]{64}",proof)
                        or not self._verify_channel(result)):
                    return None
                self._held={"request_id":request_id,"stream_proof":proof}
                return dict(self._held)
            except (OSError, RuntimeError, ValueError):
                return None

    def renewal_status(self):
        """Last verified receipt evidence; not an authorization decision."""
        with self._lock:
            if not self._renewal or self._held is None or self._failed:
                return None
            try:
                r = self._call({"Op":"renewal_status"})
                if (r.get("Op") != "renewed" or r.get("StreamProof") != self._held["stream_proof"]
                        or any(type(r.get(key)) is not int or r[key] <= 0 for key in ("RenewalGeneration","Revision","RenewalDeadline"))):
                    return None
                return {"generation":r["RenewalGeneration"],"revision":r["Revision"],
                        "deadline":r["RenewalDeadline"],"stream_proof":r["StreamProof"]}
            except (OSError, RuntimeError, ValueError, TypeError):
                return None

    def progress(self):
        with self._lock:
            held,self._held=self._held,None
            if held is None:
                return None
            try:
                result=self._call({"Op":"progress"})
                digest=result.get("Digest")
                if (result.get("Op")!="progress" or result.get("StreamProof")!=held["stream_proof"]
                        or type(digest) is not str or not re.fullmatch(r"[0-9a-f]{64}",digest)):
                    return None
                return {"stream_proof":held["stream_proof"],"digest":digest}
            except (OSError, RuntimeError, ValueError):
                return None

    def reset(self):
        with self._lock:
            held,self._held=self._held,None
            if held is None:
                return None
            try:
                if self._call({"Op":"reset"}).get("Op")=="reset_confirmed":
                    return {"stream_proof":held["stream_proof"],"reset":True}
            except (OSError, RuntimeError, ValueError):
                pass
            return None


def desktop_multi(profile):
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from desktop_client import run_desktop
    from pairing_https import HttpsBridgeClient
    worker=MultiWorker(profile.root/("client.exe" if os.name=="nt" else "client"),"client",profile)
    server=None
    thread=None
    try:
        ctrl=MultiClientController(worker.call,HttpsBridgeClient(profile.host,profile.port,profile.root/"lab-tls.pem"),profile.dial)
        nonce=secrets.token_hex(16)
        class Browser(BaseHTTPRequestHandler):
            def log_message(self,*_):
                pass
            def do_GET(self):
                if self.headers.get("Host")!=f"127.0.0.1:{self.server.server_port}" or not re.fullmatch(r"/"+nonce+r"/private-index\?step=(before|allowed|revoked)",self.path):
                    self.send_error(404)
                    return
                status,body=ctrl.fetch()  # fresh authentication on every browser request
                self.send_response(status)
                self.send_header("Content-Type","text/plain; charset=utf-8")
                self.send_header("Cache-Control","no-store, max-age=0")
                self.send_header("Content-Security-Policy","default-src 'none'; sandbox; base-uri 'none'; form-action 'none'")
                self.send_header("X-Content-Type-Options","nosniff")
                self.send_header("Content-Length",str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        class LocalBrowser(HTTPServer):
            def get_request(self):
                sock,addr=super().get_request()
                sock.settimeout(5)
                return sock,addr
        server=LocalBrowser(("127.0.0.1",0),Browser)
        thread=threading.Thread(target=server.serve_forever,kwargs={"poll_interval":0.25},daemon=True)
        thread.start()
        home=f"http://127.0.0.1:{server.server_port}/{nonce}/private-index"
        run_desktop(home,ctrl.pair,ctrl.check,require_fingerprint=True,multi_client=True,
                    stream_hold=ctrl.hold,stream_progress=ctrl.progress,stream_reset=ctrl.reset)
    finally:
        try:
            if thread is not None:
                server.shutdown()
                thread.join(timeout=3)
            if server is not None:
                server.server_close()
        finally:
            worker.close()
