"""Explicit control-only bridge to one separate protected held-client process.
The trusted local parent commissions public configurations; the GUI receives
only pair/check callbacks. No operator commands, raw grants or application URL.
"""
from pathlib import Path
import hashlib
import json
import os
import queue
import re
import subprocess
import threading
import time

from pairing_https import unique_json

_MAX_FRAME = 65536
_COMMANDS = frozenset({"provision", "pair", "complete", "bind", "check", "quit"})
_STATES = frozenset({"not_enrolled", "pending", "enrolled_no_access",
                     "grant_verified_control_only", "policy_denied", "unverified", "disconnected"})


def encode_held_frame(seq, action, body):
    if type(seq) is not int or not 1 <= seq <= 256 or action not in _COMMANDS or type(body) is not bytes:
        raise ValueError("invalid held client command")
    if len(body) >= _MAX_FRAME or type(unique_json(body)) is not dict or b"\n" in body or b"\r" in body:
        raise ValueError("expected exact canonical public body")
    raw = b'{"Seq":' + str(seq).encode() + b',"Op":' + json.dumps(action).encode() + b',"Body":' + body + b'}\n'
    if len(raw) >= _MAX_FRAME:
        raise ValueError("held client command too large")
    return raw


def parse_held_response(raw, seq):
    if len(raw) >= _MAX_FRAME or not raw.endswith(b"\n"):
        raise ValueError("unverified held client frame")
    value = unique_json(raw)
    if (type(value) is not dict or set(value) != {"Seq", "State", "Public", "Pending", "Device"}
            or type(value["Seq"]) is not int or value["Seq"] != seq or value["State"] not in _STATES):
        raise ValueError("held client response not verified")
    return value


def encode_held_application_request(seq, action):
    """A supervisor-owned public lane has no arbitrary configuration body."""
    if (type(seq) is not int or not 1 <= seq <= 256 or type(action) is not str
            or action not in ("open", "read", "additional", "quit")):
        raise ValueError("invalid public application request")
    return b'{"Seq":' + str(seq).encode() + b',"Op":' + json.dumps(action).encode() + b'}\n'

def parse_held_application_response(raw, seq):
    """Validate a public observation from an already trusted application supervisor.

    No response can grant access; control-only callers must use parse_held_response.
    """
    if (type(raw) is not bytes or len(raw) >= _MAX_FRAME or not raw.endswith(b"\n")
            or type(seq) is not int or not 1 <= seq <= 256):
        raise ValueError("unverified application frame")
    value = unique_json(raw)
    base = {"Seq", "State", "Public", "Pending", "Device"}
    if (type(value) is not dict or not base <= set(value)
            or type(value["Seq"]) is not int or value["Seq"] != seq
            or type(value["State"]) is not str
            or any(value[key] is not None for key in ("Public", "Pending", "Device"))):
        raise ValueError("unverified application response")
    state = value["State"]
    if state in ("application_denied", "application_tls_denied", "disconnected"):
        if set(value) != base:
            raise ValueError("unexpected denial fields")
        return value
    if state not in ("application_open", "application_data", "application_revoked", "application_additional"):
        raise ValueError("unknown application observation")
    markers = {"application_data": ("M", "Q"), "application_revoked": ("remote_reset",)}
    expected = base | {"Stream"} | ({"Marker"} if state in markers else set())
    if set(value) != expected or (state in markers and value["Marker"] not in markers[state]):
        raise ValueError("unverified application marker")
    stream = value["Stream"]
    if type(stream) is not dict or set(stream) != {"Session", "Channel", "Stream"}:
        raise ValueError("unverified stream identity")
    for key in ("Session", "Channel"):
        v = stream[key]
        if (type(v) is not list or len(v) != 16 or any(type(b) is not int or not 0 <= b <= 255 for b in v)
                or not any(v)):
            raise ValueError("invalid stream identity")
    if type(stream["Stream"]) is not int or not 0 <= stream["Stream"] < 2**62:
        raise ValueError("invalid stream identifier")
    return value


def _octets(value):
    if type(value) is not list or len(value) != 32 or any(type(v) is not int or not 0 <= v <= 255 for v in value):
        raise ValueError("invalid public fingerprint")
    return bytes(value)


def pending_receipt(value, *, now=None):
    if type(value) is not dict or set(value) != {"Code", "Fingerprint", "ExpiresUnix"} or type(value["Code"]) is not str or not re.fullmatch(r"[0-9]{8}", value["Code"]) or type(value["ExpiresUnix"]) is not int:
        return None
    ttl = min(120, int(value["ExpiresUnix"] - (time.time() if now is None else now)))
    if ttl <= 0:
        return None
    try:
        fp = _octets(value["Fingerprint"]).hex()
    except ValueError:
        return None
    return {"code": value["Code"], "fingerprint": fp, "ttl_seconds": ttl}



def _windows_private_pipe(parent_writes):
    """Return two owned binary files on a fresh, local-only, one-instance pipe."""
    import ctypes as c
    import msvcrt
    import uuid

    kernel = c.WinDLL("kernel32", use_last_error=True)
    advapi = c.WinDLL("advapi32", use_last_error=True)

    class SecurityAttributes(c.Structure):
        _fields_ = [("length", c.c_ulong), ("descriptor", c.c_void_p), ("inherit", c.c_int)]

    convert = advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW
    convert.argtypes = [c.c_wchar_p, c.c_ulong, c.POINTER(c.c_void_p), c.c_void_p]
    convert.restype = c.c_int
    create_pipe = kernel.CreateNamedPipeW
    create_pipe.argtypes = [c.c_wchar_p, c.c_uint, c.c_uint, c.c_uint, c.c_uint, c.c_uint, c.c_uint, c.POINTER(SecurityAttributes)]
    create_pipe.restype = c.c_void_p
    create_file = kernel.CreateFileW
    create_file.argtypes = [c.c_wchar_p, c.c_uint, c.c_uint, c.c_void_p, c.c_uint, c.c_uint, c.c_void_p]
    create_file.restype = c.c_void_p
    kernel.ConnectNamedPipe.argtypes = [c.c_void_p, c.c_void_p]
    kernel.ConnectNamedPipe.restype = c.c_int
    kernel.CloseHandle.argtypes = [c.c_void_p]
    kernel.LocalFree.argtypes = [c.c_void_p]
    kernel.LocalFree.restype = c.c_void_p
    invalid = c.c_void_p(-1).value
    descriptor = c.c_void_p()
    if not convert("D:P(A;;GA;;;OW)(A;;GA;;;SY)", 1, c.byref(descriptor), None):
        raise OSError("cannot create private pipe security descriptor")
    attrs = SecurityAttributes(c.sizeof(SecurityAttributes), descriptor, False)
    server = client = None
    files = []

    def owned_file(handle, writing):
        try:
            fd = msvcrt.open_osfhandle(handle, os.O_BINARY | (os.O_WRONLY if writing else os.O_RDONLY))
        except BaseException:
            kernel.CloseHandle(handle)
            raise
        try:
            return os.fdopen(fd, "wb" if writing else "rb")
        except BaseException:
            os.close(fd)
            raise

    try:
        name = r"\\.\pipe\nbsr-held-client-" + uuid.uuid4().hex
        # First instance only; byte mode, reject all remote clients, one instance.
        server = create_pipe(name, (2 if parent_writes else 1) | 0x80000,
                             8, 1, 65536, 65536, 1000, c.byref(attrs))
        if server in (None, invalid):
            server = None
            raise OSError("private pipe creation rejected")
        client = create_file(name, 0x80000000 if parent_writes else 0x40000000,
                             0, None, 3, 0, None)
        if client in (None, invalid):
            client = None
            raise OSError("private pipe connection rejected")
        if not kernel.ConnectNamedPipe(server, None) and c.get_last_error() != 535:
            raise OSError("private pipe connection not confirmed")
        handle, server = server, None
        parent = owned_file(handle, parent_writes)
        files.append(parent)
        handle, client = client, None
        child = owned_file(handle, not parent_writes)
        files.append(child)
        return parent, child
    except BaseException:
        for file in files:
            file.close()
        raise
    finally:
        for handle in (server, client):
            if handle is not None:
                kernel.CloseHandle(handle)
        kernel.LocalFree(descriptor)


def _start_held_process(path, root):
    args = [str(path), "client", "held-client-control-lab-v1"]
    if os.name != "nt":
        return subprocess.Popen(args, cwd=root, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, shell=False)
    owned = []
    process = None
    try:
        parent_in, child_in = _windows_private_pipe(True)
        owned.extend((parent_in, child_in))
        parent_out, child_out = _windows_private_pipe(False)
        owned.extend((parent_out, child_out))
        process = subprocess.Popen(args, cwd=root, stdin=child_in, stdout=child_out,
                                   stderr=subprocess.DEVNULL, shell=False,
                                   creationflags=subprocess.CREATE_NO_WINDOW)
        child_in.close()
        child_out.close()
        process.stdin, process.stdout = parent_in, parent_out
        return process
    except BaseException:
        if process is not None and process.poll() is None:
            process.kill()
            process.wait(timeout=4)
        for file in owned:
            try:
                file.close()
            except OSError:
                pass
        raise



class HeldDesktopControlBackend:
    def __init__(self, root, binary, sha256, source_operator, profile):
        path, root = Path(binary).absolute(), Path(root).absolute()
        expected_name = "nbsr-commissioned-client-lab.exe" if os.name == "nt" else "nbsr-commissioned-client-lab"
        if (path.name != expected_name or path.is_symlink() or path.resolve(strict=True) != path
                or not path.is_file() or not 0 < path.stat().st_size <= 64<<20
                or not re.fullmatch(r"[0-9a-f]{64}", sha256)
                or root.is_symlink() or root.resolve(strict=True) != root or not root.is_dir()):
            raise ValueError("explicit pinned client and private root required")
        with path.open("rb") as fh:
            if hashlib.file_digest(fh, "sha256").hexdigest() != sha256:
                raise ValueError("held client executable pin mismatch")
        self.lock = threading.RLock()
        self.queue = queue.Queue(maxsize=2)
        self.closed = False
        self.sequence = 0
        self.pair_body = self.active_body = None
        self.paired = self.enrolled = self.bound = False
        self.device = None
        self.process = _start_held_process(path, root)
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()
        try:
            r = self._call("provision", json.dumps({"SourceOperator": source_operator, "Profile": profile},
                                                   separators=(",", ":")).encode())
            public = r["Public"]
            if r["State"] != "not_enrolled" or type(public) is not dict or set(public) != {"Key", "Public", "Proof"}:
                raise ValueError("protected public identity unavailable")
            if _octets(public["Key"]["Thumbprint"]) != hashlib.sha256(_octets(public["Public"])).digest():
                raise ValueError("protected public identity mismatch")
            _octets(public["Proof"])
            self.public = public
        except Exception:
            self.close()
            raise

    def _read(self):
        try:
            while True:
                raw = self.process.stdout.readline(_MAX_FRAME)
                if not raw or len(raw) >= _MAX_FRAME or not raw.endswith(b"\n"):
                    return
                self.queue.put_nowait(raw)
        except (OSError, queue.Full):
            return
        finally:
            try:
                self.queue.put_nowait(None)
            except queue.Full:
                pass

    def _call(self, action, body=b"{}"):
        with self.lock:
            if self.closed:
                raise RuntimeError("held client closed")
            self.sequence += 1
            raw = encode_held_frame(self.sequence, action, body)
            self.process.stdin.write(raw)
            self.process.stdin.flush()
            reply = self.queue.get(timeout=95)
            if reply is None:
                raise ValueError("held client exited")
            return parse_held_response(reply, self.sequence)

    def supply_pair_configuration(self, canonical_public_body):
        """Trusted supervisor only, before GUI requests access."""
        with self.lock:
            if self.paired or self.pair_body is not None:
                raise ValueError("pair configuration is single-use")
            encode_held_frame(1, "pair", canonical_public_body)
            self.pair_body = canonical_public_body

    def supply_active_configuration(self, canonical_public_body):
        """Trusted supervisor only, after authenticated roster freeze."""
        with self.lock:
            if self.bound or self.active_body is not None:
                raise ValueError("active configuration is single-use")
            encode_held_frame(1, "bind", canonical_public_body)
            self.active_body = canonical_public_body

    def pair(self):
        with self.lock:
            if self.pair_body is None or self.paired:
                return None
            try:
                reply = self._call("pair", self.pair_body)
                receipt = pending_receipt(reply["Pending"]) if reply["State"] == "pending" else None
                if receipt is None:
                    self.close()
                    return None
                self.paired = True
                return receipt
            except Exception:
                self.close()
                return None

    def check(self):
        with self.lock:
            if self.closed:
                return {"state": "unverified"}
            try:
                if not self.paired:
                    return {"state": "not_enrolled"}
                if not self.enrolled:
                    reply = self._call("complete")
                    if reply["State"] == "pending":
                        return {"state": "pending"}
                    if reply["State"] != "enrolled_no_access" or type(reply["Device"]) is not dict:
                        raise ValueError("enrollment not verified")
                    self.enrolled = True
                    self.device = reply["Device"]
                if not self.bound:
                    if self.active_body is None:
                        return {"state": "enrolled_no_access"}
                    if self._call("bind", self.active_body)["State"] != "enrolled_no_access":
                        raise ValueError("active source not verified")
                    self.bound = True
                return {"state": self._call("check")["State"]}
            except Exception:
                self.close()
                return {"state": "unverified"}

    def close(self):
        with self.lock:
            if self.closed:
                return
            self.closed = True
            try:
                if self.process.poll() is None:
                    self.process.stdin.write(encode_held_frame(self.sequence+1,"quit",b"{}"))
                    self.process.stdin.flush()
                    self.process.stdin.close()
                    self.process.wait(timeout=4)
            except (OSError, subprocess.TimeoutExpired, ValueError):
                if self.process.poll() is None:
                    self.process.kill()
                    self.process.wait(timeout=4)
            finally:
                for file in (self.process.stdin, self.process.stdout):
                    try:
                        file.close()
                    except OSError:
                        pass
                self.reader.join(timeout=2)

    def __enter__(self):
        return self

    def __exit__(self,*_):
        self.close()


def run_held_view(backend, stop_requested=None):
    from desktop_client import run_desktop
    return run_desktop(None, backend.pair, backend.check, require_fingerprint=True,
                       control_only=True, stop_requested=stop_requested)



class HeldApplicationPublicBackend:
    """Linux lab GUI-side adapter for two already supervisor-owned public pipes.

    This does not launch a worker, grant access, accept target configuration,
    or receive private admission descriptors.
    """
    def __init__(self, reader, writer):
        import stat
        import sys
        if sys.platform != "linux":
            raise ValueError("held application public lane is Linux lab only")
        r, w = reader.fileno(), writer.fileno()
        rs, ws = os.fstat(r), os.fstat(w)
        if (not stat.S_ISFIFO(rs.st_mode) or not stat.S_ISFIFO(ws.st_mode)
                or (rs.st_dev, rs.st_ino) == (ws.st_dev, ws.st_ino)):
            raise ValueError("distinct inherited public pipes required")
        self.reader, self.writer = reader, writer
        self.in_fd, self.out_fd = r, w
        self.lock = threading.RLock()
        self.sequence = 0
        self.closed = False
        os.set_blocking(r, False)
        os.set_blocking(w, False)

    @staticmethod
    def _remaining(deadline):
        rest = deadline - time.monotonic()
        if rest <= 0:
            raise TimeoutError("public lab observation timed out")
        return rest

    def _finish(self):
        self.closed = True
        for file in (self.reader, self.writer):
            try:
                file.close()
            except OSError:
                pass

    def _call(self, action):
        import select
        with self.lock:
            if self.closed:
                raise ValueError("public lab lane closed")
            try:
                self.sequence += 1
                request = encode_held_application_request(self.sequence, action)
                deadline = time.monotonic() + 50
                while request:
                    if not select.select([], [self.out_fd], [], self._remaining(deadline))[1]:
                        raise TimeoutError("public lab request timed out")
                    try:
                        n = os.write(self.out_fd, request)
                    except BlockingIOError:
                        continue
                    if n <= 0:
                        raise ValueError("public lab request incomplete")
                    request = request[n:]
                data = bytearray()
                while len(data) < _MAX_FRAME:
                    if not select.select([self.in_fd], [], [], self._remaining(deadline))[0]:
                        raise TimeoutError("public lab response timed out")
                    try:
                        chunk = os.read(self.in_fd, min(4096, _MAX_FRAME-len(data)))
                    except BlockingIOError:
                        continue
                    if not chunk:
                        raise ValueError("public lab lane ended")
                    data.extend(chunk)
                    if b"\n" in data:
                        if not data.endswith(b"\n") or data.count(b"\n") != 1:
                            raise ValueError("unexpected public response frames")
                        r = parse_held_application_response(bytes(data), self.sequence)
                        expected = {"open": ("application_open",), "read": ("application_data", "application_revoked"),
                                    "additional": ("application_additional",), "quit": ("disconnected",)}
                        if r["State"] not in expected[action]:
                            raise ValueError("unexpected public observation")
                        return r
                raise ValueError("public response too large")
            except Exception:
                self._finish()
                raise

    def open(self):
        return self._call("open")

    def read(self):
        return self._call("read")

    def additional(self):
        return self._call("additional")

    def close(self):
        with self.lock:
            if not self.closed:
                try:
                    return self._call("quit")
                finally:
                    self._finish()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()



class HeldApplicationViewState:
    """Presentation of an observed lab stream; never an authorization decision."""
    may_authorize = False

    def __init__(self):
        self.phase = "ready"
        self.status = "Synthetic lab stream: access not verified"
        self.detail = ""
        self.original = None
        self.mid = False

    @property
    def actions(self):
        return {"ready": ("open", "quit"), "held": ("read", "quit"),
                "completed": ("additional", "quit"), "disconnected": ()}.get(self.phase, ("quit",))

    def fail(self):
        self.phase = "unverified"
        self.status = "Application observation unverified"
        self.detail = ""

    @staticmethod
    def _identity(value):
        if type(value) is not dict or set(value) != {"Session", "Channel", "Stream"}:
            return None
        parts = []
        for key in ("Session", "Channel"):
            v = value[key]
            if (type(v) is not list or len(v) != 16 or not any(v)
                    or any(type(b) is not int or not 0 <= b <= 255 for b in v)):
                return None
            parts.append(bytes(v))
        stream = value["Stream"]
        if type(stream) is not int or not 0 <= stream < 2**62:
            return None
        return parts[0], parts[1], stream

    def observe(self, receipt):
        state = receipt.get("State") if type(receipt) is dict else None
        if state == "disconnected":
            self.phase, self.status, self.detail = "disconnected", "Disconnected", ""
            return
        identity = self._identity(receipt.get("Stream")) if type(receipt) is dict else None
        marker = receipt.get("Marker") if type(receipt) is dict else None
        if identity is None:
            self.fail()
            return
        if self.phase == "ready" and state == "application_open":
            self.original = identity
            self.phase, self.status = "held", "Original lab stream observed"
        elif self.phase == "held" and identity == self.original and state == "application_data":
            if marker == "M" and not self.mid:
                self.mid = True
                self.status = "Verified marker M on original stream"
            elif marker == "Q" and self.mid:
                self.phase, self.status = "completed", "Verified original stream completed"
            else:
                self.fail()
                return
        elif (self.phase == "held" and identity == self.original
              and state == "application_revoked" and marker == "remote_reset"):
            self.phase, self.status = "revoked", "Verified remote stream reset"
        elif (self.phase == "completed" and state == "application_additional"
              and identity[:2] == self.original[:2] and identity[2] != self.original[2]):
            self.phase, self.status = "additional", "Additional lab stream observed on same connection"
        else:
            self.fail()
            return
        self.detail = f"Session {identity[0].hex()[:12]} · channel {identity[1].hex()[:12]} · stream {identity[2]}"


def run_held_application_view(backend, stop_requested=None):
    """Optional Linux-only view for an already commissioned supervisor lane."""
    import tkinter as tk
    from tkinter import ttk
    if not isinstance(backend, HeldApplicationPublicBackend):
        raise ValueError("trusted public application backend required")
    root = tk.Tk()
    root.title("NBSR — isolated application lab")
    frame = ttk.Frame(root, padding=20)
    frame.grid(sticky="nsew")
    root.columnconfigure(0, weight=1)
    frame.columnconfigure(0, weight=1)
    ttk.Label(frame, text="NBSR held application", font=("TkDefaultFont", 16, "bold")).grid(sticky="w")
    ttk.Label(frame, text="Pre-commissioned lab client; not a browser or an access decision.",
              wraplength=440).grid(sticky="w", pady=(4, 14))
    status, detail = tk.StringVar(), tk.StringVar()
    ttk.Label(frame, textvariable=status, wraplength=440).grid(sticky="w")
    ttk.Label(frame, textvariable=detail, wraplength=440).grid(sticky="w", pady=(4, 12))
    state = HeldApplicationViewState()
    completed = queue.Queue(maxsize=1)
    buttons = {}
    busy = closing = False

    def render():
        status.set("Working…" if busy else state.status)
        detail.set(state.detail)
        for op, button in buttons.items():
            button.configure(state="normal" if op in state.actions and not busy and not closing else "disabled")

    def request(op):
        nonlocal busy
        if busy or op not in state.actions:
            return
        busy = True
        render()
        def run():
            try:
                fn = {"open": backend.open, "read": backend.read,
                      "additional": backend.additional, "quit": backend.close}[op]
                r = fn()
                completed.put_nowait((op, r, True))
            except Exception:
                completed.put_nowait((op, None, False))
        threading.Thread(target=run, daemon=True).start()

    def close():
        nonlocal closing
        closing = True
        if not busy:
            request("quit")
        render()

    def poll():
        nonlocal busy
        try:
            op, result, ok = completed.get_nowait()
        except queue.Empty:
            pass
        else:
            busy = False
            if op == "quit":
                root.destroy()
                return
            if ok:
                state.observe(result)
            else:
                state.fail()
            if closing:
                request("quit")
            render()
        if stop_requested is not None and stop_requested():
            close()
        root.after(50, poll)

    for op, label in (("open", "Open synthetic stream"), ("read", "Read next marker"),
                      ("additional", "Open additional stream"), ("quit", "Disconnect")):
        button = ttk.Button(frame, text=label, command=lambda action=op: request(action))
        button.grid(sticky="ew", pady=3)
        buttons[op] = button
    root.protocol("WM_DELETE_WINDOW", close)
    render()
    root.after(50, poll)
    try:
        root.mainloop()
    finally:
        if not backend.closed:
            backend.close()
