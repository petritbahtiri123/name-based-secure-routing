"""Private lab transport adapter for the existing signed split-pair worker.

This is NOT the production ACP wire or a deployment-ready enrollment service.
The standard-library HTTPS exchange exists only to remove the admin SSH key
from the lab client. Existing Go worker still decides enrollment and grants.
"""
import argparse
import base64
import hashlib
import hmac
import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
from socketserver import ThreadingMixIn
import ssl
import stat
import threading
import time

MAX_BODY = 16384
PATH = "/lab/pairing"
UNAVAILABLE = {"Op": "unavailable"}


def unique_json(data):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate field")
            result[key] = value
        return result
    return json.loads(data, object_pairs_hook=pairs)


class PairingBridge:
    """One admitted pairing per lab; remote clients never get admin operations."""

    def __init__(self, local):
        self._local = local
        self._lock = threading.Lock()
        self._owner = None
        self._attempted = False
        self._spent = False

    def handle(self, request):
        if not isinstance(request, dict):
            return dict(UNAVAILABLE)
        op = request.get("op")
        if op == "ready" and set(request) == {"op"}:
            with self._lock:
                try:
                    result = self._local({"op": "ready"})
                except Exception:
                    return dict(UNAVAILABLE)
                return result if isinstance(result, dict) and result.get("Op") == "ready" else dict(UNAVAILABLE)
        if op not in ("submit", "take"):
            return dict(UNAVAILABLE)
        keys = {"op", "token", "pair"} if op == "submit" else {"op", "token"}
        token = request.get("token")
        if set(request) != keys or not isinstance(token, str) or not re.fullmatch(r"[0-9a-f]{64}", token):
            return dict(UNAVAILABLE)
        digest = hashlib.sha256(bytes.fromhex(token)).digest()
        with self._lock:
            if op == "submit":
                if self._attempted or not isinstance(request["pair"], dict):
                    return dict(UNAVAILABLE)
                self._attempted = True
                try:
                    result = self._local({"op": "submit", "pair": request["pair"]})
                except Exception:
                    return dict(UNAVAILABLE)
                if isinstance(result, dict) and result.get("Op") == "pending":
                    self._owner = digest
                    return {"Op": "pending"}
                return dict(UNAVAILABLE)
            if self._owner is None or self._spent or not hmac.compare_digest(self._owner, digest):
                return dict(UNAVAILABLE)
            try:
                result = self._local({"op": "take"})
            except Exception:
                self._spent = True
                return dict(UNAVAILABLE)
            if isinstance(result, dict) and result.get("Op") == "grant":
                self._spent = True
                return result
            if not isinstance(result, dict) or result.get("Op") != "unavailable":
                self._spent = True
            return dict(UNAVAILABLE)


LAB_MAX_DEVICES = 32
LAB_INVENTORY_PAGE_SIZE = 12


def multi_device_number(label):
    """Legacy B-Q plus D017-D032; no ambiguous shell punctuation."""
    if type(label) is not str:
        return 0
    if re.fullmatch(r"[B-Q]", label):
        return ord(label) - ord("A")
    if re.fullmatch(r"D0(?:1[7-9]|2[0-9]|3[0-2])", label):
        return int(label[1:])
    return 0


def pairing_metadata(value):
    """Bounded, printable *claimed* display data; never an authorization identity."""
    if type(value) is not dict or set(value) != {"device", "user"}:
        raise ValueError("device and user labels required")
    if any(type(v) is not str or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._@ -]{0,31}", v) or v != v.strip() for v in value.values()):
        raise ValueError("use 1-32 printable ASCII label characters")
    return dict(value)


def renewal_bootstrap_fields(ready):
    """An explicitly selected synthetic loopback profile only."""
    url, operator = ready.get("RenewalURL"), ready.get("Operator")
    match = re.fullmatch(r"https://127\.0\.0\.1:([1-9][0-9]{0,4})/reauthorize", url) if type(url) is str else None
    if not match or int(match[1]) > 65535 or type(operator) is not str or len(operator) != 44:
        raise ValueError("renewal bootstrap not verified")
    raw = base64.b64decode(operator, validate=True)
    if len(raw) != 32 or base64.b64encode(raw).decode("ascii") != operator:
        raise ValueError("renewal signer not verified")
    return {"RenewalURL":url,"Operator":operator}

class MultiPairingBridge:
    """Bounded opt-in bridge. The Go authority owns verified device state.

    Tokens convey pickup ownership only; the signed identity and grant are
    verified by the existing backend. A caller cannot supply a device label.
    """

    def __init__(self, local, *, capacity=4, loopback=False, renewal=False):
        if type(renewal) is not bool or (renewal and loopback is not True):
            raise ValueError("renewal requires explicit synthetic loopback")
        if type(capacity) is not int or not 2 <= capacity <= LAB_MAX_DEVICES:
            raise ValueError("bounded multi-client capacity required")
        self._local = local
        self._capacity = capacity
        self._loopback = loopback is True
        self._renewal = renewal
        self._lock = threading.Lock()
        # Each digest is reserved, pending (label), busy, or spent. Never
        # reuse an ambiguous reservation within this bounded installation.
        self._owners = {}
        self._labels = set()
        self._busy = set()

    def handle(self, request):
        if type(request) is not dict:
            return dict(UNAVAILABLE)
        op = request.get("op")
        if op == "ready" and set(request) == {"op"}:
            try:
                result = self._local({"Op": "ready"})
                required = {"Op", "Server", "Issuer", "Installation", "PageDigest", "Instance"}
                if type(result) is not dict or result.get("Op") != "ready" or not required <= set(result):
                    return dict(UNAVAILABLE)
                if self._loopback:
                    required.add("Endpoint")
                public = {key: result[key] for key in required}
                if self._renewal:
                    public.update(renewal_bootstrap_fields(result))
                return public
            except Exception:
                return dict(UNAVAILABLE)
        if op not in ("submit", "take"):
            return dict(UNAVAILABLE)
        keys = {"op", "token", "pair", "metadata"} if op == "submit" else {"op", "token"}
        token = request.get("token")
        if set(request) != keys or type(token) is not str or not re.fullmatch(r"[0-9a-f]{64}", token):
            return dict(UNAVAILABLE)
        digest = hashlib.sha256(bytes.fromhex(token)).hexdigest()
        if op == "submit":
            if type(request["pair"]) is not dict:
                return dict(UNAVAILABLE)
            try:
                metadata = pairing_metadata(request["metadata"])
            except ValueError:
                return dict(UNAVAILABLE)
            with self._lock:
                if digest in self._owners or len(self._owners) >= self._capacity:
                    return dict(UNAVAILABLE)
                self._owners[digest] = None
            # Local IPC may block. Only reserve state under the bridge lock.
            try:
                result = self._local({"Op": "submit", "Pair": request["pair"], "Capability": digest, "Metadata": metadata})
            except Exception:
                return dict(UNAVAILABLE)
            with self._lock:
                if type(result) is dict and result.get("Op") == "unavailable":
                    self._owners.pop(digest, None)
                    return dict(UNAVAILABLE)
                label = result.get("Device") if type(result) is dict and result.get("Op") == "pending" else None
                if not multi_device_number(label) or label in self._labels:
                    return dict(UNAVAILABLE)
                self._labels.add(label)
                self._owners[digest] = label
                return {"Op": "pending", "Device": label}
        with self._lock:
            label = self._owners.get(digest)
            if label is None or digest in self._busy:
                return dict(UNAVAILABLE)
            self._busy.add(digest)
        try:
            result = self._local({"Op": "take", "Device": label, "Capability": digest})
        except Exception:
            result = None
        with self._lock:
            self._busy.discard(digest)
            if type(result) is dict and result.get("Op") == "unavailable":
                return dict(UNAVAILABLE)  # operator may not have granted yet
            self._owners[digest] = None  # possible delivery: never retry
            if (type(result) is dict and result.get("Op") == "grant" and result.get("Device") == label
                    and result.get("Service") == "service.example" and type(result.get("Grant")) is str
                    and 0 < len(result["Grant"]) <= 8192 and type(result.get("Epoch")) is int and result["Epoch"] > 0):
                allowed = {"Op", "Device", "Service", "Grant", "Epoch", "Revision", "At"}
                return {key: value for key, value in result.items() if key in allowed}
            return dict(UNAVAILABLE)


def private_peer_allowlist(host, peers):
    """Explicit private addresses only; no wildcard, CIDR, or loopback mixing."""
    host = private_v4(host)
    if type(peers) not in (list, tuple) or not 1 <= len(peers) <= LAB_MAX_DEVICES:
        raise ValueError("bounded explicit peer list required")
    if any(type(peer) is not str for peer in peers):
        raise ValueError("private IPv4 peer required")
    allowed = frozenset(private_v4(peer) for peer in peers)
    if len(allowed) != len(peers) or any(ipaddress.IPv4Address(peer).is_loopback != ipaddress.IPv4Address(host).is_loopback for peer in allowed):
        raise ValueError("duplicate or mixed peer scope")
    return allowed


def private_v4(value):
    address = ipaddress.IPv4Address(value)
    private = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")
    if not any(address in ipaddress.IPv4Network(block) for block in private):
        raise ValueError("explicit private IPv4 address required")
    return str(address)


def server_tls(cert, key):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(certfile=cert, keyfile=key)
    return context


class PrivateServer(HTTPServer):
    """Single connection at once; source restriction precedes TLS handshake."""

    def __init__(self, address, allowed_peer, context, bridge):
        host, port = address
        host = private_v4(host)
        self.allowed_peer = private_v4(allowed_peer)
        if ipaddress.IPv4Address(host).is_loopback != ipaddress.IPv4Address(self.allowed_peer).is_loopback:
            raise ValueError("loopback and private hosts must not be mixed")
        if not 0 <= port <= 65535 or (port and port < 1024):
            raise ValueError("nonprivileged lab port required")
        self.context = context
        self.bridge = bridge
        super().__init__((host, port), Handler)

    def get_request(self):
        raw, peer = super().get_request()
        try:
            if peer[0] != self.allowed_peer:
                raise OSError("peer outside lab")
            raw.settimeout(5)
            return self.context.wrap_socket(raw, server_side=True), peer
        except (OSError, ValueError):
            raw.close()
            raise


class MultiPrivateServer(ThreadingMixIn, HTTPServer):
    """Bounded concurrent private TLS pairing; source filter before TLS."""
    daemon_threads = False
    block_on_close = True

    def __init__(self, address, allowed_peers, context, bridge, *, worker_limit=4):
        host, port = address
        host = private_v4(host)
        self.allowed_peers = private_peer_allowlist(host, allowed_peers)
        if not 0 <= port <= 65535 or (port and port < 1024):
            raise ValueError("nonprivileged lab port required")
        if type(worker_limit) is not int or not 2 <= worker_limit <= 16:
            raise ValueError("bounded pairing worker limit required")
        self.context, self.bridge = context, bridge
        self._slots = threading.BoundedSemaphore(worker_limit)
        super().__init__((host, port), Handler)

    def get_request(self):
        raw, peer = super().get_request()
        if peer[0] not in self.allowed_peers:
            raw.close()
            raise OSError("peer outside lab")
        raw.settimeout(5)
        return raw, peer

    def process_request(self, request, address):
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except BaseException:
            self._slots.release()
            self.shutdown_request(request)
            raise

    def process_request_thread(self, request, address):
        try:
            try:
                verified = self.context.wrap_socket(request, server_side=True)
            except (OSError, ValueError):
                request.close()
                return
            super().process_request_thread(verified, address)
        finally:
            self._slots.release()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def _response(self, status, value):
        data = json.dumps(value, separators=(",", ":")).encode()
        if len(data) > MAX_BODY:
            status, data = 503, b'{"Op":"unavailable"}'
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        if (self.path != PATH or self.headers.get("Content-Type") != "application/json"
                or "Transfer-Encoding" in self.headers):
            self._response(400, UNAVAILABLE)
            return
        lengths = self.headers.get_all("Content-Length", [])
        try:
            if len(lengths) != 1 or not re.fullmatch(r"[1-9][0-9]{0,4}", lengths[0]):
                raise ValueError()
            length = int(lengths[0])
            if length > MAX_BODY:
                raise ValueError()
            raw = self.rfile.read(length)
            if len(raw) != length:
                raise ValueError()
            value = unique_json(raw)
        except (ValueError, UnicodeError, OSError):
            self._response(400, UNAVAILABLE)
            return
        self._response(200, self.server.bridge.handle(value))


class HttpsBridgeClient:
    def __init__(self, host, port, ca_file):
        self.host = private_v4(host)
        if not 1024 <= int(port) <= 65535:
            raise ValueError("nonprivileged lab port required")
        self.port = int(port)
        self._token = secrets.token_hex(32)
        self._context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self._context.minimum_version = ssl.TLSVersion.TLSv1_3
        self._context.load_verify_locations(cafile=ca_file)

    def __call__(self, **request):
        if request.get("op") in ("submit", "take"):
            request["token"] = self._token
        data = json.dumps(request, separators=(",", ":")).encode()
        if len(data) > MAX_BODY:
            raise ValueError("lab request too large")
        connection = http.client.HTTPSConnection(self.host, self.port, context=self._context, timeout=8)
        try:
            connection.request("POST", PATH, body=data, headers={"Content-Type":"application/json"})
            response = connection.getresponse()
            if response.status != 200:
                raise RuntimeError("Lab pairing request not verified")
            raw = response.read(MAX_BODY + 1)
            if len(raw) > MAX_BODY:
                raise RuntimeError("Lab pairing response too large")
            result = unique_json(raw)
            if not isinstance(result, dict):
                raise RuntimeError("Lab pairing response invalid")
            return result
        finally:
            connection.close()


def local_bridge(root):
    root = Path(root).resolve(strict=True)
    if os.name != "posix" or root.stat().st_uid != os.getuid() or root.stat().st_mode & 0o077:
        raise ValueError("owned private lab directory required")
    path = root / "control.sock"
    if not stat.S_ISSOCK(path.lstat().st_mode) or path.lstat().st_uid != os.getuid():
        raise ValueError("owned private lab socket required")

    def call(message):
        data = json.dumps(message, separators=(",", ":")).encode() + b"\n"
        if len(data) > MAX_BODY:
            raise ValueError("lab bridge request too large")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(8)
            conn.connect(str(path))
            conn.sendall(data)
            with conn.makefile("rb") as source:
                raw = source.readline(MAX_BODY + 1)
            if not raw or len(raw) > MAX_BODY:
                raise ValueError("lab bridge response invalid")
            return unique_json(raw)
    return call


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--listen", required=True)
    parser.add_argument("--peer", required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--cert", required=True)
    parser.add_argument("--key", required=True)
    args = parser.parse_args()
    if args.port == 0:
        parser.error("explicit lab port required")
    with PrivateServer((args.listen, args.port), args.peer, server_tls(args.cert, args.key),
                       PairingBridge(local_bridge(Path(__file__).resolve().parent))) as server:
        server.timeout = 0.5
        end = time.monotonic() + 600
        print("Isolated TLS pairing adapter started; no remote admin actions.", flush=True)
        while time.monotonic() < end:
            server.handle_request()


if __name__ == "__main__":
    main()
