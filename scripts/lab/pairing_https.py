"""Private lab transport adapter for the existing signed split-pair worker.

This is NOT the production ACP wire or a deployment-ready enrollment service.
The standard-library HTTPS exchange exists only to remove the admin SSH key
from the lab client. Existing Go worker still decides enrollment and grants.
"""
import argparse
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
