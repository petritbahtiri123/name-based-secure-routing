"""Linux-only, explicitly provisioned operator RBAC for the isolated lab."""

from contextlib import contextmanager
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import socket
import stat
import struct
import sys
import threading
from types import MappingProxyType

from pairing_https import unique_json

MAX_REQUEST = 1024
MAX_REPLY = 2048

DENIED = {"status": "denied", "message": "Operator access denied."}
ERROR = {"status": "error", "message": "Operator action could not be verified."}
READ = frozenset({"help", "status", "receipts", "logs"})
ADMIN = READ | {"pending", "approve", "grant", "revoke"}


def command_action(words):
    if type(words) is not list or not words or len(words) > 3:
        return None
    if any(type(w) is not str or len(w) > 80 for w in words):
        return None
    if words[0] in READ | {"pending"} and len(words) == 1:
        return words[0]
    if len(words) == 3 and words[:2] == ["approve", "C"] and re.fullmatch("[0-9]{8}", words[2]):
        return "approve"
    if words == ["grant", "C", "service.example"]:
        return "grant"
    if words == ["revoke", "C"]:
        return "revoke"
    return None


class OperatorAccess:
    """Authorize at the backend on every request, never from shell input."""

    def __init__(self, roles, dispatch, *, max_audit=256):
        if (
            not roles
            or len(roles) > 32
            or any(type(uid) is not int or not 0 <= uid <= 4294967294 or role not in ("admin", "auditor") for uid, role in roles.items())
            or not 1 <= max_audit <= 256
        ):
            raise ValueError("bounded explicit operator policy required")
        self.roles = MappingProxyType(dict(roles))
        self.dispatch = dispatch
        self.max_audit = max_audit
        self.audit = []
        self.lock = threading.Lock()

    def handle(self, uid, message):
        with self.lock:
            if len(self.audit) >= self.max_audit:
                return dict(DENIED)
            action = command_action(message["command"]) if type(message) is dict and set(message) == {"command"} else None
            role = self.roles.get(uid) if type(uid) is int else None
            allowed = action in (ADMIN if role == "admin" else READ if role == "auditor" else ())
            record = {
                "uid": uid if type(uid) is int else None,
                "action": action or "invalid",
                "decision": "allowed" if allowed else "denied",
            }
            self.audit.append(record)
            if not allowed:
                return dict(DENIED)
            try:
                text = self.dispatch(message["command"])
                if not isinstance(text, str) or len(text.encode("utf-8")) > 1024:
                    raise ValueError("unexpected operator response")
                return {"status": "ok", "message": text}
            except Exception:
                record["decision"] = "error"
                return dict(ERROR)


@dataclass(frozen=True)
class OperatorPolicy:
    socket_path: Path
    roles: MappingProxyType


def owned_directory(path, mode):
    path = Path(path)
    if not path.is_absolute() or path.resolve(strict=True) != path or path.is_symlink():
        raise ValueError("canonical owned lab directory required")
    info = path.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != mode:
        raise ValueError("owned lab directory has incorrect permissions")
    return path


def load_policy(path, private_root):
    if not hasattr(socket, "SO_PEERCRED") or not hasattr(os, "getuid"):
        raise ValueError("Linux peer credentials required")
    root = owned_directory(Path(private_root).absolute(), 0o700)
    path = Path(path).absolute()
    if path != root / "operator-rbac.json" or path.is_symlink():
        raise ValueError("explicit private operator-rbac.json required")
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size > 4096:
        raise ValueError("private operator policy required")
    value = unique_json(path.read_bytes())
    if not isinstance(value, dict) or set(value) != {"socket_dir", "uids"} or not isinstance(value["socket_dir"], str):
        raise ValueError("invalid operator policy")
    directory = owned_directory(Path(value["socket_dir"]), 0o711)
    if directory == root or root in directory.parents or directory in root.parents:
        raise ValueError("operator socket directory must be separate from private state")
    raw = value["uids"]
    if type(raw) is not dict or not raw or len(raw) > 32:
        raise ValueError("bounded explicit UID policy required")
    roles = {}
    for uid, role in raw.items():
        if not re.fullmatch(r"0|[1-9][0-9]{0,9}", uid) or int(uid) > 4294967294 or role not in ("admin", "auditor"):
            raise ValueError("invalid UID role")
        roles[int(uid)] = role
    return OperatorPolicy(directory / "operator.sock", MappingProxyType(roles))


def peer_uid(conn):
    # Linux ucred is pid_t, uid_t, gid_t; UID is supplied by the kernel.
    if not hasattr(socket, "SO_PEERCRED"):
        raise ValueError("Linux peer credentials unavailable")
    _, uid, _ = struct.unpack("iII", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("iII")))
    return uid


def read_message(conn, limit):
    with conn.makefile("rb") as source:
        raw = source.readline(limit + 1)
    if not raw.endswith(b"\n") or len(raw) > limit:
        raise ValueError("invalid bounded operator message")
    return unique_json(raw)


@contextmanager
def serve_operator(policy, dispatch):
    owned_directory(policy.socket_path.parent, 0o711)
    path = policy.socket_path
    if os.path.lexists(path):
        raise ValueError("operator socket already exists")
    access = OperatorAccess(policy.roles, dispatch)
    stop = threading.Event()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind(str(path))
        identity = path.lstat()
        try:
            # All local UIDs can reach the socket; the kernel-derived UID, not
            # mode bits on the socket, authorizes each bounded action.
            path.chmod(0o666)
            listener.listen(4)
            listener.settimeout(0.25)

            def serve():
                while not stop.is_set():
                    try:
                        conn, _ = listener.accept()
                    except TimeoutError:
                        continue
                    except OSError:
                        break
                    with conn:
                        conn.settimeout(2)
                        uid = None
                        try:
                            uid = peer_uid(conn)
                            message = read_message(conn, MAX_REQUEST)
                        except (OSError, ValueError, UnicodeError):
                            message = None
                        result = access.handle(uid, message)
                        try:
                            conn.sendall((json.dumps(result, separators=(",", ":")) + "\n").encode())
                        except OSError:
                            pass

            thread = threading.Thread(target=serve, daemon=True)
            thread.start()
            try:
                yield access
            finally:
                stop.set()
                thread.join(timeout=15)
                if thread.is_alive():
                    raise RuntimeError("operator service did not shut down")
        finally:
            if os.path.lexists(path):
                current = path.lstat()
                if (current.st_dev, current.st_ino) == (identity.st_dev, identity.st_ino) and stat.S_ISSOCK(current.st_mode):
                    path.unlink()


def request_operator(path, words, *, expected_uid):
    path = Path(path)
    if not path.is_absolute() or path.resolve(strict=True) != path or path.is_symlink() or path.name != "operator.sock":
        raise ValueError("explicit canonical operator socket required")
    if type(expected_uid) is not int or not 0 <= expected_uid <= 4294967294:
        raise ValueError("explicit trusted service UID required")
    parent, info = path.parent.stat(), path.lstat()
    if (
        not stat.S_ISSOCK(info.st_mode)
        or not stat.S_ISDIR(parent.st_mode)
        or stat.S_IMODE(parent.st_mode) != 0o711
        or parent.st_uid != expected_uid
        or info.st_uid != expected_uid
    ):
        raise ValueError("operator socket placement not verified")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(5)
        conn.connect(str(path))
        if peer_uid(conn) != expected_uid:
            raise ValueError("operator service identity changed")
        data = (json.dumps({"command": words}, separators=(",", ":")) + "\n").encode()
        if len(data) > MAX_REQUEST:
            raise ValueError("operator command too large")
        conn.sendall(data)
        result = read_message(conn, MAX_REPLY)
        if (
            type(result) is not dict
            or set(result) != {"status", "message"}
            or result["status"] not in ("ok", "denied", "error")
            or not isinstance(result["message"], str)
        ):
            raise ValueError("invalid operator response")
        return result


def shell(path, expected_uid):
    first = request_operator(path, ["help"], expected_uid=expected_uid)
    if first["status"] != "ok":
        print(DENIED["message"])
        return 2
    print("NBSR isolated RBAC shell. Type help.")
    print(first["message"])
    while True:
        try:
            words = input("nbsr> ").split()
        except EOFError:
            return 0
        if words == ["exit"]:
            return 0
        if words:
            print(request_operator(path, words, expected_uid=expected_uid)["message"])


if __name__ == "__main__":
    try:
        if len(sys.argv) != 3:
            raise ValueError("explicit operator socket required")
        raise SystemExit(shell(sys.argv[1], int(sys.argv[2])))
    except (ValueError, OSError, RuntimeError):
        print("NBSR operator service unavailable.", file=sys.stderr)
        raise SystemExit(2)
