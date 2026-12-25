"""Linux-only, explicitly provisioned operator RBAC for the isolated lab."""

from contextlib import contextmanager, nullcontext
from dataclasses import dataclass
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import struct
import sys
import threading
import time
from types import MappingProxyType

from pairing_https import unique_json, multi_device_number

MAX_REQUEST = 1024
MAX_REPLY = 2048
MAX_AUDIT_RECORDS = 256
MAX_AUDIT_BYTES = 256 * 1024

DENIED = {"status": "denied", "message": "Operator access denied."}
ERROR = {"status": "error", "message": "Operator action could not be verified."}
READ = frozenset({"help", "status", "receipts", "logs", "clients", "groups"})
ADMIN = READ | {"pending", "approve", "grant", "revoke", "pulse", "assign_group", "grant_group", "revoke_group"}
RECOVERY = frozenset({"recovery_request", "recovery_approve", "recovery_execute"})
ROLES = frozenset({"admin", "auditor", "recovery"})
RECOVERY_SECONDS = 60


def device_label(label, multi_client=False):
    return type(label) is str and (multi_device_number(label) != 0 if multi_client else label == "C")


def help_topic(words, *, multi_client=False):
    """Recognize exact documentation requests, never partial mutation commands."""
    if type(words) is not list or not 2 <= len(words) <= 3 or any(type(w) is not str for w in words):
        return None
    topics = {(name,) for name in ("help", "pending", "status", "approve", "grant", "revoke", "receipts", "logs", "exit", "recover")}
    topics |= {("recover", name) for name in ("request", "approve", "execute")}
    if multi_client:
        topics |= {("get", "clients"), ("get", "groups"), ("pulse",), ("group", "assign"), ("grant-group",), ("revoke-group",)}
    topic = tuple(words[:-1]) if words[-1] == "--help" else tuple(words[1:]) if words[0] == "help" else None
    return " ".join(topic) if topic in topics else None


def operator_help(words, *, fingerprint_service=None, multi_client=False, recover=False):
    topic = help_topic(words, multi_client=multi_client)
    if topic is None or (topic.startswith("recover") and not recover):
        return None
    label = "DEVICE" if multi_client else "C"
    example_label = "B" if multi_client else "C"
    service = fingerprint_service or "service.example"
    proof = " FINGERPRINT" if fingerprint_service is not None or multi_client else ""
    proof_note = "; FINGERPRINT is the verified 64-character hexadecimal fingerprint" if proof else ""
    entries = {
        "help": ("help [COMMAND] or COMMAND --help", "List commands or display detailed help; never executes the command.", "help grant"),
        "pending": ("pending [PAGE]" if multi_client else "pending", "Admin: list pending device pairing requests; this does not authorize access. Multi-client lists contain up to 12 rows per page.", "pending 2" if multi_client else "pending"),
        "get clients": ("get clients [PAGE]", "List verified device labels, redacted fingerprints and lifecycle states, up to 12 rows per page.", "get clients 2"),
        "get groups": ("get groups [PAGE]", "List the explicitly assigned lab groups and device/grant counts.", "get groups"),
        "group assign": ("group assign DEVICE GROUP", "Admin: assign an already enrolled device to one lab group. Does not grant access or change active grants; group is 1-32 lowercase ASCII letters, digits or hyphens, starting with a letter.", "group assign B finance"),
        "grant-group": ("grant-group GROUP service.example [--ttl SECONDSs]", "Admin: issue independent grants for the enrolled, previously ungranted members of this group in one signed policy revision. Already granted or revoked devices are not replaced or revived. Lab TTL 1-180 seconds.", "grant-group finance service.example --ttl 30s"),
        "revoke-group": ("revoke-group GROUP", "Admin: revoke all current grants in this explicit lab group using one revision; other groups continue.", "revoke-group finance"),
        "status": ("status [DEVICE]" if multi_client else "status", "Show the current verified device state; a targeted pending device includes its full fingerprint for independent confirmation. Status is not an authorization decision." if multi_client else "Show the current verified device state; status is not an authorization decision.", f"status {example_label}" if multi_client else "status"),
        "approve": (f"approve {label} CODE{proof}", f"Admin: approve a pending pairing. CODE is the one-time 8-digit pairing code{proof_note}. Approval alone grants no access.", f"approve {example_label} <CODE>{' <FINGERPRINT>' if proof else ''}"),
        "grant": (f"grant {label} {service}" + (" [--ttl SECONDSs]" if multi_client else ""), "Admin: grant the configured application to an enrolled device for the bounded lab lifetime. Does not grant other services." + (" Opt-in multi-client TTL: 1-180 seconds, never beyond credential expiry; default up to 180 seconds." if multi_client else ""), f"grant {example_label} {service}" + (" --ttl 30s" if multi_client else "")),
        "revoke": (f"revoke {label}", "Admin: revoke this device's application grant, deny new use and terminate its active use.", f"revoke {example_label}"),
        "receipts": ("receipts", "Display the verified synthetic application receipt count.", "receipts"),
        "logs": ("logs", "Display the verified lab mutation or lifecycle count without exposing credentials.", "logs"),
        "pulse": ("pulse REQUEST_ID", "Admin, synthetic test only: produce a fresh challenge on the identified held application stream. REQUEST_ID is its 32-character hexadecimal identifier starting with 0.", "pulse <REQUEST_ID>"),
        "exit": ("exit", "Leave the current shell; the direct owner lab shell also ends its owned lab. An RBAC client exit does not stop the gateway.", "exit"),
        "recover request": (f"recover request grant {label} {service} | recover request revoke {label}", "Recovery role only: propose one narrowly scoped grant or revoke; no change until a different recovery operator approves and the requester executes.", f"recover request revoke {example_label}"),
        "recover approve": ("recover approve ID", "A distinct recovery operator approves the pending request before its 60-second expiry. ID is the one-time recovery request identifier.", "recover approve <ID>"),
        "recover execute": ("recover execute ID", "The original recovery requester executes a previously approved request once; expiry, ownership and audit are checked again.", "recover execute <ID>"),
        "recover": (f"recover request grant {label} {service} | recover request revoke {label} | recover approve ID | recover execute ID", "Recovery role only: require independent approval within 60 seconds; the original requester executes once. Normal RBAC and audit remain enforced.", f"recover request revoke {example_label}"),
    }
    usage, purpose, example = entries[topic]
    return f"Usage: {usage}\nPurpose: {purpose}\nExample: {example}"


def group_name(value):
    return type(value) is str and re.fullmatch(r"[a-z][a-z0-9-]{0,31}", value) is not None


def short_grant_ttl(value):
    """The opt-in lab grant is never extended beyond 180 seconds."""
    if type(value) is str and re.fullmatch(r"[1-9][0-9]{0,2}s", value) and int(value[:-1]) <= 180:
        return value[:-1]
    return None


def command_action(words, *, fingerprint_service=None, multi_client=False):
    if type(words) is not list or not words or len(words) > (5 if multi_client else 4 if fingerprint_service is not None else 3):
        return None
    if any(type(w) is not str or len(w) > 80 for w in words):
        return None
    if help_topic(words, multi_client=multi_client) is not None:
        return "help"
    if words[0] in (READ - {"clients", "groups"}) | {"pending"} and len(words) == 1:
        return words[0]
    if multi_client and words[:2] == ["get", "clients"] and (len(words) == 2 or (len(words) == 3 and words[2] in {"1", "2", "3"})):
        return "clients"
    if multi_client and words[:2] == ["get", "groups"] and (len(words) == 2 or (len(words) == 3 and words[2] in {"1", "2", "3"})):
        return "groups"
    if multi_client and len(words) == 4 and words[:2] == ["group", "assign"] and device_label(words[2], True) and group_name(words[3]):
        return "assign_group"
    if multi_client and len(words) in (3, 5) and words[0] == "grant-group" and group_name(words[1]) and words[2] == "service.example" and (len(words) == 3 or (words[3] == "--ttl" and short_grant_ttl(words[4]) is not None)):
        return "grant_group"
    if multi_client and len(words) == 2 and words[0] == "revoke-group" and group_name(words[1]):
        return "revoke_group"
    if multi_client and len(words) == 2 and words[0] == "pending" and words[1] in {"1", "2", "3"}:
        return "pending"
    if multi_client and len(words) == 2 and words[0] == "pulse" and re.fullmatch(r"0[0-9a-f]{31}", words[1]):
        return "pulse"
    if len(words) < 2 or not device_label(words[1], multi_client):
        return None
    if multi_client and words[0] == "status" and len(words) == 2:
        return "status"
    if fingerprint_service is not None:
        if len(words) == 4 and words[0] == "approve" and re.fullmatch("[0-9]{8}", words[2]) and re.fullmatch("[0-9a-f]{64}", words[3]):
            return "approve"
        if len(words) == 3 and words[0] == "grant" and words[2] == fingerprint_service:
            return "grant"
    else:
        if len(words) >= 3 and words[0] == "approve" and re.fullmatch("[0-9]{8}", words[2]):
            if multi_client and len(words) == 4 and re.fullmatch("[0-9a-f]{64}", words[3]):
                return "approve"
            if not multi_client and len(words) == 3:
                return "approve"
        if len(words) == 3 and words[0] == "grant" and words[2] == "service.example":
            return "grant"
        if multi_client and len(words) == 5 and words[:1] == ["grant"] and words[2:4] == ["service.example", "--ttl"] and short_grant_ttl(words[4]) is not None:
            return "grant"
    if len(words) == 2 and words[0] == "revoke":
        return "revoke"
    return None


def recovery_action(words, service, multi_client=False):
    if type(words) is not list or any(type(w) is not str or len(w) > 80 for w in words):
        return None
    if len(words) in (4, 5) and words[:2] == ["recover", "request"] and device_label(words[3], multi_client):
        if (len(words) == 5 and words[2] == "grant" and words[4] == service) or (len(words) == 4 and words[2] == "revoke"):
            return "recovery_request"
    if len(words) == 3 and words[0] == "recover" and words[1] in ("approve", "execute") and re.fullmatch("[0-9a-f]{32}", words[2]):
        return "recovery_" + words[1]
    return None


@dataclass
class RecoveryIntent:
    token: str
    requester: int
    command: tuple
    issued: float
    expires: float
    approved_by: int | None = None


class DurableOperatorAudit:
    """Bounded, write-ahead audit using an exclusively owned open file.

    An allowed attempt is synced before dispatch; an outcome is synced before
    success is returned. An unfinished record after restart requires explicit
    reconciliation, not automatic replay. The caller owns the file/OS lock.
    """

    def __init__(self, file, validate=None):
        self.file = file
        self.validate = validate
        self.records = []
        self.pending = None
        self.file.seek(0)
        raw = self.file.read(MAX_AUDIT_BYTES + 1)
        if len(raw) > MAX_AUDIT_BYTES or (raw and not raw.endswith(b"\n")):
            raise ValueError("incomplete or oversized operator audit")
        for line in raw.splitlines():
            record = unique_json(line)
            if self.pending is None:
                if type(record) is not dict or "sequence" not in record:
                    raise ValueError("invalid audit attempt")
                sequence = record.pop("sequence")
                if type(sequence) is not int or sequence != len(self.records) + 1:
                    raise ValueError("invalid audit sequence")
                self._check_attempt(record)
                if len(self.records) >= MAX_AUDIT_RECORDS:
                    raise ValueError("audit capacity exceeded")
                self.records.append(record)
                if record["decision"] == "allowed":
                    self.pending = sequence
            else:
                if type(record) is not dict or set(record) != {"sequence", "outcome"} or type(record["sequence"]) is not int or record["sequence"] != self.pending or record["outcome"] not in ("ok", "error"):
                    raise ValueError("invalid audit outcome")
                if record["outcome"] == "error":
                    self.records[-1]["decision"] = "error"
                self.pending = None
        if self.pending is not None:
            raise ValueError("unreconciled operator audit attempt")
        self.size = len(raw)

    @staticmethod
    def _check_attempt(record):
        if type(record) is not dict or type(record.get("action")) is not str:
            raise ValueError("invalid redacted audit attempt")
        fields = {"uid", "action", "decision"}
        if "device" in record:
            if record["action"] not in {"status", "approve", "grant", "revoke", "assign_group"} | RECOVERY or not device_label(record["device"], True):
                raise ValueError("invalid redacted device label")
            fields.add("device")
        if record["action"] in {"assign_group", "grant_group", "revoke_group"}:
            if not group_name(record.get("group")):
                raise ValueError("invalid audit group")
            fields.add("group")
        if record["action"] in RECOVERY:
            fields |= {"recovery_id_sha256", "scope"}
        if (set(record) != fields
                or (record["uid"] is not None and (type(record["uid"]) is not int or not 0 <= record["uid"] <= 4294967294))
                or record["action"] not in ADMIN | RECOVERY | {"invalid"}
                or record["decision"] not in ("allowed", "denied")
                or (record["decision"] == "allowed" and (record["uid"] is None or record["action"] == "invalid"))):
            raise ValueError("invalid redacted audit attempt")
        if record["action"] in RECOVERY and (type(record["recovery_id_sha256"]) is not str
                or not re.fullmatch("[0-9a-f]{64}", record["recovery_id_sha256"])
                or record["scope"] not in ("grant", "revoke", "unknown")
                or (record["decision"] == "allowed" and record["scope"] == "unknown")):
            raise ValueError("invalid recovery audit scope")

    def _append(self, record):
        if self.validate is not None:
            self.validate()
        data = (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
        end = self.file.seek(0, os.SEEK_END)
        if end != self.size or end + len(data) > MAX_AUDIT_BYTES or self.file.write(data) != len(data):
            raise OSError("operator audit storage unavailable")
        self.file.flush()
        os.fsync(self.file.fileno())
        self.size += len(data)

    def begin(self, record):
        self._check_attempt(record)
        if self.pending is not None or len(self.records) >= MAX_AUDIT_RECORDS:
            raise ValueError("operator audit unavailable")
        sequence = len(self.records) + 1
        self._append(dict(sequence=sequence, **record))
        self.records.append(dict(record))
        if record["decision"] == "allowed":
            self.pending = sequence

    def finish(self, outcome):
        if self.pending is None or outcome not in ("ok", "error"):
            raise ValueError("operator audit outcome unavailable")
        self._append({"sequence": self.pending, "outcome": outcome})
        if outcome == "error":
            self.records[-1]["decision"] = "error"
        self.pending = None


class OperatorAccess:
    """Authorize at the backend on every request, never from shell input."""

    def __init__(self, roles, dispatch, *, max_audit=256, fingerprint_service=None, journal=None, recovery_clock=time.monotonic, multi_client=False):
        if (
            not roles
            or len(roles) > 32
            or any(type(uid) is not int or not 0 <= uid <= 4294967294 or type(role) is not str or role not in ROLES for uid, role in roles.items())
            or not 1 <= max_audit <= 256
            or type(multi_client) is not bool
            or (fingerprint_service is not None and (type(fingerprint_service) is not str or not re.fullmatch(r"[a-z0-9][a-z0-9.\-]{0,79}", fingerprint_service)))
        ):
            raise ValueError("bounded explicit operator policy required")
        if "recovery" in roles.values() and (journal is None or list(roles.values()).count("recovery") < 2 or "admin" not in roles.values()):
            raise ValueError("recovery requires durable audit and two independently configured recovery UIDs")
        self.roles = MappingProxyType(dict(roles))
        self.dispatch = dispatch
        self.fingerprint_service = fingerprint_service
        self.multi_client = multi_client
        self.max_audit = max_audit
        self.journal = journal
        self.audit = journal.records if journal is not None else []
        self.failed = False
        self.recovery = None
        self.recovery_clock = recovery_clock
        self.lock = threading.Lock()

    def handle(self, uid, message):
        with self.lock:
            if self.failed or len(self.audit) >= self.max_audit:
                return dict(DENIED)
            words = message["command"] if type(message) is dict and set(message) == {"command"} else None
            action = command_action(words, fingerprint_service=self.fingerprint_service, multi_client=self.multi_client)
            if action is None:
                action = recovery_action(words, self.fingerprint_service or "service.example", self.multi_client)
            role = self.roles.get(uid) if type(uid) is int else None
            allowed = action in (ADMIN if role == "admin" else READ if role in ("auditor", "recovery") else ())
            recovery_token, recovery_scope, now = None, "unknown", None
            if action in RECOVERY:
                now = self.recovery_clock()
                pending = self.recovery
                if pending is not None and not pending.issued <= now < pending.expires:
                    self.recovery = pending = None
                if action == "recovery_request":
                    recovery_token, recovery_scope = secrets.token_hex(16), words[2]
                    allowed = role == "recovery" and pending is None
                else:
                    recovery_token = words[2]
                    matches = pending is not None and hmac.compare_digest(pending.token, recovery_token)
                    if matches:
                        recovery_scope = pending.command[0]
                    if action == "recovery_approve":
                        allowed = role == "recovery" and matches and pending.requester != uid and pending.approved_by is None
                    else:
                        allowed = (role == "recovery" and matches and pending.requester == uid and pending.approved_by is not None
                                   and pending.approved_by != uid and self.roles.get(pending.approved_by) == "recovery")
            record = {
                "uid": uid if type(uid) is int and 0 <= uid <= 4294967294 else None,
                "action": action or "invalid",
                "decision": "allowed" if allowed else "denied",
            }
            if self.multi_client:
                if action in {"status", "approve", "grant", "revoke"} and len(words) >= 2:
                    record["device"] = words[1]
                elif action == "assign_group":
                    record.update(device=words[2], group=words[3])
                elif action in {"grant_group", "revoke_group"}:
                    record["group"] = words[1]
                elif action == "recovery_request":
                    record["device"] = words[3]
                elif action in {"recovery_approve", "recovery_execute"} and matches:
                    record["device"] = pending.command[1]
            if action in RECOVERY:
                record.update(recovery_id_sha256=hashlib.sha256(recovery_token.encode("ascii")).hexdigest(), scope=recovery_scope)
            if self.journal is None:
                self.audit.append(record)
            else:
                try:
                    self.journal.begin(record)
                except (OSError, ValueError):
                    self.failed = True
                    return dict(ERROR)
            if not allowed:
                return dict(DENIED)
            try:
                if action == "recovery_request":
                    self.recovery = RecoveryIntent(recovery_token, uid, tuple(words[2:]), now, now + RECOVERY_SECONDS)
                    text = f"Recovery request {recovery_token} expires in {RECOVERY_SECONDS}s. Independent approval required."
                elif action == "recovery_approve":
                    self.recovery.approved_by = uid
                    text = "Recovery approved; request owner must execute once before expiry."
                elif action == "recovery_execute":
                    # Consume even if the ordinary authority dispatch fails.
                    command = list(self.recovery.command)
                    self.recovery = None
                    text = self.dispatch(command)
                elif action == "help" and words != ["help"]:
                    text = operator_help(words, fingerprint_service=self.fingerprint_service,
                                         multi_client=self.multi_client, recover=role == "recovery")
                    if text is None:
                        raise ValueError("help topic unavailable")
                else:
                    text = self.dispatch(words)
                    if action == "help" and role == "recovery" and isinstance(text, str):
                        service = self.fingerprint_service or "service.example"
                        label = "DEVICE" if self.multi_client else "C"
                        text += f" | recover request grant {label} {service} | recover request revoke {label} | recover approve ID | recover execute ID"
                if not isinstance(text, str) or len(text.encode("utf-8")) > 1024:
                    raise ValueError("unexpected operator response")
                result = {"status": "ok", "message": text}
            except Exception:
                result = dict(ERROR)
            if self.journal is not None:
                try:
                    self.journal.finish(result["status"])
                except (OSError, ValueError):
                    # The action may have happened. Do not report success or
                    # accept more commands until the audit is reconciled.
                    self.failed = True
                    return dict(ERROR)
            elif result["status"] == "error":
                record["decision"] = "error"
            return result


@dataclass(frozen=True)
class OperatorPolicy:
    socket_path: Path
    roles: MappingProxyType
    audit_path: Path | None = None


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
    if not isinstance(value, dict) or set(value) not in ({"socket_dir", "uids"}, {"socket_dir", "uids", "durable_audit"}) or not isinstance(value["socket_dir"], str):
        raise ValueError("invalid operator policy")
    directory = owned_directory(Path(value["socket_dir"]), 0o711)
    if directory == root or root in directory.parents or directory in root.parents:
        raise ValueError("operator socket directory must be separate from private state")
    raw = value["uids"]
    if type(raw) is not dict or not raw or len(raw) > 32:
        raise ValueError("bounded explicit UID policy required")
    roles = {}
    for uid, role in raw.items():
        if not re.fullmatch(r"0|[1-9][0-9]{0,9}", uid) or int(uid) > 4294967294 or type(role) is not str or role not in ROLES:
            raise ValueError("invalid UID role")
        roles[int(uid)] = role
    audit_path = None
    if "durable_audit" in value:
        if value["durable_audit"] is not True:
            raise ValueError("explicit durable audit opt-in required")
        audit_path = root / "operator-audit.jsonl"
        validate_audit_file(audit_path.lstat())
    if "recovery" in roles.values() and (audit_path is None or list(roles.values()).count("recovery") < 2 or "admin" not in roles.values()):
        raise ValueError("recovery requires durable audit and two independent UIDs")
    return OperatorPolicy(directory / "operator.sock", MappingProxyType(roles), audit_path)


def validate_audit_file(info):
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
            or info.st_size > MAX_AUDIT_BYTES):
        raise ValueError("private existing operator audit required")


@contextmanager
def open_operator_audit(path):
    """Linux open without creation, symlink following or concurrent writers."""
    import fcntl

    owned_directory(path.parent, 0o700)
    fd = os.open(path, os.O_RDWR | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        with os.fdopen(fd, "r+b") as file:
            fd = None
            def validate_live():
                owned_directory(path.parent, 0o700)
                info = os.fstat(file.fileno())
                validate_audit_file(info)
                current = path.lstat()
                if (info.st_dev, info.st_ino) != (current.st_dev, current.st_ino):
                    raise ValueError("operator audit file changed")
            fcntl.flock(file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            validate_live()
            yield DurableOperatorAudit(file, validate_live)
    finally:
        if fd is not None:
            os.close(fd)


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
def serve_operator(policy, dispatch, *, fingerprint_service=None, multi_client=False):
    with (open_operator_audit(policy.audit_path) if policy.audit_path is not None else nullcontext(None)) as journal:
        with _serve_operator(policy, dispatch, fingerprint_service=fingerprint_service, journal=journal, multi_client=multi_client) as access:
            yield access


@contextmanager
def _serve_operator(policy, dispatch, *, fingerprint_service=None, journal=None, multi_client=False):
    owned_directory(policy.socket_path.parent, 0o711)
    path = policy.socket_path
    if os.path.lexists(path):
        raise ValueError("operator socket already exists")
    access = OperatorAccess(policy.roles, dispatch, fingerprint_service=fingerprint_service, journal=journal, multi_client=multi_client)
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
