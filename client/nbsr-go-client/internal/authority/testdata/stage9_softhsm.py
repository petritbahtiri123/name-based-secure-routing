"""Disposable Linux VM only. One PKCS#11 operation per helper process."""
import ctypes as c
import hashlib
import json
import os
from pathlib import Path
import secrets
import sys

MODULE = Path("/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so")
PINNED = "b4e608e4ff3158212e9446a2ee5b82c22d5faf15d4dcb8609635888837944ba6"
ROOT = Path("/run/nbsr-stage9")
U = c.c_ulong
P = c.c_void_p
ref = c.byref
EDWARDS, EDDSA = 0x1055, 0x1057
OID = bytes.fromhex("06032b6570")


class Arg(c.Structure):
    _fields_ = [("kind", U), ("ptr", P), ("size", U)]


def require(ok, label):
    if not ok:
        raise RuntimeError(label)


def call(name, *args, expected=0):
    status = getattr(lib, "C_" + name)(*args)
    require(status == expected, f"{name}-{status:x}")


def template(attrs):
    values = []
    for kind, value in attrs.items():
        if isinstance(value, bytes):
            value = (c.c_ubyte * len(value)).from_buffer_copy(value)
        elif isinstance(value, bool):
            value = c.c_ubyte(value)
        else:
            value = U(value)
        values.append(Arg(kind, c.cast(c.pointer(value), P), c.sizeof(value)))
    return (Arg * len(values))(*values)


def get(session, handle, kind):
    data = c.create_string_buffer(256)
    attr = Arg(kind, c.addressof(data), len(data))
    call("GetAttributeValue", session, handle, ref(attr), 1)
    require(attr.size <= len(data), "attribute")
    return data.raw[:attr.size]


def find(session, cls, kid):
    attrs = template({0: cls, 0x102: kid})
    handles, n = (U * 2)(), U()
    call("FindObjectsInit", session, attrs, len(attrs))
    try:
        found = []
        while len(found) < 2:
            call("FindObjects", session, handles, 2, ref(n))
            if not n.value:
                break
            found.extend(handles[:n.value])
        require(len(found) == 1, "missing" if not found else "ambiguous")
        return U(found[0])
    finally:
        call("FindObjectsFinal", session)


def generate(session, kid):
    common = {1: True, 0x102: kid}
    pub = template({**common, 0x180: OID, 0x10a: True, 0x106: False, 0x10c: False})
    priv = template({**common, 2: True, 0x103: True, 0x108: True, 0x162: False,
                     0x105: False, 0x107: False, 0x109: False, 0x10c: False})
    call("GenerateKeyPair", session, ref(Arg(EDWARDS, None, 0)), pub, len(pub),
         priv, len(priv), ref(U()), ref(U()))


def operate(session, op, kid, data, thumb):
    if op == "generate":
        generate(session, kid)
    if op == "duplicate":
        generate(session, kid)
        return {}
    pub, priv = find(session, 2, kid), find(session, 3, kid)
    for handle in (pub, priv):
        require(get(session, handle, 0x100) == bytes(U(0x40)), "key-type")
        params = get(session, handle, 0x180)
        # Noble SoftHSM returns the requested OID on the public object and
        # DER PrintableString on the private object. Pin the observed pair.
        require(params == (OID if handle is pub else b"\x13\x0cedwards25519"), "curve")
        for attr in (1, 0x163):
            require(get(session, handle, attr) == b"\1", "persistent-local")
    for attr in (2, 0x103, 0x108, 0x164, 0x165):
        require(get(session, priv, attr) == b"\1", f"required-{attr:x}")
    for attr in (0x105, 0x107, 0x109, 0x10c, 0x162):
        require(get(session, priv, attr) == b"\0", f"forbidden-{attr:x}")
    # A length query only. CKR_ATTRIBUTE_SENSITIVE must be explicit.
    call("GetAttributeValue", session, priv, ref(Arg(0x11, None, 0)), 1, expected=0x11)
    require(get(session, pub, 0x106) == b"\0", "wrap")
    point = get(session, pub, 0x181)
    require(len(point) == 34 and point[:2] == b"\x04\x20", "point")
    out = {"public": point[2:].hex()}
    if op == "sign":
        require(hashlib.sha256(point[2:]).hexdigest() == thumb, "substituted-key")
        require(0 < len(data) <= 65536, "size")
        sig, length = c.create_string_buffer(64), U(64)
        call("SignInit", session, ref(Arg(EDDSA, None, 0)), priv)
        call("Sign", session, data, len(data), sig, ref(length))
        require(length.value == 64, "signature")
        out["signature"] = sig.raw.hex()
    return out


def run(request):
    pin = bytes.fromhex(request["pin"])
    provision = request["op"] == "init"
    count = U()
    call("GetSlotList", 1, None, ref(count))
    require(0 < count.value <= 8, "slots")
    slots = (U * count.value)()
    call("GetSlotList", 1, slots, ref(count))
    active = []
    for slot in slots:
        info = c.create_string_buffer(512)
        call("GetTokenInfo", U(slot), info)
        if U.from_buffer(info, 96).value & 0x400:
            active.append(slot)
    require(not active and len(slots) == 1 if provision else len(active) == 1, "token-count")
    slot = U(slots[0] if provision else active[0])
    n = U()
    call("GetMechanismList", slot, None, ref(n))
    require(0 < n.value < 1024, "mechanisms")
    mechanisms = (U * n.value)()
    call("GetMechanismList", slot, mechanisms, ref(n))
    require(EDWARDS in mechanisms and EDDSA in mechanisms, "eddsa-unsupported")
    if provision:
        so = secrets.token_hex(16).encode()
        call("InitToken", slot, so, len(so), b"NBSR-S9".ljust(32))
    info = c.create_string_buffer(512)
    call("GetTokenInfo", slot, info)
    serial = info.raw[80:96].hex()
    if not provision:
        require(serial == request["serial"], "token")
    session = U()
    call("OpenSession", slot, 6, None, None, ref(session))
    try:
        secret = so if provision else pin
        call("Login", session, int(not provision), secret, len(secret))
        try:
            if provision:
                call("InitPIN", session, pin, len(pin))
                result = {}
            else:
                result = operate(session, request["op"], bytes.fromhex(request["id"]),
                                 bytes.fromhex(request.get("data", "")), request.get("thumb"))
        finally:
            call("Logout", session)
    finally:
        call("CloseSession", session)
    return dict(result, serial=serial, module=PINNED, uid=os.geteuid())


if __name__ == "__main__":
    try:
        require(sys.platform == "linux" and c.sizeof(U) == 8 and os.geteuid() == 65534, "principal")
        require(Path(os.environ["SOFTHSM2_CONF"]) == ROOT / "softhsm.conf" and
                (ROOT / "softhsm.conf").read_text() == "directories.tokendir = /run/nbsr-stage9/tokens\n", "scope")
        require(hashlib.sha256(MODULE.read_bytes()).hexdigest() == PINNED, "module")
        lib = c.CDLL(str(MODULE))
        call("Initialize", None)
        try:
            output = run(json.loads(sys.stdin.buffer.read(140000)))
        finally:
            call("Finalize", None)
        print(json.dumps(output))
    except RuntimeError as exc:
        print(json.dumps({"error": str(exc)}))
        sys.exit(1)
