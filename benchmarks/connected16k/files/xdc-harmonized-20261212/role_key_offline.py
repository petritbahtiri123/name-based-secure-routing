"""Offline candidate: publish only the matching role key in the owned runtime dir."""
import os
import stat

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec


def publish_role_key(role, directory_fd, directory_id, key, certificate_der):
    if role not in ("source", "destination"):
        raise ValueError("unknown TLS role")
    d = os.fstat(directory_fd)
    if ((d.st_dev, d.st_ino) != directory_id or not stat.S_ISDIR(d.st_mode)
            or (d.st_uid, d.st_gid, stat.S_IMODE(d.st_mode)) != (60002, 60002, 0o700)):
        raise ValueError("original private runtime directory required")
    if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ValueError("expected ephemeral P-256 role key")
    if type(certificate_der) is not bytes or not 0 < len(certificate_der) <= 1100:
        raise ValueError("certificate extent")
    certificate = x509.load_der_x509_certificate(certificate_der)
    endpoint = x509.DNSName(role + ".edge")
    if (list(certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value) != [endpoint]
            or certificate.public_key() != key.public_key()):
        raise ValueError("certificate does not match the role key")
    raw = key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(role + "-key.der", flags, 0o600, dir_fd=directory_fd)
    with os.fdopen(fd, "wb") as file:
        # The holder owns cleanup even if this write fails.
        if file.write(raw) != len(raw):
            raise OSError("short role key write")
        file.flush()
        st = os.fstat(file.fileno())
        if (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode), st.st_nlink, st.st_size) != (
                60002, 60002, 0o600, 1, len(raw)):
            raise ValueError("role key file metadata")

def verify_published_role_key(role, directory_fd, directory_id, key):
    """Check the endpoint key locally without returning key bytes or a fingerprint."""
    if role not in ("source", "destination"):
        raise ValueError("unknown TLS role")
    d = os.fstat(directory_fd)
    if ((d.st_dev, d.st_ino) != directory_id or not stat.S_ISDIR(d.st_mode)
            or (d.st_uid, d.st_gid, stat.S_IMODE(d.st_mode)) != (60002, 60002, 0o700)):
        raise ValueError("original private runtime directory required")
    if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ValueError("expected ephemeral P-256 role key")
    from hmac import compare_digest
    expected = key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                 serialization.NoEncryption())
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    fd = os.open(role + "-key.der", flags, dir_fd=directory_fd)
    with os.fdopen(fd, "rb") as f:
        a = os.fstat(f.fileno())
        if (not stat.S_ISREG(a.st_mode) or
                (a.st_uid, a.st_gid, stat.S_IMODE(a.st_mode), a.st_nlink, a.st_size)
                != (60002, 60002, 0o600, 1, len(expected))):
            raise ValueError("private key file metadata")
        observed = f.read(len(expected) + 1)
        b = os.fstat(f.fileno())
        if ((a.st_dev, a.st_ino, a.st_size, a.st_mtime_ns, a.st_ctime_ns)
                != (b.st_dev, b.st_ino, b.st_size, b.st_mtime_ns, b.st_ctime_ns)
                or not compare_digest(observed, expected)):
            raise ValueError("not the original role key")
