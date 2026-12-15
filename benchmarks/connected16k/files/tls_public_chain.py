"""Verify the exact ephemeral lab certificate profile; no runtime or trust-store effects."""
if __name__ == '__main__':
    raise SystemExit('NATIVE_DISABLED: public verification component')

import hashlib
from datetime import timezone

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID

ROLES = {'source', 'destination'}


def verify_pair(ca_der, leaves, *, utc_earliest, utc_latest):
    if (type(leaves) is not dict or set(leaves) != ROLES
            or not utc_earliest.tzinfo or not utc_latest.tzinfo
            or utc_earliest.utcoffset() != timezone.utc.utcoffset(None)
            or utc_latest.utcoffset() != timezone.utc.utcoffset(None)
            or utc_earliest >= utc_latest):
        raise ValueError('exact pair and valid UTC interval required')

    def parse(raw):
        if type(raw) is not bytes or not 0 < len(raw) <= 16384:
            raise ValueError('certificate extent')
        cert = x509.load_der_x509_certificate(raw)
        if not cert.not_valid_before_utc <= utc_earliest < utc_latest <= cert.not_valid_after_utc:
            raise ValueError('certificate does not cover required UTC interval')
        key = cert.public_key()
        if (not isinstance(key, ec.EllipticCurvePublicKey)
                or not isinstance(key.curve, ec.SECP256R1)
                or cert.signature_hash_algorithm.name != 'sha256'):
            raise ValueError('ephemeral certificate algorithm')
        return cert

    try:
        ca = parse(ca_der)
        bc = ca.extensions.get_extension_for_class(x509.BasicConstraints)
        if len(ca.extensions) != 1 or not bc.critical or not bc.value.ca or bc.value.path_length != 0:
            raise ValueError('ephemeral CA constraints')
        ca.verify_directly_issued_by(ca)
        digests = {'ca.der': hashlib.sha256(ca_der).hexdigest()}
        for role in sorted(ROLES):
            cert = parse(leaves[role])
            cert.verify_directly_issued_by(ca)
            dns = x509.DNSName(role+'.edge')
            san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
            if (cert.subject != x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, dns.value)])
                    or len(cert.extensions) != 2 or list(san) != [dns]
                    or set(eku) != {ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH}
                    or len(eku) != 2):
                raise ValueError('ephemeral certificate identity or purpose')
            digests[role+'.der'] = hashlib.sha256(leaves[role]).hexdigest()
    except (InvalidSignature, UnsupportedAlgorithm, x509.ExtensionNotFound) as exc:
        raise ValueError('invalid ephemeral certificate chain') from exc
    return {'digests': digests, 'native_admission': False}


def verify_csr_pair(requests, signed, *, utc_earliest, utc_latest):
    """Bind the signed role leaves to the exact public requests seen by the signer."""
    if set(requests) != ROLES:
        raise ValueError('exact CSR pair')
    if set(signed) != {'ca.der', 'source.der', 'destination.der'}:
        raise ValueError('certificate inventory')
    leaves = {role: signed[role+'.der'] for role in ROLES}
    result = verify_pair(signed['ca.der'], leaves, utc_earliest=utc_earliest,
                         utc_latest=utc_latest)
    for role in ROLES:
        raw = requests[role]
        if type(raw) is not bytes or not 0 < len(raw) <= 16384:
            raise ValueError('CSR extent')
        csr = x509.load_der_x509_csr(raw)
        dns = x509.DNSName(role+'.edge')
        key = csr.public_key()
        if (not isinstance(key, ec.EllipticCurvePublicKey) or
                not isinstance(key.curve, ec.SECP256R1) or
                csr.signature_hash_algorithm.name != 'sha256' or
                not csr.is_signature_valid or
                csr.subject != x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, dns.value)])):
            raise ValueError('CSR identity')
        if (len(csr.extensions) != 1 or
                not isinstance(csr.extensions[0].value, x509.SubjectAlternativeName) or
                list(csr.extensions[0].value) != [dns]):
            raise ValueError('CSR identity')
        leaf_key = x509.load_der_x509_certificate(leaves[role]).public_key()
        if leaf_key.public_numbers() != key.public_numbers():
            raise ValueError('CSR key mismatch')
    return result
