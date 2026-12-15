"""Single-use public lab issuer for the verified no-load transcript."""
import hashlib
import time

from tls_public_chain import verify_csr_pair

SIGNER_SHA="6345bc30775f48881465e32c99fb0a5cbd9649d393457e4c0329c6854aff0db1"
ROLES=("source","destination")


def issuer(raw, *, utc_earliest, utc_latest, deadline_ns, clock=time.monotonic_ns):
    if type(raw) is not bytes or not 0<len(raw)<=8192 or hashlib.sha256(raw).hexdigest()!=SIGNER_SHA:
        raise ValueError("pinned lab issuer")
    signer={"UNIT":ROLES,"__name__":"pinned_no_load_issuer"}
    exec(compile(raw,"<pinned-no-load-issuer>","exec"),signer)
    used=False

    def issue(requests):
        nonlocal used
        if used:
            raise ValueError("issuer already used")
        used=True
        if clock()>=deadline_ns:
            raise TimeoutError("original issuer cutoff")
        if (type(requests) is not dict or set(requests)!=set(ROLES)
                or any(type(x) is not bytes or not 0<len(x)<=1100 for x in requests.values())):
            raise ValueError("exact pair of role CSRs")
        files=signer["sign_public"](requests)
        verify_csr_pair(requests,files,utc_earliest=utc_earliest,utc_latest=utc_latest)
        if (clock()>=deadline_ns):
            raise TimeoutError("original issuer cutoff")
        return files

    return issue
