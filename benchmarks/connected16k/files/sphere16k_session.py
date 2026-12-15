"""One ephemeral administrative identity for the fixed two-guest run."""
from contextvars import ContextVar
from hashlib import sha256
import os
import threading

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import launch_sphere16k_75 as launch
from finite16k_traffic import ACTION_DOMAIN, _action_statement, release_blockers

CURRENT=ContextVar("sphere16k_authority",default=None)
DEPLOY_DOMAIN=b"NBSR/SPHERE/16k/experimental-xdc/deployment/v1\0"


class AdministrativeKey:
    def __init__(self):
        self._pid=os.getpid()
        self._lock=threading.Lock()
        self._key=None
        self._token=None
        self._started=False
        self._deployment=None
        self._native=None
        self._veto=None
        self._confirmed=False
        self._observed=False

    def __enter__(self):
        with self._lock:
            if self._started or self._pid!=os.getpid() or CURRENT.get() is not None:
                raise RuntimeError("administrative scope already used")
            self._started=True
            self._key=Ed25519PrivateKey.generate()
            self.public=self._key.public_key().public_bytes_raw().hex()
            self._token=CURRENT.set(self)
            return self

    def __exit__(self,*exc):
        with self._lock:
            self._key=None
            self._veto=None
            CURRENT.reset(self._token)
            self._token=None

    def _active(self):
        if os.getpid()!=self._pid or CURRENT.get() is not self or self._key is None:
            raise RuntimeError("inactive signing session")

    def native_package(self):
        from sphere16k_native import NativePackage,build,statement,DOMAIN
        with self._lock:
            self._active()
            if self._deployment is not None:
                raise RuntimeError("deployment already signed")
            try:
                from sphere16k_relay import PairedVeto
                self._veto=PairedVeto()
                _,templates,inventory,_=build(self._veto.public)
                public=bytes.fromhex(self.public)
                payload=statement(templates,public,inventory)
                self._deployment=launch.pin(payload)
                signature=self._key.sign(DOMAIN+launch.encode(payload)).hex()
                self._native=NativePackage(public,dict(statement=payload,signature=signature),self._veto.public)
                return self._native
            except BaseException:
                self._key=None
                raise

    def take_veto(self,package):
        with self._lock:
            if (package is not current_native() or self._veto is None or
                    self._veto.public!=package.veto_public or self._key is not None):
                raise ValueError("unbound or consumed veto signer")
            signer,self._veto=self._veto,None
            return signer

    def deployment(self,archive_digest):
        from build_sphere16k_exchange import ARCHIVE_SHA,check
        with self._lock:
            self._active()
            if self._deployment is not None:
                raise RuntimeError("deployment already signed")
            if archive_digest!=ARCHIVE_SHA or sha256(check()).hexdigest()!=archive_digest:
                raise ValueError("wrong archive")
            _,_,admin,roles=launch._administrative_inputs(experimental=True)
            if admin["run"]!=launch.RUN or admin["site_public"]!=self.public:
                raise ValueError("unbound signing session")
            statement=dict(run=launch.RUN,purpose="VERIFY_DEPLOYMENT_ONLY",archive=archive_digest,
                           admin=launch.XDC_ADMIN_SHA,service=launch.SERVICE_SHA,
                           roles={r:launch.pin(roles[r]) for r in launch.ROLES},
                           clock_policy=launch.observed_policy(),native_admission=False)
            raw=launch.encode(statement)
            self._deployment=sha256(raw).hexdigest()
            return dict(statement=statement,signature=self._key.sign(DEPLOY_DOMAIN+raw).hex())

    def confirm(self,rows):
        """Consume only fresh results from both authenticated probes in this context."""
        with self._lock:
            self._active()
            if self._observed or self._deployment is None:
                raise RuntimeError("unavailable deployment")
            self._observed=True
            try:
                if set(rows)!=set(launch.ROLES):
                    raise ValueError("incomplete guest pair")
                for role,report in rows.items():
                    check=report["check"]
                    if (report["statement"]!=self._deployment
                            or report["public_sha256"]!=sha256(bytes.fromhex(self.public)).hexdigest()
                            or report["temporary_file_closed"] is not True
                            or check["role"]!=role or check["run"]!=launch.RUN
                            or check["inventory_verified"] is not True or check["traffic_started"] is not False
                            or type(check["blockers"]) is not list):
                        raise ValueError("wrong guest response")
                if self._native is not None:
                    self._native.check()
                    for r in launch.ROLES:
                        if (rows[r]["archive"]!=sha256(self._native.raw).hexdigest()
                                or (rows[r]["host"],rows[r]["boot"])!=launch.TARGETS[r]):
                            raise ValueError("different installed release")
                self._confirmed=self._native is not None and all(not row["check"]["blockers"] and
                                    row["check"]["signing_key_configured"] is True for row in rows.values())
                return self._confirmed
            finally:
                if not self._confirmed:
                    self._key=None

    def authorize(self,issuer,pair,stage_bytes):
        """Sign only the two-role message independently reconstructed from the approved package."""
        with self._lock:
            self._active()
            key,self._key=self._key,None
        try:
            release=launch._administrative_inputs(experimental=True)
            if release_blockers(*release,experimental=True) or not self._confirmed:
                raise ValueError("no approved traffic release")
            if (release[2]["site_public"]!=self.public or pair["run"]!=launch.RUN
                    or issuer._pair!=launch.pin(pair) or set(stage_bytes)!=set(launch.ROLES)):
                raise ValueError("administrative pair mismatch")
            stages={r:sha256(stage_bytes[r]).hexdigest() for r in launch.ROLES}
            expected=_action_statement(pair,release[3],stages,issuer.public,
                                       issuer.readback_public.hex(),release[2])
            message=ACTION_DOMAIN+launch.encode(expected)
            def sign(raw):
                nonlocal key
                owned,key=key,None
                if owned is None or raw!=message or CURRENT.get() is not self or os.getpid()!=self._pid:
                    raise ValueError("different or repeated site request")
                return owned.sign(raw)
            return issuer.authorize(pair,stage_bytes,sign)
        except BaseException:
            issuer.close()
            issuer._session._abort()
            raise
        finally:
            key=None


def bind_session(admin):
    owner=CURRENT.get()
    if owner is None:
        return admin
    if (owner._pid!=os.getpid() or owner._token is None or admin["run"]!=launch.RUN
            or ("site_public" in admin and admin["site_public"]!=owner.public)):
        raise ValueError("different administrative authority")
    return dict(admin,site_public=owner.public)


def current_native():
    owner=CURRENT.get()
    if owner is None or owner._native is None or not owner._confirmed:
        return None
    if (owner._pid!=os.getpid() or owner._token is None or owner._native.public.hex()!=owner.public
            or owner._native.release[2]["release_sha256"]!=owner._deployment):
        raise RuntimeError("different native release context")
    return owner._native
