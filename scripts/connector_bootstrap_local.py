"""R1.3 local import sequencing under explicitly supplied test commissioning.

Not a commissioning channel, full package/governance verifier or runtime permit.
The semantic verifier must reject incomplete authority, policy and role evidence.
Expected identities/digests are independent inputs, never learned from the package.
"""
from dataclasses import dataclass
from hashlib import sha256
from urllib.parse import urlsplit

from nbsr.protocol.cose import verify_sign1
from nbsr.protocol.registry import ErrorCode
from scripts.connector_anchor_local import binary, dec, enc, exact, need, uint, utc
from scripts.connector_currentness_pair import _scope, _refs, digest
from scripts.inclusion_persistence import PRIMARY, WATERMARK, StorageUnavailable
from scripts.local_history_sqlite import LocalHistoryStorage

FORMAT = "NBSR-Connector-Bootstrap-Local1"


@dataclass(frozen=True)
class SuppliedBootstrapApproval:
    package_digest: bytes
    approval_digest: bytes
    cid: bytes
    namespace: bytes
    scope_bytes: bytes
    references: tuple

    def __post_init__(self):
        need(all(binary(v) for v in (self.package_digest, self.approval_digest,
                                    self.cid, self.namespace)))
        need(type(self.scope_bytes) is bytes and enc(dec(self.scope_bytes)) == self.scope_bytes)
        need(type(self.references) is tuple and len(self.references) == 3)
        need(all(type(row) is tuple and len(row) == 3 for row in self.references))
        need(tuple(row[0] for row in self.references) ==
             ("registration_authority_ref", "registration_policy_ref", "trust_ref"))
        for name, logical, content_digest in self.references:
            need(type(logical) is str and 0 < len(logical.encode()) <= 256 and binary(content_digest))
        need(len({row[1] for row in self.references}) == 3)


def _package_bindings(value):
    """R1 structural joins; independent evidence authentication remains mandatory."""
    scope = value[5]
    _scope(scope)
    scope_digest = digest(scope)
    roles = value[10]
    need(type(roles) is list and 0 < len(roles) <= 64)
    encoded_roles = []
    by_digest = {}
    for row in roles:
        need(type(row) is list and len(row) == 9)
        need(type(row[0]) is str and 0 < len(row[0].encode()) <= 64)
        need(type(row[1]) is bytes and 1 <= len(row[1]) <= 64)
        need(all(binary(row[k]) for k in (2, 3, 4, 5)))
        need(row[5] == scope_digest and utc(row[6]) and utc(row[7]) and row[6] < row[7])
        _refs([row[8]])
        encoded_roles.append(enc(row))
        by_digest[digest(row)] = row
    need(encoded_roles == sorted(set(encoded_roles)))
    sources = value[7]
    need(type(sources) is list and 0 < len(sources) <= 16)
    domains = []
    for source in sources:
        need(type(source) is list and len(source) == 9)
        need(all(binary(source[k]) for k in (0, 1, 3, 4, 5, 6, 8)))
        need(uint(source[2]) and source[2] > 0 and uint(source[7]) and source[4] == scope_digest)
        need(source[5] in by_digest and source[6] in by_digest)
        cut, acceptance = by_digest[source[5]], by_digest[source[6]]
        need(cut[0] == 'source-cut' and acceptance[0] == 'source-acceptance' and cut[2] != acceptance[2])
        domains.append(source[0])
    need(domains == sorted(set(domains)))
    need([(row[0], row[1]) for row in value[11][0]] == [(row[0], row[2]) for row in sources])
    artifacts = value[8]
    need(type(artifacts) is list and 0 < len(artifacts) <= 64)
    artifact_refs = []
    for artifact in artifacts:
        exact(artifact, 2)
        need(type(artifact[1]) is bytes and len(artifact[1]) > 0)
        artifact_refs.append(artifact[0])
    _refs(artifact_refs)  # Profile-specific signed payload hashes are checked by governance.
    grant = value[9]
    exact(grant, 10)
    need(grant[0] == 'NBSR-Connector-Publisher-Grant-draft1' and type(grant[1]) is int and grant[1] == 1)
    need(type(grant[2]) is bytes and 1 <= len(grant[2]) <= 64 and binary(grant[3]))
    need(grant[4] == scope and grant[5] == domains)
    need(utc(grant[6]) and utc(grant[7]) and 0 < grant[7]-grant[6] <= 86400)
    need(uint(grant[8]) and grant[8] > 0 and type(grant[9]) is bytes and 1 <= len(grant[9]) <= 64)
    publisher = [r for r in roles if r[0] == 'publisher' and r[1] == grant[2] and r[2] == grant[3]]
    status = [r for r in roles if r[0] == 'status' and r[1] == grant[9]]
    need(len(publisher) == len(status) == 1 and publisher[0][2] != status[0][2])
    need(all(r[6] <= grant[6] and grant[7] <= r[7] for r in (publisher[0], status[0])))
    need(any(r[0] == 'recovery-anchor' for r in roles))
    clock = value[13]
    exact(clock, 9)
    need(clock[0] == 'NBSR-Connector-Clock-Policy-review1')
    for k, expected in ((1, 1), (2, 2000000), (3, 1000000), (4, 250000)):
        need(type(clock[k]) is int and clock[k] == expected)
    need(type(clock[5]) is int and 0 < clock[5] < 1000000000)
    need(type(clock[6]) is list and len(clock[6]) > 0 and all(binary(x) for x in clock[6]))
    need(clock[6] == sorted(set(clock[6])) and binary(clock[7]) and binary(clock[8]))
    need(clock[7] in by_digest and by_digest[clock[7]][0] == 'initial-time')
    bindings = value[14]
    need(type(bindings) is list and len(bindings) == 3)
    names = []
    for binding in bindings:
        need(type(binding) is list and len(binding) == 4)
        role, origin, path, identity = binding
        need(type(role) is str and type(origin) is str and type(path) is str and binary(identity))
        need(origin.isascii() and not any(c.isspace() or ord(c) < 32 for c in origin) and '\\' not in origin)
        parsed = urlsplit(origin)
        need(parsed.scheme == 'https' and parsed.hostname is not None and parsed.username is None and parsed.password is None)
        need(origin == 'https://' + parsed.netloc and parsed.port != 0)
        need(path.startswith('/') and not path.startswith('//') and path.isascii())
        need(not any(c.isspace() or ord(c) < 32 for c in path) and not any(c in path for c in ('?', '#', '\\')))
        names.append(role)
    need(sorted(names) == ['distribution', 'recovery', 'status'])


class BootstrapImport:
    """First provisioning only; successor/recovery never inferred from empty files."""

    def __init__(self, storage, approval, verify_governance):
        need(isinstance(storage, LocalHistoryStorage) and storage.journal_mode == "wal")
        need(type(approval) is SuppliedBootstrapApproval and callable(verify_governance))
        self.storage, self.approval, self._verify = storage, approval, verify_governance

    def _package(self, raw):
        a = self.approval
        need(type(raw) is bytes and len(raw) <= 65536 and sha256(raw).digest() == a.package_digest)
        value = dec(raw)
        exact(value, 17)
        need(enc(value) == raw)
        need(value[0] == "NBSR-Connector-Bootstrap-review1" and type(value[1]) is int and value[1] == 1)
        need(value[2] == a.cid and type(value[3]) is int and value[3] == 1 and value[4] is None)
        need(enc(value[5]) == a.scope_bytes and value[12] == a.namespace and value[15] == a.approval_digest)
        need(value[16] == "connector-currentness-wrapper-review1")
        need(value[6] == {name: [logical, digest] for name, logical, digest in a.references})
        seed = value[11]
        exact(seed, 4)
        status = seed[3]
        need(type(status) is list and len(status) == 4 and binary(status[0]))
        need(uint(status[1]) and status[1] > 0 and type(status[2]) is int and status[2] == 1 and utc(status[3]))
        need(type(seed[0]) is list and len(seed[0]) <= 16)
        domains = []
        for floor in seed[0]:
            need(type(floor) is list and len(floor) == 4 and binary(floor[0]) and binary(floor[3]))
            need(uint(floor[1]) and floor[1] > 0 and uint(floor[2]))
            need(floor[0] != status[0])
            domains.append(floor[0])
        need(domains == sorted(set(domains)))
        for refs in (seed[1], seed[2]):
            need(type(refs) is list and len(refs) <= 64)
            for ref in refs:
                need(type(ref) is list and len(ref) == 3 and type(ref[0]) is str and
                     0 < len(ref[0].encode()) <= 64 and uint(ref[1]) and binary(ref[2]))
            encoded = [enc(ref) for ref in refs]
            need(encoded == sorted(set(encoded)))
        _package_bindings(value)
        # Exact independent fixture pins do not replace the governing verifiers.
        need(self._verify(raw) is None)
        context = sha256(enc(["NBSR-Connector-Provisioning-Context-draft1", 1, raw])).digest()
        genesis = sha256(enc(["NBSR-Connector-Anchor-Genesis-review1", 1, context, value[11]])).digest()
        return context, genesis

    def _load(self):
        raw = self.storage.read(PRIMARY)
        if raw is None:
            raise StorageUnavailable("missing bootstrap record requires explicit recovery")
        record = dec(raw)
        exact(record, 6)
        need(record[0] == FORMAT and record[1] in ("VALIDATED_PENDING", "COMMITTED_BLOCKED"))
        context, genesis = self._package(record[2])
        need(record[3] == context and record[4] == genesis and record[5] == self.approval.package_digest)
        return record

    def prepare_first(self, raw, *, prove_pristine):
        """Caller supplies independently retained fixture namespace proof, not a bool."""
        context, genesis = self._package(raw)
        need(callable(prove_pristine))
        with self.storage.exclusive():
            if self.storage.read(PRIMARY) is not None or self.storage.read(WATERMARK) is not None:
                raise StorageUnavailable("existing or uncertain bootstrap state")
            # The supplied proof must consume its namespace reservation durably.
            # Even the same package cannot reinitialize a lost local store.
            need(prove_pristine(self.approval.namespace, self.approval.package_digest) is None)
            self.storage.replace(PRIMARY, enc({0: FORMAT, 1: "VALIDATED_PENDING", 2: raw,
                                              3: context, 4: genesis, 5: self.approval.package_digest}))
        return "VALIDATED_PENDING"

    def commit(self, persist_context_and_anchor):
        need(callable(persist_context_and_anchor))
        with self.storage.exclusive():
            record = self._load()
            references = enc({name: [logical, digest] for name, logical, digest in self.approval.references})
            if record[1] == "COMMITTED_BLOCKED":
                need(self.storage.read(WATERMARK) == references)
                return "COMMITTED_BLOCKED"
            need(self.storage.read(WATERMARK) is None)
            # External persistence must confirm exact durable context/genesis;
            # a crash before the local transaction commits leaves PENDING.
            need(persist_context_and_anchor(record[2], record[3], record[4]) is None)
            record[1] = "COMMITTED_BLOCKED"
            self.storage.replace(PRIMARY, enc(record))
            self.storage.replace(WATERMARK, references)
        return "COMMITTED_BLOCKED"

    def inspect(self):
        with self.storage.exclusive():
            record = self._load()
            refs = self.storage.read(WATERMARK)
            expected = enc({name: [logical, digest] for name, logical, digest in self.approval.references})
            need(refs == (expected if record[1] == "COMMITTED_BLOCKED" else None))
            return record[1]


TEST_COMMISSIONING_PROFILE = "connector-commissioning-local-test-v1"
TEST_COMMISSIONING_PROFILE_V2 = "connector-commissioning-local-test-v2"


def verify_test_commissioning(package, approval_record, approval_signature, delivery_signature,
                              commissioner_key, references, evidence, *, profile, source_allowlists=None):
    """Authenticated closed test commissioning; never a deployment trust source.

    The independent key is supplied by the test operator, not imported. Evidence
    uses closed, context-independent local fixture leaves; no network resolution,
    recursive fetch, deployment qualification or production profile fallback.
    """
    need(profile in (TEST_COMMISSIONING_PROFILE, TEST_COMMISSIONING_PROFILE_V2))
    need((source_allowlists is None) == (profile == TEST_COMMISSIONING_PROFILE))
    body = dec(package)
    exact(body, 17)
    need(enc(body) == package)
    _package_bindings(body)
    need(type(approval_record) is bytes and sha256(approval_record).digest() == body[15])
    expected = enc(["LOCAL-TEST-COMMISSIONING-APPROVAL", {k:v for k,v in body.items() if k != 15}])
    need(approval_record == expected)
    signed = verify_sign1(approval_signature, {b"commissioner":commissioner_key}, ErrorCode.NBSR_E_RECORD_UNTRUSTED)
    need(signed.payload == approval_record)
    delivered = verify_sign1(delivery_signature, {b"commissioner":commissioner_key}, ErrorCode.NBSR_E_RECORD_UNTRUSTED)
    need(delivered.payload == enc(["LOCAL-TEST-PACKAGE-DELIVERY",sha256(package).digest(),body[15]]))
    need(type(references) is dict and set(references) == set(body[6]))
    for name, (_, content_digest) in body[6].items():
        content = references[name]
        need(type(content) is bytes and sha256(content).digest() == content_digest)
        need(content == enc(["LOCAL-TEST-REFERENCE",name,body[2],body[5]]))
    need(type(evidence) is dict and len(evidence) <= 128)
    used = set()
    def leaf(ref, value):
        need(binary(ref) and ref in evidence)
        raw = evidence[ref]
        need(type(raw) is bytes and sha256(raw).digest() == ref and raw == enc(value))
        used.add(ref)
    if profile == TEST_COMMISSIONING_PROFILE_V2:
        need(type(source_allowlists) is dict and set(source_allowlists) == {source[0] for source in body[7]})
    for source in body[7]:
        contract = ["LOCAL-TEST-SOURCE-CONTRACT",body[2],source[0],source[1],source[2],source[4]]
        if profile == TEST_COMMISSIONING_PROFILE_V2:
            allowed = source_allowlists[source[0]]
            need(type(allowed) is list and 1 <= len(allowed) <= 64)
            need(all(type(row) is list and len(row)==2 and type(row[0]) is str and 1 <= len(row[0].encode()) <= 64 and type(row[1]) is int and 0 <= row[1] < 2**64 for row in allowed))
            need([enc(row) for row in allowed] == sorted(set(enc(row) for row in allowed)))
            contract = ["LOCAL-TEST-SOURCE-CONTRACT-V2",*contract[1:],allowed]
        leaf(source[3],contract)
    for role in body[10]:
        ref = role[8]
        need(ref[:2] == ["local-commissioning-fixture",1])
        assignments = [source[:5] for source in body[7] if digest(role) in (source[5],source[6])]
        leaf(ref[2], ["LOCAL-TEST-ROLE-ELIGIBILITY",body[2],role[:8],assignments])
    clock = body[13]
    for identity in clock[6]:
        leaf(identity, ["LOCAL-TEST-TIME-SOURCE",body[2],"simulated-clock"])
    leaf(clock[8], ["LOCAL-TEST-OSCILLATOR",body[2],clock[5],clock[6]])
    need(set(evidence) == used)
