"""Local R1.4 journal sequencing, not a runtime authority or permit.

The mandatory supplied semantic verifier must authenticate snapshot dependencies,
non-regression and deferred effects. Tests inject explicit fixture checks. This
module supplies durable sequencing only; it cannot authenticate those inputs.
"""
import hashlib
from scripts.connector_anchor_local import (
    AnchorBinding, AnchorReceiptAttempt, binary, dec, enc, exact, need, uint, utc,
)
from scripts.inclusion_persistence import PRIMARY, WATERMARK, StorageUnavailable
from scripts.local_history_sqlite import LocalHistoryStorage

from scripts.connector_status_history import (
    RetainedStatus, StatusConflict, SuppliedStatusTrust, commitment, verify_history,
    PublisherNegativeObservation, retained_effects,
)

FORMAT = "NBSR-Connector-Publication-Journal-local1"
STATUS_FORMAT = "NBSR-Connector-Status-Journal-local1"


def digest(raw):
    return hashlib.sha256(raw).digest()


class PublicationJournal:
    def __init__(self, storage, binding, revalidate_snapshot):
        need(isinstance(storage, LocalHistoryStorage) and storage.journal_mode == "wal")
        need(type(binding) is AnchorBinding and callable(revalidate_snapshot))
        self.storage, self.binding, self._verify = storage, binding, revalidate_snapshot
        self._status_failed = False
        self._status_clock_floor = None

    def _snapshot(self, raw):
        need(type(raw) is bytes)
        value = dec(raw)
        exact(value, 12)
        need(value[0] == "NBSR-Connector-Safety-Snapshot-review1" and type(value[1]) is int and value[1] == 1)
        need(value[2] == self.binding.context and value[3] == self.binding.namespace)
        need(uint(value[4]) and value[4] > 0 and binary(value[5]) and binary(value[6]))
        need(all(type(value[k]) is list for k in range(7, 12)))
        return value

    def _genesis(self, seed):
        need(type(seed) is bytes)
        value = dec(seed)
        exact(value, 4)
        return digest(enc(["NBSR-Connector-Anchor-Genesis-review1", 1, self.binding.context, value]))

    def commission_supplied_seed(self, seed):
        """Local fixture provisioning; authenticated M1 import is still required."""
        genesis = self._genesis(seed)
        with self.storage.exclusive():
            if self.storage.read(PRIMARY) is not None or self.storage.read(WATERMARK) is not None:
                raise StorageUnavailable("existing publication store")
            self._save({0: FORMAT, 1: self.binding.fields(), 2: seed, 3: [], 4: None, 5: []})
        return genesis

    def _save(self, state):
        # Existing canonical CBOR limits bound the entire journal, not each entry.
        # No history or deferred evidence is evicted to make a write fit.
        raw = enc(state)
        companion = self.storage.read(WATERMARK)
        need(len(raw) + (len(companion) if companion is not None else 0) <= 65536)
        self.storage.replace(PRIMARY, raw)

    def _load(self):
        raw = self.storage.read(PRIMARY)
        self._status_record()
        if raw is None:
            raise StorageUnavailable("missing or incompatible publication state")
        companion = self.storage.read(WATERMARK)
        need(len(raw) + (len(companion) if companion is not None else 0) <= 65536)
        state = dec(raw)
        exact(state, 6)
        need(state[0] == FORMAT and state[1] == self.binding.fields())
        predecessor = (0, self._genesis(state[2]), None)
        need(type(state[3]) is list and type(state[5]) is list)
        transactions = set()
        for entry in state[3]:
            need(type(entry) is list and len(entry) == 2 and type(entry[1]) is bytes and 0 < len(entry[1]) <= 4096)
            value = self._snapshot(entry[0])
            need(value[4] == predecessor[0] + 1 and value[6] == predecessor[1])
            need(value[5] not in transactions)
            transactions.add(value[5])
            predecessor = (value[4], digest(entry[0]), value[5])
        if state[4] is not None:
            value = self._snapshot(state[4])
            need(value[5] not in transactions)
            need(value[4] == predecessor[0] + 1 and value[6] == predecessor[1])
        for event in state[5]:
            need(type(event) is bytes)
            dec(event)
        need(len(set(state[5])) == len(state[5]))
        return state, predecessor

    def _revalidate(self, state, raw):
        predecessor = state[3][-1][0] if state[3] else state[2]
        # Exact bytes survive persistence. The verifier must raise on failure;
        # bare boolean acceptance is not silently treated as authenticated proof.
        need(self._verify(raw, predecessor, tuple(state[5])) is None)

    def prepare(self, raw):
        value = self._snapshot(raw)
        with self.storage.exclusive():
            state, predecessor = self._load()
            need(state[4] is None or state[4] == raw)
            need(all(self._snapshot(entry[0])[5] != value[5] for entry in state[3]))
            need(value[4] == predecessor[0] + 1 and value[6] == predecessor[1])
            self._revalidate(state, raw)
            state[4] = raw
            self._save(state)

    def retain_supplied_negative(self, event):
        """Already-verified event bytes only; runtime effects stay with their owner."""
        need(type(event) is bytes)
        dec(event)
        with self.storage.exclusive():
            state, _ = self._load()
            if event not in state[5]:
                state[5].append(event)
                self._save(state)
        # Does not modify the pending candidate or wait for network I/O.

    def advance_request(self, challenge):
        need(binary(challenge))
        with self.storage.exclusive():
            state, predecessor = self._load()
            need(state[4] is not None)
            value = self._snapshot(state[4])
            self._revalidate(state, state[4])
            wire = enc({0: "NBSR-Connector-Anchor-Request-review1", 1: 1,
                        2: self.binding.context, 3: self.binding.namespace, 4: "advance",
                        5: challenge, 6: value[5], 7: predecessor[0], 8: predecessor[1],
                        9: value[4], 10: digest(state[4])})
        return wire

    def reconcile(self, attempt, signed, now_us, lower_utc, upper_utc):
        """Returns recovery status only. Even an exact match never yields READY."""
        need(type(attempt) is AnchorReceiptAttempt and attempt._trust.binding == self.binding)
        with self.storage.exclusive():
            state, predecessor = self._load()
            receipt = attempt.accept(signed, now_us, lower_utc, upper_utc)
            need(receipt.status != "conflict")
            observed = (receipt.sequence, receipt.digest, receipt.transaction)
            if state[4] is not None:
                value = self._snapshot(state[4])
                candidate = (value[4], digest(state[4]), value[5])
                if observed == candidate:
                    self._revalidate(state, state[4])
                    state[3].append([state[4], signed])
                    state[4] = None
                    self._save(state)
                    result = "FINALIZED_REQUIRES_FRESH_AUTHORITY"
                else:
                    need(receipt.status == "current" and observed == predecessor)
                    self._revalidate(state, state[4])
                    result = "RETRY_SAME_PENDING"
            else:
                need(receipt.status == "current" and observed == predecessor)
                if state[3]:
                    previous = state[3][-2][0] if len(state[3]) > 1 else state[2]
                    need(self._verify(state[3][-1][0], previous, tuple(state[5])) is None)
                result = "MATCHED_REQUIRES_FRESH_AUTHORITY"
            status = self._status_record()
            if self._status_failed or (status is not None and status[5]):
                result = "SCOPE_UNAVAILABLE_RECOVERY_ONLY"
        return result


    def _status_record(self):
        raw = self.storage.read(WATERMARK)
        if raw is None:
            return None
        record = dec(raw)
        exact(record, 7)
        need(record[0] == STATUS_FORMAT and record[1] == self.binding.fields() and binary(record[2]))
        need(type(record[3]) is bytes and type(record[4]) is list and len(record[4]) <= 64)
        need(type(record[5]) is bool and type(record[6]) is list)
        row = dec(record[3])
        need(type(row) is list and len(row) == 4 and uint(row[0]) and row[0] > 0 and utc(row[1]))
        need(type(row[2]) is list and type(row[3]) is list)
        need(record[5] == bool(record[6]))
        for item in record[4]:
            need(type(item) is list and len(item) == 2 and all(type(x) is bytes for x in item))
        for evidence in record[6]:
            need(type(evidence) is bytes)
            dec(evidence)
        need(len(set(record[6])) == len(record[6]))
        return record

    def _status_identity(self, trust):
        need(type(trust) is SuppliedStatusTrust and trust.context == self.binding.context)
        return digest(enc([trust.context, trust.grant, trust.epoch, trust.role, trust.kid,
                           trust.key.public_bytes_raw(), trust.not_before, trust.expires_at]))

    def _save_pair(self, state, record):
        primary, companion = enc(state), enc(record)
        need(len(primary) + len(companion) <= 65536)
        self.storage.replace(PRIMARY, primary)
        self.storage.replace(WATERMARK, companion)

    def commission_status(self, trust):
        """Explicit supplied bootstrap role; never initialize during a query miss."""
        identity = self._status_identity(trust)
        with self.storage.exclusive():
            state, _ = self._load()
            need(self._status_record() is None and not state[3] and state[4] is None and not state[5])
            seed = dec(state[2])[3]
            need(type(seed) is list and len(seed) == 4 and binary(seed[0]))
            need(uint(seed[1]) and seed[1] == trust.epoch and type(seed[2]) is int and seed[2] == 1 and utc(seed[3]))
            row = enc([1, seed[3], [], []])
            self._save_pair(state, {0:STATUS_FORMAT, 1:self.binding.fields(), 2:identity,
                                   3:row, 4:[], 5:False, 6:[]})

    def _retained_status(self, record, trust):
        need(record is not None and record[2] == self._status_identity(trust))
        commitment(dec(record[3]), trust)
        return RetainedStatus(record[3], tuple(tuple(x) for x in record[4]))

    def read_status(self, trust):
        with self.storage.exclusive():
            self._load()
            retained = self._retained_status(self._status_record(), trust)
        return retained

    def status_unavailable(self):
        if self._status_failed:
            return True
        with self.storage.exclusive():
            self._load()
            record = self._status_record()
            need(record is not None)
            blocked = record[5]
        return blocked

    def apply_status_history(self, request_wire, signed_wire, trust, lower, upper):
        """Authenticate and atomically retain status plus deferred negative bytes.

        This does not dispatch effects or authorize new use. A verified conflict
        commits its latch/evidence before raising; write failure stays fail-closed
        in this instance and still requires independent restart reconciliation.
        """
        conflict = False
        verified = False
        try:
            with self.storage.exclusive():
                state, _ = self._load()
                record = self._status_record()
                retained = self._retained_status(record, trust)
                try:
                    result = verify_history(request_wire, signed_wire, trust, retained, lower, upper)
                except StatusConflict:
                    verified = True
                    self._status_failed = True
                    record[5] = True
                    evidence = enc([request_wire, signed_wire])
                    if evidence not in record[6]:
                        record[6].append(evidence)
                    event = enc({0:"NBSR-Connector-Status-Conflict-local1", 1:evidence})
                    if event not in state[5]:
                        state[5].append(event)
                    conflict = True
                else:
                    verified = True
                    record[3], record[4] = result.row, [list(x) for x in result.artifacts]
                    for ref, wire in result.artifacts:
                        event = enc({0:dec(ref), 1:wire})
                        if event not in state[5]:
                            state[5].append(event)
                self._save_pair(state, record)
                conflict = conflict or record[5] or self._status_failed
        except BaseException:
            if verified:
                self._status_failed = True
            raise
        if conflict:
            raise StatusConflict("retained status scope unavailable")
        return result


    def poll_publisher_effects(self, trust, lower, upper):
        """Explicit local polling of supplied trusted UTC, with no owner teardown.

        An interval crossing the boundary blocks new use but does not dispatch a
        future effect as certain. Persist confirmed due markers before returning;
        repeated observations retain the original time and are idempotent inputs.
        No background timer, transport freshness or positive authority is provided.
        """
        try:
            need(utc(lower) and utc(upper) and lower <= upper <= lower+2)
            need(self._status_clock_floor is None or lower >= self._status_clock_floor)
            self._status_clock_floor = lower
            with self.storage.exclusive():
                state, _ = self._load()
                record = self._status_record()
                retained = self._retained_status(record, trust)
                effects = retained_effects(retained, trust)
                blocked = self._status_failed or record[5] or not (trust.not_before <= lower and upper < trust.expires_at)
                due, upcoming, changed = [], [], False
                for ref, effective in effects:
                    marker = enc({0:"NBSR-Connector-Publisher-Effective-local1",
                                  1:trust.context, 2:trust.grant, 3:ref, 4:effective})
                    observed = marker in state[5]
                    if observed or upper >= effective:
                        blocked = True
                    if observed or lower >= effective:
                        due.append((ref, effective))
                        if not observed:
                            state[5].append(marker)
                            changed = True
                    else:
                        upcoming.append(effective)
                if changed:
                    self._save(state)
                result = PublisherNegativeObservation(blocked, tuple(sorted(due, key=lambda item: (item[1], item[0]))),
                                                      min(upcoming) if upcoming else None)
        except BaseException:
            self._status_failed = True
            raise
        return result
