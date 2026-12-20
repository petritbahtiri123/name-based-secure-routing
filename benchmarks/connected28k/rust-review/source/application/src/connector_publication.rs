//! R1.4 native sequencing over the existing SQLite adapter; never a permit.
//! Semantic verification is explicitly supplied, as in the Python local journal.
#![cfg(test)]
use crate::{
    anchor::{Binding, ReceiptAttempt},
    codec::{self, Value as V},
    currentness::{self, RetainedStatus, SuppliedPairTrust},
    storage::{History, Result, Slot},
};
use sha2::{Digest, Sha256};
fn need(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err("publication contract rejected".into())
    }
}
fn f(v: &V, k: u64) -> Result<&V> {
    Ok(codec::get(codec::map(v)?, k)?)
}
fn n(v: &V, k: u64) -> Result<u64> {
    Ok(codec::uint(f(v, k)?)?)
}
fn array(v: &V) -> Result<&[V]> {
    if let V::Array(a) = v {
        Ok(a)
    } else {
        Err("array required".into())
    }
}
fn bytes(v: &V) -> Result<&[u8]> {
    if let V::Bytes(b) = v {
        Ok(b)
    } else {
        Err("bytes required".into())
    }
}
fn exact(v: &V, len: usize) -> Result<()> {
    let m = codec::map(v)?;
    need(m.len() == len && (0..len as u64).all(|k| m.contains_key(&k)))
}
fn text(v: &str) -> V {
    V::Text(v.into())
}
fn hash(raw: &[u8]) -> V {
    V::Bytes(Sha256::digest(raw).to_vec())
}
fn object(values: Vec<V>) -> V {
    V::Map(
        values
            .into_iter()
            .enumerate()
            .map(|(k, v)| (k as u64, v))
            .collect(),
    )
}
fn binary(v: &V) -> Result<()> {
    codec::bytes(v, 32, false)?;
    Ok(())
}
fn snapshot(raw: &[u8], binding: &Binding) -> Result<V> {
    let v = codec::decode_value(raw)?;
    exact(&v, 12)?;
    need(
        f(&v, 0)? == &text("NBSR-Connector-Safety-Snapshot-review1")
            && n(&v, 1)? == 1
            && f(&v, 2)? == binding.context()
            && f(&v, 3)? == binding.namespace()
            && n(&v, 4)? > 0,
    )?;
    binary(f(&v, 5)?)?;
    binary(f(&v, 6)?)?;
    for k in 7..12 {
        array(f(&v, k)?)?;
    }
    Ok(v)
}
fn genesis(seed: &[u8], binding: &Binding) -> Result<V> {
    let v = codec::decode_value(seed)?;
    exact(&v, 4)?;
    Ok(hash(&codec::encode(&V::Array(vec![
        text("NBSR-Connector-Anchor-Genesis-review1"),
        V::Uint(1),
        binding.context().clone(),
        v,
    ]))))
}
type Head = (u64, V, V);
pub struct Journal {
    storage: History,
    binding: Binding,
    status_failed: bool,
    status_clock_floor: Option<u64>,
}
#[derive(Debug, PartialEq, Eq)]
pub enum Recovery {
    FinalizedRequiresFreshAuthority,
    RetrySamePending,
    MatchedRequiresFreshAuthority,
    ScopeUnavailableRecoveryOnly,
}
#[derive(Debug, PartialEq, Eq)]
pub struct PublisherNegativeObservation {
    pub blocks_new_use: bool,
    pub due: Vec<(Vec<u8>, u64)>,
    pub next_effective: Option<u64>,
}
impl Journal {
    pub fn next_identity(&mut self) -> Result<(u64, [u8; 32])> {
        let binding = &self.binding;
        self.storage.exclusive(|tx| {
            let (state, head) = Self::load(tx, binding)?;
            need(f(&state, 4)? == &V::Null)?;
            Ok((
                head.0
                    .checked_add(1)
                    .ok_or("publication sequence exhausted")?,
                bytes(&head.1)?
                    .try_into()
                    .map_err(|_| "predecessor digest")?,
            ))
        })
    }
    pub fn recovery_candidate(&mut self) -> Result<Vec<u8>> {
        let binding = &self.binding;
        self.storage.exclusive(|tx| {
            let (state, _) = Self::load(tx, binding)?;
            if f(&state, 4)? != &V::Null {
                return Ok(bytes(f(&state, 4)?)?.to_vec());
            }
            let last = array(f(&state, 3)?)?
                .last()
                .ok_or("no retained publication; explicit recovery required")?;
            Ok(bytes(&array(last)?[0])?.to_vec())
        })
    }
    /// Recheck durable positive state at the owner's final registration boundary.
    /// This is not a permit: the caller still authenticates current authority/time.
    pub fn recheck_committed(
        &mut self,
        expected: &[u8],
        verify: impl Fn(&[u8], &[u8], &[V]) -> Result<()>,
    ) -> Result<()> {
        need(!self.status_failed)?;
        let binding = &self.binding;
        self.storage.exclusive(|tx| {
            let (state, _) = Self::load(tx, binding)?;
            need(f(&state, 4)? == &V::Null)?;
            let entries = array(f(&state, 3)?)?;
            let last = entries.last().ok_or("no committed publication")?;
            need(bytes(&array(last)?[0])? == expected)?;
            let previous = if entries.len() > 1 {
                bytes(&array(&entries[entries.len() - 2])?[0])?
            } else {
                bytes(f(&state, 2)?)?
            };
            verify(expected, previous, array(f(&state, 5)?)?)?;
            let record =
                Self::status_record(tx, binding)?.ok_or("status commissioning required")?;
            need(f(&record, 5)? == &V::Bool(false))
        })
    }
    fn save(tx: &crate::storage::OwnedTransaction<'_, '_>, state: &V) -> Result<()> {
        let raw = codec::encode(state);
        let companion = tx.read(Slot::Watermark)?.map_or(0, |v| v.len());
        need(raw.len().checked_add(companion).is_some_and(|n| n <= 65536))?;
        // Encoding alone does not enforce the native decoder's array, byte-string
        // and nesting limits. Reject before commit rather than save unreadable state.
        codec::decode_value(&raw)?;
        tx.replace(Slot::Primary, &raw)
    }
    pub fn new(storage: History, binding: Binding) -> Self {
        Self {
            storage,
            binding,
            status_failed: false,
            status_clock_floor: None,
        }
    }
    pub fn commission_supplied_seed(&mut self, seed: &[u8]) -> Result<V> {
        let digest = genesis(seed, &self.binding)?;
        let state = object(vec![
            text("NBSR-Connector-Publication-Journal-local1"),
            self.binding.fields().clone(),
            V::Bytes(seed.to_vec()),
            V::Array(vec![]),
            V::Null,
            V::Array(vec![]),
        ]);
        self.storage.exclusive(|tx| {
            need(tx.read(Slot::Primary)?.is_none() && tx.read(Slot::Watermark)?.is_none())?;
            Self::save(tx, &state)
        })?;
        Ok(digest)
    }
    fn load(tx: &crate::storage::OwnedTransaction<'_, '_>, binding: &Binding) -> Result<(V, Head)> {
        Self::status_record(tx, binding)?;
        let raw = tx.read(Slot::Primary)?.ok_or("missing publication state")?;
        let watermark_len = tx.read(Slot::Watermark)?.map_or(0, |v| v.len());
        need(
            raw.len()
                .checked_add(watermark_len)
                .is_some_and(|n| n <= 65536),
        )?;
        let state = codec::decode_value(&raw)?;
        exact(&state, 6)?;
        need(
            f(&state, 0)? == &text("NBSR-Connector-Publication-Journal-local1")
                && f(&state, 1)? == binding.fields(),
        )?;
        let mut head: Head = (0, genesis(bytes(f(&state, 2)?)?, binding)?, V::Null);
        let mut seen = std::collections::BTreeSet::new();
        for entry in array(f(&state, 3)?)? {
            let entry = array(entry)?;
            need(
                entry.len() == 2
                    && !bytes(&entry[1])?.is_empty()
                    && bytes(&entry[1])?.len() <= 4096,
            )?;
            let raw = bytes(&entry[0])?;
            let s = snapshot(raw, binding)?;
            need(
                head.0.checked_add(1) == Some(n(&s, 4)?)
                    && f(&s, 6)? == &head.1
                    && seen.insert(codec::encode(f(&s, 5)?)),
            )?;
            head = (n(&s, 4)?, hash(raw), f(&s, 5)?.clone());
        }
        if f(&state, 4)? != &V::Null {
            let s = snapshot(bytes(f(&state, 4)?)?, binding)?;
            need(
                head.0.checked_add(1) == Some(n(&s, 4)?)
                    && f(&s, 6)? == &head.1
                    && !seen.contains(&codec::encode(f(&s, 5)?)),
            )?;
        }
        let mut seen = std::collections::BTreeSet::new();
        for event in array(f(&state, 5)?)? {
            let raw = bytes(event)?;
            codec::decode_value(raw)?;
            need(seen.insert(raw))?;
        }
        Ok((state, head))
    }
    fn revalidate(
        state: &V,
        raw: &[u8],
        verify: &impl Fn(&[u8], &[u8], &[V]) -> Result<()>,
    ) -> Result<()> {
        let entries = array(f(state, 3)?)?;
        let predecessor = if let Some(last) = entries.last() {
            bytes(&array(last)?[0])?
        } else {
            bytes(f(state, 2)?)?
        };
        verify(raw, predecessor, array(f(state, 5)?)?)
    }
    pub fn prepare(
        &mut self,
        raw: &[u8],
        verify: impl Fn(&[u8], &[u8], &[V]) -> Result<()>,
    ) -> Result<()> {
        let value = snapshot(raw, &self.binding)?;
        let binding = &self.binding;
        self.storage.exclusive(|tx| {
            let (mut state, head) = Self::load(tx, binding)?;
            need(f(&state, 4)? == &V::Null || bytes(f(&state, 4)?)? == raw)?;
            need(head.0.checked_add(1) == Some(n(&value, 4)?) && f(&value, 6)? == &head.1)?;
            // Repeated transaction IDs, including already committed IDs, are rejected.
            for entry in array(f(&state, 3)?)? {
                need(f(&snapshot(bytes(&array(entry)?[0])?, binding)?, 5)? != f(&value, 5)?)?;
            }
            Self::revalidate(&state, raw, &verify)?;
            if let V::Map(m) = &mut state {
                m.insert(4, V::Bytes(raw.to_vec()));
            }
            Self::save(tx, &state)
        })
    }
    pub fn retain_supplied_negative(&mut self, event: &[u8]) -> Result<()> {
        codec::decode_value(event)?;
        let binding = &self.binding;
        self.storage.exclusive(|tx| {
            let (mut state, _) = Self::load(tx, binding)?;
            if let V::Map(m) = &mut state {
                if let Some(V::Array(events)) = m.get_mut(&5) {
                    let v = V::Bytes(event.to_vec());
                    if !events.contains(&v) {
                        events.push(v);
                    }
                }
            }
            Self::save(tx, &state)
        })
    }
    pub fn advance_request(
        &mut self,
        challenge: [u8; 32],
        verify: impl Fn(&[u8], &[u8], &[V]) -> Result<()>,
    ) -> Result<Vec<u8>> {
        let binding = &self.binding;
        self.storage.exclusive(|tx| {
            let (state, head) = Self::load(tx, binding)?;
            let raw = bytes(f(&state, 4)?)?;
            let value = snapshot(raw, binding)?;
            Self::revalidate(&state, raw, &verify)?;
            Ok(codec::encode(&object(vec![
                text("NBSR-Connector-Anchor-Request-review1"),
                V::Uint(1),
                binding.context().clone(),
                binding.namespace().clone(),
                text("advance"),
                V::Bytes(challenge.to_vec()),
                f(&value, 5)?.clone(),
                V::Uint(head.0),
                head.1,
                f(&value, 4)?.clone(),
                hash(raw),
            ])))
        })
    }
    pub fn reconcile(
        &mut self,
        attempt: &mut ReceiptAttempt,
        wire: &[u8],
        now: u64,
        lower: u64,
        upper: u64,
        verify: impl Fn(&[u8], &[u8], &[V]) -> Result<()>,
    ) -> Result<Recovery> {
        let binding = &self.binding;
        let status_failed = self.status_failed;
        self.storage.exclusive(|tx| {
            let (mut state, head) = Self::load(tx, binding)?;
            let receipt = attempt.accept(wire, now, lower, upper)?;
            need(receipt.matches_binding(binding) && receipt.status()? != &text("conflict"))?;
            let result = if f(&state, 4)? != &V::Null {
                let raw = bytes(f(&state, 4)?)?.to_vec();
                let value = snapshot(&raw, binding)?;
                Self::revalidate(&state, &raw, &verify)?;
                if receipt.tuple()? == (n(&value, 4)?, hash(&raw), f(&value, 5)?.clone()) {
                    if let V::Map(m) = &mut state {
                        if let Some(V::Array(entries)) = m.get_mut(&3) {
                            entries.push(V::Array(vec![
                                V::Bytes(raw),
                                V::Bytes(receipt.wire().to_vec()),
                            ]));
                        }
                        m.insert(4, V::Null);
                    }
                    Self::save(tx, &state)?;
                    Recovery::FinalizedRequiresFreshAuthority
                } else {
                    need(receipt.status()? == &text("current") && receipt.tuple()? == head)?;
                    Recovery::RetrySamePending
                }
            } else {
                need(receipt.status()? == &text("current") && receipt.tuple()? == head)?;
                let entries = array(f(&state, 3)?)?;
                if let Some(last) = entries.last() {
                    let previous = if entries.len() > 1 {
                        bytes(&array(&entries[entries.len() - 2])?[0])?
                    } else {
                        bytes(f(&state, 2)?)?
                    };
                    verify(bytes(&array(last)?[0])?, previous, array(f(&state, 5)?)?)?;
                }
                Recovery::MatchedRequiresFreshAuthority
            };
            let blocked = Self::status_record(tx, binding)?
                .map(|r| f(&r, 5).map(|v| v == &V::Bool(true)))
                .transpose()?
                .unwrap_or(false);
            Ok(if status_failed || blocked {
                Recovery::ScopeUnavailableRecoveryOnly
            } else {
                result
            })
        })
    }

    fn status_record(
        tx: &crate::storage::OwnedTransaction<'_, '_>,
        binding: &Binding,
    ) -> Result<Option<V>> {
        let Some(raw) = tx.read(Slot::Watermark)? else {
            return Ok(None);
        };
        let record = codec::decode_value(&raw)?;
        exact(&record, 7)?;
        need(
            f(&record, 0)? == &text("NBSR-Connector-Status-Journal-local1")
                && f(&record, 1)? == binding.fields(),
        )?;
        binary(f(&record, 2)?)?;
        let row = codec::decode_value(bytes(f(&record, 3)?)?)?;
        let row = array(&row)?;
        need(row.len() == 4 && codec::uint(&row[0])? > 0 && codec::uint(&row[1])? <= 253402300799)?;
        array(&row[2])?;
        array(&row[3])?;
        for entry in array(f(&record, 4)?)? {
            let entry = array(entry)?;
            need(entry.len() == 2)?;
            bytes(&entry[0])?;
            bytes(&entry[1])?;
        }
        let conflicts = array(f(&record, 6)?)?;
        need(f(&record, 5)? == &V::Bool(!conflicts.is_empty()))?;
        let mut unique = std::collections::BTreeSet::new();
        for evidence in conflicts {
            let raw = bytes(evidence)?;
            codec::decode_value(raw)?;
            need(unique.insert(raw))?;
        }
        Ok(Some(record))
    }
    fn status_identity(binding: &Binding, trust: &SuppliedPairTrust) -> Result<V> {
        need(
            binding.context() == &V::Bytes(trust.context.to_vec())
                && trust.status_epoch > 0
                && (1..=64).contains(&trust.status.kid.len())
                && trust.status.not_before < trust.status.expires
                && trust.status.expires <= 253402300799,
        )?;
        Ok(hash(&codec::encode(&V::Array(vec![
            V::Bytes(trust.context.to_vec()),
            hash(&codec::encode(&trust.grant)),
            V::Uint(trust.status_epoch),
            text("status"),
            V::Bytes(trust.status.kid.clone()),
            V::Bytes(trust.status.key.to_vec()),
            V::Uint(trust.status.not_before),
            V::Uint(trust.status.expires),
        ]))))
    }
    fn retained(
        record: &V,
        binding: &Binding,
        trust: &SuppliedPairTrust,
    ) -> Result<RetainedStatus> {
        need(f(record, 2)? == &Self::status_identity(binding, trust)?)?;
        let retained = RetainedStatus {
            row: codec::decode_value(bytes(f(record, 3)?)?)?,
            artifacts: array(f(record, 4)?)?
                .iter()
                .map(|v| {
                    let a = array(v)?;
                    need(a.len() == 2)?;
                    Ok((bytes(&a[0])?.to_vec(), bytes(&a[1])?.to_vec()))
                })
                .collect::<Result<_>>()?,
        };
        currentness::status_effects(&retained, trust, &hash(&codec::encode(&trust.grant)))?;
        Ok(retained)
    }
    fn save_pair(
        tx: &crate::storage::OwnedTransaction<'_, '_>,
        state: &V,
        record: &V,
    ) -> Result<()> {
        let primary = codec::encode(state);
        let companion = codec::encode(record);
        need(
            primary
                .len()
                .checked_add(companion.len())
                .is_some_and(|n| n <= 65536),
        )?;
        codec::decode_value(&primary)?;
        codec::decode_value(&companion)?;
        tx.replace(Slot::Primary, &primary)?;
        tx.replace(Slot::Watermark, &companion)
    }
    fn append_negative(state: &mut V, event: V) -> Result<()> {
        let V::Map(m) = state else {
            return Err("journal map".into());
        };
        let Some(V::Array(events)) = m.get_mut(&5) else {
            return Err("journal events".into());
        };
        let event = V::Bytes(codec::encode(&event));
        if !events.contains(&event) {
            events.push(event);
        }
        Ok(())
    }
    pub fn commission_status(&mut self, trust: &SuppliedPairTrust) -> Result<()> {
        let identity = Self::status_identity(&self.binding, trust)?;
        let binding = &self.binding;
        self.storage.exclusive(|tx| {
            let (state, _) = Self::load(tx, binding)?;
            need(
                Self::status_record(tx, binding)?.is_none()
                    && array(f(&state, 3)?)?.is_empty()
                    && f(&state, 4)? == &V::Null
                    && array(f(&state, 5)?)?.is_empty(),
            )?;
            let seed = codec::decode_value(bytes(f(&state, 2)?)?)?;
            let seed = array(f(&seed, 3)?)?;
            need(seed.len() == 4)?;
            binary(&seed[0])?;
            need(
                codec::uint(&seed[1])? == trust.status_epoch
                    && seed[2] == V::Uint(1)
                    && codec::uint(&seed[3])? <= 253402300799,
            )?;
            let row = V::Array(vec![
                V::Uint(1),
                seed[3].clone(),
                V::Array(vec![]),
                V::Array(vec![]),
            ]);
            let record = object(vec![
                text("NBSR-Connector-Status-Journal-local1"),
                binding.fields().clone(),
                identity,
                V::Bytes(codec::encode(&row)),
                V::Array(vec![]),
                V::Bool(false),
                V::Array(vec![]),
            ]);
            Self::save_pair(tx, &state, &record)
        })
    }
    pub fn read_status(&mut self, trust: &SuppliedPairTrust) -> Result<RetainedStatus> {
        let binding = &self.binding;
        self.storage.exclusive(|tx| {
            Self::load(tx, binding)?;
            Self::retained(
                &Self::status_record(tx, binding)?.ok_or("missing status journal")?,
                binding,
                trust,
            )
        })
    }
    pub fn status_unavailable(&mut self) -> Result<bool> {
        if self.status_failed {
            return Ok(true);
        }
        let binding = &self.binding;
        self.storage.exclusive(|tx| {
            Self::load(tx, binding)?;
            Ok(f(
                &Self::status_record(tx, binding)?.ok_or("missing status journal")?,
                5,
            )? == &V::Bool(true))
        })
    }
    pub fn apply_status_history(
        &mut self,
        request: &[u8],
        signed: &[u8],
        trust: &SuppliedPairTrust,
        lower: u64,
        upper: u64,
    ) -> Result<RetainedStatus> {
        let binding = &self.binding;
        let mut verified = false;
        let mut conflict = false;
        let result = self.storage.exclusive(|tx| {
            let (mut state, _) = Self::load(tx, binding)?;
            let mut record = Self::status_record(tx, binding)?.ok_or("missing status journal")?;
            let retained = Self::retained(&record, binding, trust)?;
            let checked =
                currentness::verify_history(request, signed, trust, &retained, lower, upper);
            let next = match checked {
                Err(currentness::STATUS_CONFLICT) => {
                    verified = true;
                    conflict = true;
                    let evidence = codec::encode(&V::Array(vec![
                        V::Bytes(request.to_vec()),
                        V::Bytes(signed.to_vec()),
                    ]));
                    if let V::Map(m) = &mut record {
                        m.insert(5, V::Bool(true));
                        if let Some(V::Array(items)) = m.get_mut(&6) {
                            let v = V::Bytes(evidence.clone());
                            if !items.contains(&v) {
                                items.push(v);
                            }
                        }
                    }
                    Self::append_negative(
                        &mut state,
                        object(vec![
                            text("NBSR-Connector-Status-Conflict-local1"),
                            V::Bytes(evidence),
                        ]),
                    )?;
                    retained
                }
                Err(error) => return Err(error.into()),
                Ok(next) => {
                    verified = true;
                    if let V::Map(m) = &mut record {
                        m.insert(3, V::Bytes(codec::encode(&next.row)));
                        m.insert(
                            4,
                            V::Array(
                                next.artifacts
                                    .iter()
                                    .map(|(r, w)| {
                                        V::Array(vec![V::Bytes(r.clone()), V::Bytes(w.clone())])
                                    })
                                    .collect(),
                            ),
                        );
                    }
                    for (r, w) in &next.artifacts {
                        Self::append_negative(
                            &mut state,
                            object(vec![codec::decode_value(r)?, V::Bytes(w.clone())]),
                        )?;
                    }
                    next
                }
            };
            conflict |= f(&record, 5)? == &V::Bool(true);
            Self::save_pair(tx, &state, &record)?;
            Ok(next)
        });
        if conflict || (verified && result.is_err()) {
            self.status_failed = true;
        }
        if result.is_ok() && self.status_failed {
            return Err(currentness::STATUS_CONFLICT.into());
        }
        result
    }
    pub fn poll_publisher_effects(
        &mut self,
        trust: &SuppliedPairTrust,
        lower: u64,
        upper: u64,
    ) -> Result<PublisherNegativeObservation> {
        let valid = lower <= upper
            && upper <= 253402300799
            && upper - lower <= 2
            && self.status_clock_floor.is_none_or(|floor| lower >= floor);
        if !valid {
            self.status_failed = true;
            return Err("status clock rejected".into());
        }
        self.status_clock_floor = Some(lower);
        let binding = &self.binding;
        let failed = self.status_failed;
        let result = self.storage.exclusive(|tx| {
            let (mut state, _) = Self::load(tx, binding)?;
            let record = Self::status_record(tx, binding)?.ok_or("missing status journal")?;
            let retained = Self::retained(&record, binding, trust)?;
            let grant = hash(&codec::encode(&trust.grant));
            let (_, effects) = currentness::status_effects(&retained, trust, &grant)?;
            let mut blocked = failed
                || f(&record, 5)? == &V::Bool(true)
                || lower < trust.status.not_before
                || upper >= trust.status.expires;
            let mut due = Vec::new();
            let mut next = None;
            for (reference, effective) in effects {
                let marker = object(vec![
                    text("NBSR-Connector-Publisher-Effective-local1"),
                    V::Bytes(trust.context.to_vec()),
                    grant.clone(),
                    V::Bytes(reference.clone()),
                    V::Uint(effective),
                ]);
                let observed = array(f(&state, 5)?)?.contains(&V::Bytes(codec::encode(&marker)));
                blocked |= observed || upper >= effective;
                if observed || lower >= effective {
                    due.push((reference, effective));
                    Self::append_negative(&mut state, marker)?;
                } else {
                    next = Some(next.map_or(effective, |old: u64| old.min(effective)));
                }
            }
            due.sort_by(|a, b| (a.1, &a.0).cmp(&(b.1, &b.0)));
            Self::save_pair(tx, &state, &record)?;
            Ok(PublisherNegativeObservation {
                blocks_new_use: blocked,
                due,
                next_effective: next,
            })
        });
        if result.is_err() {
            self.status_failed = true;
        }
        result
    }
}
