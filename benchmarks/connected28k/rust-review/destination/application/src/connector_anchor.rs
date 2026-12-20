//! Native R1.4 fixture ledger over the existing SQLite owner. No network identity.
#![cfg(test)]
use crate::{
    codec::{self, Value as V},
    storage::{History, Result, Slot},
};
use sha2::{Digest, Sha256};

fn need(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err("anchor contract rejected".into())
    }
}
fn field(v: &V, k: u64) -> Result<&V> {
    Ok(codec::get(codec::map(v)?, k)?)
}
fn number(v: &V, k: u64) -> Result<u64> {
    Ok(codec::uint(field(v, k)?)?)
}
fn binary(v: &V) -> Result<()> {
    codec::bytes(v, 32, false)?;
    Ok(())
}
fn exact(v: &V, n: usize) -> Result<()> {
    let m = codec::map(v)?;
    need(m.len() == n && (0..n as u64).all(|k| m.contains_key(&k)))
}
fn text(s: &str) -> V {
    V::Text(s.into())
}
fn object(v: Vec<V>) -> V {
    V::Map(
        v.into_iter()
            .enumerate()
            .map(|(k, v)| (k as u64, v))
            .collect(),
    )
}
fn digest(raw: &[u8]) -> V {
    V::Bytes(Sha256::digest(raw).to_vec())
}

#[derive(Clone, PartialEq, Eq)]
pub struct Binding {
    fields: V,
    context: V,
    namespace: V,
    gateway: String,
}
impl Binding {
    pub(crate) fn fields(&self) -> &V {
        &self.fields
    }
    pub(crate) fn context(&self) -> &V {
        &self.context
    }
    pub(crate) fn namespace(&self) -> &V {
        &self.namespace
    }
    pub fn supplied(
        cid: [u8; 32],
        context: [u8; 32],
        namespace: [u8; 32],
        scope: [u8; 32],
        gateway: &str,
    ) -> Result<Self> {
        let bytes = gateway.as_bytes();
        need(!bytes.is_empty() && bytes.len() <= 64 && bytes[0].is_ascii_lowercase())?;
        let mut sep = false;
        for c in bytes {
            if c.is_ascii_lowercase() || c.is_ascii_digit() {
                sep = false;
            } else {
                need(!sep && matches!(c, b'.' | b'_' | b'-'))?;
                sep = true;
            }
        }
        need(!sep)?;
        let context = V::Bytes(context.to_vec());
        let namespace = V::Bytes(namespace.to_vec());
        Ok(Self {
            fields: V::Array(vec![
                V::Bytes(cid.to_vec()),
                context.clone(),
                namespace.clone(),
                V::Bytes(scope.to_vec()),
                text(gateway),
            ]),
            context,
            namespace,
            gateway: gateway.into(),
        })
    }
}
/// Returned only after SQLite commit; never a signed receipt or registration permit.
pub struct Committed {
    pub status: &'static str,
    pub sequence: u64,
    pub digest: V,
    pub transaction: V,
    pub request_digest: V,
    pub challenge: V,
}
pub struct Ledger {
    storage: History,
    binding: Binding,
}
impl Ledger {
    pub fn new(storage: History, binding: Binding) -> Self {
        Self { storage, binding }
    }
    pub fn commission_supplied_seed(&mut self, genesis: [u8; 32]) -> Result<()> {
        let state = object(vec![
            text("NBSR-Connector-Anchor-Ledger-local1"),
            self.binding.fields.clone(),
            V::Uint(0),
            V::Bytes(genesis.to_vec()),
            V::Null,
            V::Null,
            V::Null,
        ]);
        self.storage.exclusive(|tx| {
            need(tx.read(Slot::Primary)?.is_none() && tx.read(Slot::Watermark)?.is_none())?;
            tx.replace(Slot::Primary, &codec::encode(&state))
        })
    }
    pub fn handle_supplied_identity(&mut self, raw: &[u8], gateway: &str) -> Result<Committed> {
        need(gateway == self.binding.gateway)?;
        let req = parse_request(raw, &self.binding)?;
        let binding = &self.binding;
        self.storage.exclusive(|tx| {
            need(tx.read(Slot::Watermark)?.is_none())?;
            let raw_state = tx.read(Slot::Primary)?.ok_or("unprovisioned anchor")?;
            need(raw_state.len() <= 4096)?;
            let mut state = codec::decode_value(&raw_state)?;
            exact(&state, 7)?;
            need(
                field(&state, 0)? == &text("NBSR-Connector-Anchor-Ledger-local1")
                    && field(&state, 1)? == &binding.fields,
            )?;
            let seq = number(&state, 2)?;
            binary(field(&state, 3)?)?;
            if seq == 0 {
                need((4..7).all(|k| field(&state, k).is_ok_and(|v| v == &V::Null)))?;
            } else {
                binary(field(&state, 4)?)?;
                binary(field(&state, 6)?)?;
                need(number(&state, 5)? == seq - 1)?;
            }
            let mut status = "current";
            if field(&req, 4)? == &text("advance") {
                if field(&req, 6)? == field(&state, 4)? {
                    status = if [(7, 5), (8, 6), (9, 2), (10, 3)]
                        .iter()
                        .all(|(a, b)| field(&req, *a).ok() == field(&state, *b).ok())
                    {
                        "duplicate"
                    } else {
                        "conflict"
                    };
                } else if field(&req, 7)? != field(&state, 2)?
                    || field(&req, 8)? != field(&state, 3)?
                {
                    status = "conflict";
                } else {
                    state = object(vec![
                        text("NBSR-Connector-Anchor-Ledger-local1"),
                        binding.fields.clone(),
                        field(&req, 9)?.clone(),
                        field(&req, 10)?.clone(),
                        field(&req, 6)?.clone(),
                        field(&req, 7)?.clone(),
                        field(&req, 8)?.clone(),
                    ]);
                    tx.replace(Slot::Primary, &codec::encode(&state))?;
                    status = "advanced";
                }
            }
            Ok(Committed {
                status,
                sequence: number(&state, 2)?,
                digest: field(&state, 3)?.clone(),
                transaction: field(&state, 4)?.clone(),
                request_digest: digest(raw),
                challenge: field(&req, 5)?.clone(),
            })
        })
    }
}
pub fn parse_request(raw: &[u8], binding: &Binding) -> Result<V> {
    need(raw.len() <= 4096)?;
    let req = codec::decode_value(raw)?;
    exact(&req, 11)?;
    need(
        field(&req, 0)? == &text("NBSR-Connector-Anchor-Request-review1")
            && number(&req, 1)? == 1
            && field(&req, 2)? == &binding.context
            && field(&req, 3)? == &binding.namespace,
    )?;
    binary(field(&req, 5)?)?;
    if field(&req, 4)? == &text("read") {
        need((6..11).all(|k| field(&req, k).is_ok_and(|v| v == &V::Null)))?;
    } else {
        need(field(&req, 4)? == &text("advance"))?;
        for k in [6, 8, 10] {
            binary(field(&req, k)?)?;
        }
        need(number(&req, 7)?.checked_add(1) == Some(number(&req, 9)?))?;
    }
    Ok(req)
}

#[derive(Clone)]
pub struct SuppliedReceiptTrust {
    pub binding: Binding,
    pub kid: Vec<u8>,
    pub key: [u8; 32],
    pub not_before: u64,
    pub expires: u64,
}
/// Single-use, request-bound verification. Supplied time is not a clock source.
pub struct ReceiptAttempt {
    trust: SuppliedReceiptTrust,
    request: V,
    request_digest: V,
    started: u64,
    last: u64,
    floor: (u64, [u8; 32]),
    closed: bool,
}
pub struct VerifiedReceipt {
    binding: Binding,
    value: V,
    wire: Vec<u8>,
}
impl VerifiedReceipt {
    pub fn sequence(&self) -> u64 {
        number(&self.value, 7).expect("checked receipt")
    }
    pub fn matches_binding(&self, binding: &Binding) -> bool {
        self.binding == *binding
    }
    pub(crate) fn tuple(&self) -> Result<(u64, V, V)> {
        Ok((
            number(&self.value, 7)?,
            field(&self.value, 8)?.clone(),
            field(&self.value, 9)?.clone(),
        ))
    }
    pub(crate) fn status(&self) -> Result<&V> {
        field(&self.value, 6)
    }
    pub(crate) fn wire(&self) -> &[u8] {
        &self.wire
    }
}
impl ReceiptAttempt {
    pub(crate) fn matches_trust(&self, expected: &SuppliedReceiptTrust) -> bool {
        self.trust.binding.fields() == expected.binding.fields()
            && self.trust.kid == expected.kid
            && self.trust.key == expected.key
            && self.trust.not_before == expected.not_before
            && self.trust.expires == expected.expires
    }
    pub fn new(
        raw: &[u8],
        trust: SuppliedReceiptTrust,
        started: u64,
        floor: (u64, [u8; 32]),
    ) -> Result<Self> {
        need(
            (1..=64).contains(&trust.kid.len())
                && trust.not_before < trust.expires
                && trust.expires <= 253402300799,
        )?;
        let request = parse_request(raw, &trust.binding)?;
        Ok(Self {
            trust,
            request,
            request_digest: digest(raw),
            started,
            last: started,
            floor,
            closed: false,
        })
    }
    pub fn accept(
        &mut self,
        wire: &[u8],
        now: u64,
        lower: u64,
        upper: u64,
    ) -> Result<VerifiedReceipt> {
        need(!self.closed)?;
        if now < self.last || now.checked_sub(self.started).is_none_or(|d| d > 3_000_000) {
            self.closed = true;
            return Err("anchor attempt clock or deadline failure".into());
        }
        self.last = now;
        need(
            lower <= upper
                && upper <= 253402300799
                && upper - lower <= 2
                && self.trust.not_before <= lower
                && upper < self.trust.expires,
        )?;
        need(wire.len() <= 4096 && wire.first() == Some(&0xd2))?;
        let outer = codec::decode_value(&wire[1..])?;
        let V::Array(parts) = outer else {
            return Err("COSE array".into());
        };
        need(parts.len() == 4)?;
        let V::Bytes(payload) = &parts[2] else {
            return Err("COSE payload".into());
        };
        crate::signature::verify_exact(wire, payload, &self.trust.kid, &self.trust.key)?;
        let v = codec::decode_value(payload)?;
        exact(&v, 12)?;
        need(
            field(&v, 0)? == &text("NBSR-Connector-Anchor-Response-review1")
                && number(&v, 1)? == 1
                && field(&v, 2)? == &self.trust.binding.context
                && field(&v, 3)? == &self.trust.binding.namespace
                && field(&v, 4)? == &self.request_digest
                && field(&v, 5)? == field(&self.request, 5)?,
        )?;
        let sequence = number(&v, 7)?;
        binary(field(&v, 8)?)?;
        if sequence == 0 {
            need(field(&v, 9)? == &V::Null)?;
        } else {
            binary(field(&v, 9)?)?;
        }
        let issued = number(&v, 10)?;
        let expires = number(&v, 11)?;
        need(
            issued < expires
                && expires <= 253402300799
                && issued <= upper
                && upper < expires
                && sequence >= self.floor.0,
        )?;
        need(sequence != self.floor.0 || field(&v, 8)? == &V::Bytes(self.floor.1.to_vec()))?;
        if field(&self.request, 4)? == &text("read") {
            need(field(&v, 6)? == &text("current"))?;
        } else {
            need(
                ["advanced", "duplicate", "conflict"]
                    .iter()
                    .any(|s| field(&v, 6).is_ok_and(|x| x == &text(s))),
            )?;
            if field(&v, 6)? != &text("conflict") {
                for (a, b) in [(7, 9), (8, 10), (9, 6)] {
                    need(field(&v, a)? == field(&self.request, b)?)?;
                }
            }
        }
        self.closed = true;
        Ok(VerifiedReceipt {
            binding: self.trust.binding.clone(),
            value: v,
            wire: wire.to_vec(),
        })
    }
}
