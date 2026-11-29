//! Native paired-wire currentness. Supplied commissioning is not runtime trust.
#![cfg(test)]
use crate::{
    codec::{self, Result, Value as V},
    source::{self, SuppliedAssignment, SuppliedRole},
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
fn need(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err("currentness contract rejected")
    }
}
fn f(v: &V, k: u64) -> Result<&V> {
    codec::get(codec::map(v)?, k)
}
fn n(v: &V, k: u64) -> Result<u64> {
    codec::uint(f(v, k)?)
}
fn a(v: &V) -> Result<&[V]> {
    if let V::Array(a) = v {
        Ok(a)
    } else {
        Err("array")
    }
}
fn b(v: &V) -> Result<&[u8]> {
    if let V::Bytes(b) = v {
        Ok(b)
    } else {
        Err("bytes")
    }
}
fn bin(v: &V) -> Result<&[u8]> {
    codec::bytes(v, 32, false)
}
fn exact(v: &V, len: usize) -> Result<()> {
    let m = codec::map(v)?;
    need(m.len() == len && (0..len as u64).all(|k| m.contains_key(&k)))
}
fn text(v: &str) -> V {
    V::Text(v.into())
}
fn hash(raw: &[u8]) -> Vec<u8> {
    Sha256::digest(raw).to_vec()
}
fn h(v: &V) -> V {
    V::Bytes(hash(&codec::encode(v)))
}
fn utc(v: u64) -> Result<()> {
    need(v <= 253402300799)
}
fn refs(v: &V) -> Result<BTreeSet<Vec<u8>>> {
    let values = a(v)?;
    need(values.len() <= 64)?;
    let mut order = Vec::new();
    for r in values {
        let r = a(r)?;
        need(r.len() == 3)?;
        let V::Text(name) = &r[0] else {
            return Err("reference name");
        };
        need(!name.is_empty() && name.len() <= 64)?;
        codec::uint(&r[1])?;
        bin(&r[2])?;
        order.push(codec::encode(&V::Array(r.to_vec())));
    }
    need(order.windows(2).all(|w| w[0] < w[1]))?;
    Ok(order.into_iter().collect())
}
fn fresh(
    issued: u64,
    expiry: u64,
    covered: u64,
    lower: u64,
    upper: u64,
    not_before: u64,
) -> Result<()> {
    utc(issued)?;
    utc(expiry)?;
    utc(covered)?;
    need(
        covered <= lower
            && upper - covered <= 5
            && not_before <= issued
            && covered <= issued
            && issued <= upper
            && upper < expiry
            && expiry <= issued + 30
            && expiry <= covered + 30,
    )
}
pub struct SuppliedPairTrust {
    pub context: [u8; 32],
    pub cid: [u8; 32],
    pub scope: V,
    pub grant: V,
    pub sources: BTreeMap<[u8; 32], SuppliedAssignment>,
    pub status_domain: [u8; 32],
    pub status: SuppliedRole,
    pub status_epoch: u64,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetainedStatus {
    pub row: V,
    pub artifacts: Vec<(Vec<u8>, Vec<u8>)>,
}
pub struct PairedEvidence {
    state: V,
    digest: V,
    cuts: BTreeMap<[u8; 32], Vec<u8>>,
    expires: u64,
}
impl PairedEvidence {
    pub fn state(&self) -> &V {
        &self.state
    }
    pub fn digest(&self) -> &V {
        &self.digest
    }
    pub fn expires(&self) -> u64 {
        self.expires
    }
    pub fn cuts(&self) -> &BTreeMap<[u8; 32], Vec<u8>> {
        &self.cuts
    }
}
fn withdrawal(wire: &[u8], trust: &SuppliedPairTrust, grant: &V) -> Result<(Vec<u8>, V)> {
    let v = source::signed(wire, &trust.status)?;
    exact(&v, 11)?;
    need(
        f(&v, 0)? == &text("NBSR-Connector-Publisher-Withdrawal-review1")
            && n(&v, 1)? == 1
            && bin(f(&v, 2)?)? == trust.context
            && f(&v, 3)? == grant
            && n(&v, 4)? == trust.status_epoch
            && n(&v, 5)? > 0,
    )?;
    bin(f(&v, 6)?)?;
    let effective_at = n(&v, 7)?;
    let issued = n(&v, 8)?;
    let expires = n(&v, 9)?;
    for time in [effective_at, issued, expires] {
        utc(time)?;
    }
    need(
        issued < expires
            && expires <= issued + 30
            && trust.status.not_before <= issued
            && issued < trust.status.expires
            && f(&v, 10)? == &text("withdraw"),
    )?;
    let expected = codec::encode(&V::Array(vec![
        text("connector-authority-contract-review1"),
        V::Uint(3),
        h(&v),
    ]));
    Ok((expected, v))
}
pub(crate) fn status_effects(
    retained: &RetainedStatus,
    trust: &SuppliedPairTrust,
    grant: &V,
) -> Result<(V, Vec<(Vec<u8>, u64)>)> {
    let row = a(&retained.row)?;
    need(row.len() == 4 && codec::uint(&row[0])? > 0)?;
    let covered = codec::uint(&row[1])?;
    utc(covered)?;
    let effective = refs(&row[2])?;
    let future = refs(&row[3])?;
    need(effective.is_disjoint(&future) && retained.artifacts.len() <= 64)?;
    let retained_bytes = codec::encode(&V::Array(
        retained
            .artifacts
            .iter()
            .map(|(r, w)| V::Array(vec![V::Bytes(r.clone()), V::Bytes(w.clone())]))
            .collect(),
    ));
    need(retained_bytes.len() <= 65536)?;
    for r in effective.union(&future) {
        let r = codec::decode_value(r)?;
        let rr = a(&r)?;
        need(rr[0] == text("connector-authority-contract-review1") && rr[1] == V::Uint(3))?;
    }
    let mut seen = BTreeSet::new();
    let mut revisions = BTreeMap::new();
    let mut effects = Vec::new();
    for (reference, wire) in &retained.artifacts {
        let (expected, v) = withdrawal(wire, trust, grant)?;
        need(n(&v, 5)? <= codec::uint(&row[0])?)?;
        let effective_at = n(&v, 7)?;
        need(
            reference == &expected
                && seen.insert(reference.clone())
                && (effective_at <= covered) == effective.contains(reference),
        )?;
        if let Some(previous) = revisions.insert(n(&v, 5)?, reference) {
            need(previous == reference)?;
        }
        effects.push((reference.clone(), effective_at));
    }
    need(seen == effective.union(&future).cloned().collect())?;
    let mut commitment = vec![
        text("NBSR-Connector-Publisher-Ledger-review1"),
        V::Uint(1),
        V::Bytes(trust.context.to_vec()),
        grant.clone(),
        V::Uint(trust.status_epoch),
    ];
    commitment.extend_from_slice(row);
    Ok((h(&V::Array(commitment)), effects))
}
pub const STATUS_CONFLICT: &str = "authenticated status revision conflict";
fn status_row(row: &V) -> Result<(BTreeSet<Vec<u8>>, BTreeSet<Vec<u8>>)> {
    let row = a(row)?;
    need(row.len() == 4 && codec::uint(&row[0])? > 0)?;
    utc(codec::uint(&row[1])?)?;
    let effective = refs(&row[2])?;
    let future = refs(&row[3])?;
    need(effective.is_disjoint(&future))?;
    for reference in effective.union(&future) {
        let value = codec::decode_value(reference)?;
        let r = a(&value)?;
        need(r[0] == text("connector-authority-contract-review1") && r[1] == V::Uint(3))?;
    }
    Ok((effective, future))
}
pub fn status_commitment(row: &V, trust: &SuppliedPairTrust) -> Result<V> {
    status_row(row)?;
    let mut value = vec![
        text("NBSR-Connector-Publisher-Ledger-review1"),
        V::Uint(1),
        V::Bytes(trust.context.to_vec()),
        h(&trust.grant),
        V::Uint(trust.status_epoch),
    ];
    value.extend_from_slice(a(row)?);
    Ok(h(&V::Array(value)))
}
/// A contiguous authenticated status history. Delivery expiry is applied only
/// to newly observed withdrawals; retained negatives never expire away.
pub fn verify_history(
    request_raw: &[u8],
    signed_wire: &[u8],
    trust: &SuppliedPairTrust,
    retained: &RetainedStatus,
    lower: u64,
    upper: u64,
) -> Result<RetainedStatus> {
    utc(lower)?;
    utc(upper)?;
    need(
        lower <= upper
            && upper - lower <= 2
            && request_raw.len() <= 4096
            && trust.status_epoch > 0
            && trust.status.not_before <= lower
            && upper < trust.status.expires,
    )?;
    utc(trust.status.expires)?;
    need((1..=64).contains(&trust.status.kid.len()))?;
    let grant = h(&trust.grant);
    status_effects(retained, trust, &grant)?;
    let base = &retained.row;
    let (mut old_effective, mut old_future) = status_row(base)?;
    let request = codec::decode_value(request_raw)?;
    exact(&request, 7)?;
    need(
        f(&request, 0)? == &text("NBSR-Connector-Status-Query-review1")
            && n(&request, 1)? == 1
            && bin(f(&request, 2)?)? == trust.context
            && f(&request, 3)? == &grant
            && n(&request, 5)? == codec::uint(&a(base)?[0])?
            && f(&request, 6)? == &status_commitment(base, trust)?,
    )?;
    bin(f(&request, 4)?)?;
    let prior: BTreeMap<_, _> = retained.artifacts.iter().cloned().collect();
    let mut revisions = BTreeMap::new();
    for (reference, wire) in &prior {
        let (_, value) = withdrawal(wire, trust, &grant)?;
        revisions.insert(n(&value, 5)?, reference.clone());
    }
    let reply = source::signed_authority(signed_wire, &trust.status)?;
    exact(&reply, 11)?;
    need(
        f(&reply, 0)? == &text("NBSR-Connector-Status-History-review1")
            && n(&reply, 1)? == 1
            && f(&reply, 2)? == &V::Bytes(hash(request_raw))
            && f(&reply, 3)? == f(&request, 4)?
            && bin(f(&reply, 4)?)? == trust.context
            && f(&reply, 5)? == &grant
            && n(&reply, 6)? == trust.status_epoch,
    )?;
    let rows = a(f(&reply, 7)?)?;
    need(!rows.is_empty() && rows.len() <= 256 && rows.first() == Some(base))?;
    let entries = a(f(&reply, 8)?)?;
    need(entries.len() <= 64)?;
    let mut artifacts = BTreeMap::new();
    let mut withdrawals = BTreeMap::new();
    let mut order = Vec::new();
    for entry in entries {
        exact(entry, 2)?;
        let wire = b(f(entry, 1)?)?;
        let (reference, value) = withdrawal(wire, trust, &grant)?;
        need(reference == codec::encode(f(entry, 0)?) && !artifacts.contains_key(&reference))?;
        if let Some(old) = prior.get(&reference) {
            need(old == wire)?;
        } else {
            need(n(&value, 8)? <= upper && upper < n(&value, 9)?)?;
        }
        if let Some(old) = revisions.insert(n(&value, 5)?, reference.clone()) {
            if old != reference {
                return Err(STATUS_CONFLICT);
            }
        }
        order.push(reference.clone());
        artifacts.insert(reference.clone(), wire.to_vec());
        withdrawals.insert(reference, value);
    }
    need(order.windows(2).all(|w| w[0] < w[1]))?;
    let mut known: BTreeSet<_> = prior.keys().cloned().collect();
    let mut used = BTreeSet::new();
    let mut previous: Option<&V> = None;
    for row in rows {
        let (effective, future) = status_row(row)?;
        let all: BTreeSet<_> = effective.union(&future).cloned().collect();
        if let Some(old) = previous {
            need(
                codec::uint(&a(old)?[0])?.checked_add(1) == Some(codec::uint(&a(row)?[0])?)
                    && codec::uint(&a(row)?[1])? >= codec::uint(&a(old)?[1])?
                    && old_effective.is_subset(&effective)
                    && old_future.is_subset(&all),
            )?;
        }
        for reference in &all {
            let value = withdrawals
                .get(reference)
                .ok_or("missing status artifact")?;
            need((n(value, 7)? <= codec::uint(&a(row)?[1])?) == effective.contains(reference))?;
            if known.insert(reference.clone()) {
                let old = previous.ok_or("new withdrawal in retained row")?;
                need(
                    n(value, 5)? == codec::uint(&a(row)?[0])?
                        && f(value, 6)? == &status_commitment(old, trust)?,
                )?;
            }
        }
        used.extend(all);
        previous = Some(row);
        old_effective = effective;
        old_future = future;
    }
    need(used == artifacts.keys().cloned().collect())?;
    let row = previous.ok_or("empty history")?;
    fresh(
        n(&reply, 9)?,
        n(&reply, 10)?,
        codec::uint(&a(row)?[1])?,
        lower,
        upper,
        trust.status.not_before,
    )?;
    Ok(RetainedStatus {
        row: row.clone(),
        artifacts: artifacts.into_iter().collect(),
    })
}
pub fn verify(
    request_raw: &[u8],
    response_raw: &[u8],
    trust: &SuppliedPairTrust,
    retained: &BTreeMap<[u8; 32], Option<Vec<u8>>>,
    status: &RetainedStatus,
    retained_digest: [u8; 32],
    retained_state: Option<&[u8]>,
    lower: u64,
    upper: u64,
    status_unavailable: bool,
) -> Result<PairedEvidence> {
    need(
        !status_unavailable
            && request_raw.len() <= 4096
            && response_raw.len() <= 65536
            && lower <= upper
            && upper - lower <= 2,
    )?;
    utc(lower)?;
    utc(upper)?;
    let scope = &trust.scope;
    exact(scope, 5)?;
    for k in [0, 1, 3] {
        bin(f(scope, k)?)?;
    }
    let V::Text(gateway) = f(scope, 2)? else {
        return Err("gateway");
    };
    crate::anchor::Binding::supplied(trust.cid, trust.context, [0; 32], [0; 32], gateway)
        .map_err(|_| "gateway text64")?;
    let V::Text(profile) = f(scope, 4)? else {
        return Err("profile");
    };
    need(!profile.is_empty() && profile.len() <= 64)?;
    let grant = &trust.grant;
    exact(grant, 10)?;
    need(
        f(grant, 0)? == &text("NBSR-Connector-Publisher-Grant-draft1")
            && n(grant, 1)? == 1
            && (1..=64).contains(&b(f(grant, 2)?)?.len())
            && f(grant, 4)? == scope
            && n(grant, 8)? > 0
            && b(f(grant, 9)?)? == trust.status.kid,
    )?;
    let publisher_key: [u8; 32] = bin(f(grant, 3)?)?.try_into().map_err(|_| "key")?;
    need(
        publisher_key != trust.status.key
            && trust.status_epoch > 0
            && (1..=64).contains(&trust.status.kid.len())
            && trust.status.not_before < trust.status.expires,
    )?;
    utc(trust.status.expires)?;
    let begin = n(grant, 6)?;
    let end = n(grant, 7)?;
    utc(begin)?;
    utc(end)?;
    need(
        begin < end
            && end - begin <= 86400
            && begin <= lower
            && upper < end
            && trust.status.not_before <= lower
            && upper < trust.status.expires,
    )?;
    let domains = a(f(grant, 5)?)?;
    need(
        !domains.is_empty()
            && domains.len() <= 16
            && domains.len() == trust.sources.len()
            && trust.sources.keys().eq(retained.keys())
            && trust.sources.contains_key(&trust.status_domain),
    )?;
    for (domain, (key, s)) in domains.iter().zip(&trust.sources) {
        need(
            bin(domain)? == key
                && s.domain == *key
                && s.cid == trust.cid
                && V::Bytes(s.scope.to_vec()) == h(scope),
        )?;
    }
    let request = codec::decode_value(request_raw)?;
    exact(&request, 7)?;
    need(
        f(&request, 0)? == &text("NBSR-Connector-Currentness-Request-review1")
            && n(&request, 1)? == 1
            && bin(f(&request, 2)?)? == trust.context
            && f(&request, 3)? == scope
            && bin(f(&request, 5)?)? == retained_digest,
    )?;
    bin(f(&request, 4)?)?;
    let mut heads = Vec::new();
    for (domain, s) in &trust.sources {
        let (epoch, size, root) = if let Some(wire) = &retained[domain] {
            source::authenticated_head(wire, s)?
        } else {
            (s.epoch, s.initial_size, V::Bytes(s.initial_root.to_vec()))
        };
        heads.push(V::Array(vec![
            V::Bytes(domain.to_vec()),
            V::Uint(epoch),
            V::Uint(size),
            root,
        ]));
    }
    need(f(&request, 6)? == &V::Array(heads.clone()))?;
    let pair = codec::decode_value(response_raw)?;
    let pair = a(&pair)?;
    need(pair.len() == 2)?;
    let publisher = source::signed(
        b(&pair[0])?,
        &SuppliedRole {
            kid: b(f(grant, 2)?)?.to_vec(),
            key: publisher_key,
            not_before: begin,
            expires: end,
        },
    )?;
    let status_wire = source::signed(b(&pair[1])?, &trust.status)?;
    exact(&publisher, 11)?;
    exact(&status_wire, 14)?;
    need(
        f(&publisher, 0)? == &text("NBSR-Connector-Currentness-Response-review1")
            && f(&status_wire, 0)? == &text("NBSR-Connector-Publisher-Status-review1"),
    )?;
    let grant_digest = h(grant);
    for value in [&publisher, &status_wire] {
        need(
            n(value, 1)? == 1
                && bin(f(value, 2)?)? == trust.context
                && bin(f(value, 3)?)? == hash(request_raw)
                && f(value, 4)? == f(&request, 4)?
                && f(value, 5)? == &grant_digest,
        )?;
    }
    let state = f(&publisher, 6)?;
    exact(state, 6)?;
    need(f(state, 0)? == scope)?;
    let state_digest = h(&V::Array(vec![
        text("NBSR-Connector-Currentness-State-draft1"),
        V::Uint(1),
        V::Bytes(trust.context.to_vec()),
        state.clone(),
    ]));
    need(f(&publisher, 7)? == &state_digest && f(&status_wire, 6)? == &state_digest)?;
    let entries = a(f(state, 1)?)?;
    need(entries.len() <= 64)?;
    let mut artifacts = BTreeMap::new();
    let mut order = Vec::new();
    for artifact in entries {
        exact(artifact, 2)?;
        let reference = refs(&V::Array(vec![f(artifact, 0)?.clone()]))?
            .into_iter()
            .next()
            .ok_or("reference")?;
        need(
            artifacts
                .insert(reference.clone(), b(f(artifact, 1)?)?.to_vec())
                .is_none(),
        )?;
        order.push(reference);
    }
    need(order.windows(2).all(|w| w[0] < w[1]))?;
    for k in [3, 4, 5] {
        need(
            refs(f(state, k)?)?
                .iter()
                .all(|r| artifacts.contains_key(r)),
        )?;
    }
    let coverage = a(f(state, 2)?)?;
    let proofs = a(f(&publisher, 10)?)?;
    need(coverage.len() == heads.len() && proofs.len() == heads.len())?;
    need(
        f(&status_wire, 13)?
            == &h(&V::Array(vec![
                text("NBSR-Connector-Consistency-Proofs-review1"),
                V::Uint(1),
                V::Array(proofs.to_vec()),
            ])),
    )?;
    let mut wires = BTreeMap::new();
    let mut paths = BTreeMap::new();
    for (((domain, _), row), (proof, head)) in trust
        .sources
        .iter()
        .zip(coverage)
        .zip(proofs.iter().zip(&heads))
    {
        exact(row, 7)?;
        need(bin(f(row, 0)?)? == domain)?;
        bin(f(row, 1)?)?;
        n(row, 2)?;
        n(row, 3)?;
        bin(f(row, 4)?)?;
        utc(n(row, 5)?)?;
        let rr = refs(f(row, 6)?)?;
        need(rr.iter().all(|r| artifacts.contains_key(r)))?;
        let mut cuts = Vec::new();
        for r in &rr {
            let decoded = codec::decode_value(r)?;
            let refparts = a(&decoded)?;
            if refparts[0] == text("connector-authority-contract-review1")
                && refparts[1] == V::Uint(1)
            {
                cuts.push(r);
            }
        }
        need(cuts.len() == 1)?;
        wires.insert(*domain, artifacts[cuts[0]].clone());
        let p = a(proof)?;
        need(p.len() == 7 && &p[..4] == a(head)?)?;
        codec::uint(&p[4])?;
        bin(&p[5])?;
        paths.insert(
            *domain,
            a(&p[6])?
                .iter()
                .map(|p| Ok(bin(p)?.to_vec()))
                .collect::<Result<Vec<_>>>()?,
        );
    }
    let checked = source::verify_set(&trust.sources, &wires, retained, &paths, lower, upper)?;
    let mut expires = n(&publisher, 9)?
        .min(n(&status_wire, 11)?)
        .min(end)
        .min(trust.status.expires);
    let mut minimum = u64::MAX;
    let mut maximum = 0;
    for (((domain, s), row), proof) in trust.sources.iter().zip(coverage).zip(proofs) {
        let cut = &checked[domain];
        let body = cut.body();
        for k in [11, 12, 13] {
            need(refs(f(body, k)?)?.iter().all(|r| artifacts.contains_key(r)))?;
        }
        need(
            refs(f(body, 12)?)?.is_subset(&refs(f(state, 3)?)?)
                && refs(f(body, 13)?)?.is_subset(&refs(f(state, 4)?)?),
        )?;
        let cose = codec::decode_value(&cut.wire()[1..])?;
        let payload = b(&a(&cose)?[2])?;
        let reference = codec::encode(&V::Array(vec![
            text("connector-authority-contract-review1"),
            V::Uint(1),
            V::Bytes(hash(payload)),
        ]));
        need(refs(f(row, 6)?)?.contains(&reference))?;
        need(
            bin(f(row, 1)?)? == s.source
                && n(row, 2)? == n(body, 6)?
                && n(row, 3)? == n(body, 7)?
                && f(row, 4)? == &h(body)
                && n(row, 5)? == n(body, 8)?,
        )?;
        let p = a(proof)?;
        need(p[4] == *f(body, 9)? && p[5] == *f(body, 10)?)?;
        let covered = n(body, 8)?;
        minimum = minimum.min(covered);
        maximum = maximum.max(covered);
        expires = expires
            .min(cut.expires())
            .min(s.cut.expires)
            .min(covered + 30);
    }
    let (commitment, effects) = status_effects(status, trust, &grant_digest)?;
    let row = a(&status.row)?;
    need(
        n(&status_wire, 7)? == codec::uint(&row[0])?
            && f(&status_wire, 8)? == &commitment
            && n(&status_wire, 9)? == codec::uint(&row[1])?
            && n(&status_wire, 9)? == n(checked[&trust.status_domain].body(), 8)?
            && f(&status_wire, 12)? == &text("authorized"),
    )?;
    for (reference, effective) in effects {
        need(upper < effective && refs(f(state, 4)?)?.contains(&reference))?;
        let retained = status
            .artifacts
            .iter()
            .find(|(r, _)| r == &reference)
            .ok_or("missing retained effect")?;
        need(artifacts.get(&reference) == Some(&retained.1))?;
        expires = expires.min(effective);
    }
    fresh(
        n(&publisher, 8)?,
        n(&publisher, 9)?,
        minimum,
        lower,
        upper,
        begin,
    )?;
    need(n(&publisher, 8)? >= maximum)?;
    fresh(
        n(&status_wire, 10)?,
        n(&status_wire, 11)?,
        n(&status_wire, 9)?,
        lower,
        upper,
        trust.status.not_before,
    )?;
    if retained.iter().all(|(d, old)| old.as_ref() == wires.get(d)) {
        need(retained_state == Some(codec::encode(state).as_slice()))?;
    }
    Ok(PairedEvidence {
        state: state.clone(),
        digest: state_digest,
        cuts: wires,
        expires,
    })
}
