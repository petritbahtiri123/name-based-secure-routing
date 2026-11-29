//! Closed, signed local commissioning fixture. No runtime trust or READY result.
#![cfg(test)]
use crate::{
    codec::{self, Result, Value as V},
    signature,
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
pub const PROFILE: &str = "connector-commissioning-local-test-v1";
pub const PROFILE_WITH_ALLOWLISTS: &str = "connector-commissioning-local-test-v2";
fn need(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err("bootstrap contract rejected")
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
fn t(v: &str) -> V {
    V::Text(v.into())
}
fn text(v: &V) -> Result<&str> {
    if let V::Text(t) = v {
        Ok(t)
    } else {
        Err("text")
    }
}
fn h(raw: &[u8]) -> [u8; 32] {
    Sha256::digest(raw).into()
}
fn digest(v: &V) -> V {
    V::Bytes(h(&codec::encode(v)).to_vec())
}
fn exact(v: &V, len: usize) -> Result<()> {
    let m = codec::map(v)?;
    need(m.len() == len && (0..len as u64).all(|k| m.contains_key(&k)))
}
fn utc(v: &V) -> Result<u64> {
    let n = codec::uint(v)?;
    need(n <= 253402300799)?;
    Ok(n)
}
fn refs(v: &V) -> Result<()> {
    let list = a(v)?;
    need(list.len() <= 64)?;
    let mut previous = None;
    for r in list {
        let parts = a(r)?;
        need(parts.len() == 3)?;
        let name = text(&parts[0])?;
        need(!name.is_empty() && name.len() <= 64)?;
        codec::uint(&parts[1])?;
        bin(&parts[2])?;
        let raw = codec::encode(r);
        need(previous.as_ref().is_none_or(|p| p < &raw))?;
        previous = Some(raw);
    }
    Ok(())
}
fn https_origin(origin: &str) -> Result<()> {
    need(origin.is_ascii() && !origin.bytes().any(|c| c.is_ascii_whitespace() || c < 32))?;
    let authority = origin
        .strip_prefix("https://")
        .ok_or("HTTPS origin required")?;
    need(!authority.is_empty() && !authority.contains(['/', '?', '#', '@', '\\']))?;
    let port = if let Some(ip) = authority.strip_prefix('[') {
        let (host, tail) = ip.split_once(']').ok_or("IPv6 authority")?;
        host.parse::<std::net::Ipv6Addr>()
            .map_err(|_| "IPv6 authority")?;
        if tail.is_empty() {
            None
        } else {
            Some(tail.strip_prefix(':').ok_or("port")?)
        }
    } else {
        let (host, port) = authority
            .split_once(':')
            .map_or((authority, None), |(h, p)| (h, Some(p)));
        need(
            !host.is_empty()
                && host
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-')),
        )?;
        port
    };
    if let Some(port) = port {
        need(
            !port.is_empty()
                && port.bytes().all(|b| b.is_ascii_digit())
                && port.parse::<u16>().is_ok_and(|n| n > 0),
        )?;
    }
    Ok(())
}
/// Pins and verification key must be supplied independently of the package.
pub struct SuppliedApproval {
    pub package_digest: [u8; 32],
    pub approval_digest: [u8; 32],
    pub cid: [u8; 32],
    pub namespace: [u8; 32],
    pub scope: V,
    pub references: BTreeMap<String, (String, [u8; 32])>,
    pub commissioner: [u8; 32],
}
pub struct CommissioningEvidence<'a> {
    pub approval: &'a [u8],
    pub approval_signature: &'a [u8],
    pub delivery_signature: &'a [u8],
    pub references: &'a BTreeMap<String, Vec<u8>>,
    pub leaves: &'a BTreeMap<[u8; 32], Vec<u8>>,
}
pub struct VerifiedCommissioning {
    raw: Vec<u8>,
    body: V,
    context: [u8; 32],
    genesis: [u8; 32],
    source_allowlists: Option<BTreeMap<[u8; 32], BTreeSet<(String, u64)>>>,
}
impl VerifiedCommissioning {
    pub(crate) fn source_allowlists(&self) -> Option<&BTreeMap<[u8; 32], BTreeSet<(String, u64)>>> {
        self.source_allowlists.as_ref()
    }
    pub fn body(&self) -> &V {
        &self.body
    }
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }
    pub fn context(&self) -> [u8; 32] {
        self.context
    }
    pub fn genesis(&self) -> [u8; 32] {
        self.genesis
    }
}

/// Local first-import journal. The separate custody store is a named fixture
/// for the namespace reservation outside Connector backup, not real custody.
pub struct Import {
    local: crate::storage::History,
    custody: crate::storage::History,
}
impl Import {
    pub fn new(local: crate::storage::History, custody: crate::storage::History) -> Self {
        Self { local, custody }
    }
    pub fn prepare_first(
        &mut self,
        checked: &crate::genesis_provider::VerifiedBootstrap,
    ) -> crate::storage::Result<()> {
        let checked = checked.commissioned();
        use crate::storage::Slot;
        let namespace = f(&checked.body, 12)?.clone();
        let package_hash = V::Bytes(h(&checked.raw).to_vec());
        let custody = &mut self.custody;
        self.local.exclusive(|tx| {
            need(tx.read(Slot::Primary)?.is_none() && tx.read(Slot::Watermark)?.is_none())?;
            let record = V::Map(
                vec![
                    t("NBSR-Connector-Bootstrap-Local1"),
                    t("VALIDATED_PENDING"),
                    V::Bytes(checked.raw.clone()),
                    V::Bytes(checked.context.to_vec()),
                    V::Bytes(checked.genesis.to_vec()),
                    package_hash.clone(),
                ]
                .into_iter()
                .enumerate()
                .map(|(i, v)| (i as u64, v))
                .collect(),
            );
            let raw = codec::encode(&record);
            codec::decode_authority_value(&raw)?;
            custody.exclusive(|external| {
                need(
                    external.read(Slot::Primary)?.is_none()
                        && external.read(Slot::Watermark)?.is_none(),
                )?;
                external.replace(
                    Slot::Primary,
                    &codec::encode(&V::Array(vec![namespace, package_hash.clone()])),
                )
            })?;
            tx.replace(Slot::Primary, &raw)
        })
    }
    pub fn commit(
        &mut self,
        checked: &crate::genesis_provider::VerifiedBootstrap,
        persist: impl FnOnce(&VerifiedCommissioning) -> crate::storage::Result<()>,
    ) -> crate::storage::Result<()> {
        let checked = checked.commissioned();
        use crate::storage::Slot;
        self.local.exclusive(|tx| {
            let raw = tx
                .read(Slot::Primary)?
                .ok_or("missing bootstrap record; explicit recovery required")?;
            let mut record = codec::decode_authority_value(&raw)?;
            exact(&record, 6)?;
            need(
                f(&record, 0)? == &t("NBSR-Connector-Bootstrap-Local1")
                    && b(f(&record, 2)?)? == checked.raw
                    && bin(f(&record, 3)?)? == checked.context
                    && bin(f(&record, 4)?)? == checked.genesis
                    && bin(f(&record, 5)?)? == h(&checked.raw),
            )?;
            let references = codec::encode(f(&checked.body, 6)?);
            if f(&record, 1)? == &t("COMMITTED_BLOCKED") {
                need(tx.read(Slot::Watermark)?.as_deref() == Some(&references))?;
                return Ok(());
            }
            need(f(&record, 1)? == &t("VALIDATED_PENDING") && tx.read(Slot::Watermark)?.is_none())?;
            persist(checked)?;
            if let V::Map(m) = &mut record {
                m.insert(1, t("COMMITTED_BLOCKED"));
            }
            let raw = codec::encode(&record);
            codec::decode_authority_value(&raw)?;
            tx.replace(Slot::Primary, &raw)?;
            tx.replace(Slot::Watermark, &references)
        })
    }
}
pub fn verify(
    raw: &[u8],
    approval: &SuppliedApproval,
    evidence: &CommissioningEvidence<'_>,
    profile: &str,
) -> Result<VerifiedCommissioning> {
    need(
        matches!(profile, PROFILE | PROFILE_WITH_ALLOWLISTS) && h(raw) == approval.package_digest,
    )?;
    let body = codec::decode_authority_value(raw)?;
    exact(&body, 17)?;
    need(
        f(&body, 0)? == &t("NBSR-Connector-Bootstrap-review1")
            && n(&body, 1)? == 1
            && bin(f(&body, 2)?)? == approval.cid
            && n(&body, 3)? == 1
            && f(&body, 4)? == &V::Null
            && f(&body, 5)? == &approval.scope
            && bin(f(&body, 12)?)? == approval.namespace
            && bin(f(&body, 15)?)? == approval.approval_digest
            && f(&body, 16)? == &t("connector-currentness-wrapper-review1"),
    )?;
    let V::TextMap(reference_map) = f(&body, 6)? else {
        return Err("reference map");
    };
    need(
        approval.references.len() == 3
            && reference_map.len() == 3
            && evidence.references.keys().eq(reference_map.keys()),
    )?;
    let mut logical_names = BTreeSet::new();
    for name in [
        "registration_authority_ref",
        "registration_policy_ref",
        "trust_ref",
    ] {
        let (logical, expected) = approval
            .references
            .get(name)
            .ok_or("missing reference pin")?;
        need(!logical.is_empty() && logical.len() <= 256 && logical_names.insert(logical))?;
        need(
            reference_map.get(name)
                == Some(&V::Array(vec![t(logical), V::Bytes(expected.to_vec())])),
        )?;
        let content = evidence
            .references
            .get(name)
            .ok_or("missing reference bytes")?;
        need(
            h(content) == *expected
                && content
                    == &codec::encode(&V::Array(vec![
                        t("LOCAL-TEST-REFERENCE"),
                        t(name),
                        f(&body, 2)?.clone(),
                        approval.scope.clone(),
                    ])),
        )?;
    }
    let scope = &approval.scope;
    exact(scope, 5)?;
    for k in [0, 1, 3] {
        bin(f(scope, k)?)?;
    }
    crate::anchor::Binding::supplied(
        approval.cid,
        [0; 32],
        approval.namespace,
        [0; 32],
        text(f(scope, 2)?)?,
    )
    .map_err(|_| "gateway")?;
    need(!text(f(scope, 4)?)?.is_empty() && text(f(scope, 4)?)?.len() <= 64)?;
    let seed = f(&body, 11)?;
    exact(seed, 4)?;
    let status = a(f(seed, 3)?)?;
    need(status.len() == 4)?;
    bin(&status[0])?;
    need(codec::uint(&status[1])? > 0 && status[2] == V::Uint(1))?;
    utc(&status[3])?;
    let floors = a(f(seed, 0)?)?;
    need(floors.len() <= 16)?;
    let mut floor_domains = Vec::new();
    for floor in floors {
        let r = a(floor)?;
        need(r.len() == 4)?;
        bin(&r[0])?;
        bin(&r[3])?;
        need(codec::uint(&r[1])? > 0 && r[0] != status[0])?;
        codec::uint(&r[2])?;
        floor_domains.push(codec::encode(&r[0]));
    }
    need(floor_domains.windows(2).all(|w| w[0] < w[1]))?;
    refs(f(seed, 1)?)?;
    refs(f(seed, 2)?)?;
    let scope_digest = digest(scope);
    let roles = a(f(&body, 10)?)?;
    need(!roles.is_empty() && roles.len() <= 64)?;
    let mut by_digest = BTreeMap::new();
    let mut order = Vec::new();
    for role in roles {
        let r = a(role)?;
        need(r.len() == 9)?;
        let name = text(&r[0])?;
        need(!name.is_empty() && name.len() <= 64 && (1..=64).contains(&b(&r[1])?.len()))?;
        for k in 2..=5 {
            bin(&r[k])?;
        }
        need(r[5] == scope_digest && utc(&r[6])? < utc(&r[7])?)?;
        refs(&V::Array(vec![r[8].clone()]))?;
        order.push(codec::encode(role));
        by_digest.insert(h(&codec::encode(role)), r);
    }
    need(order.windows(2).all(|w| w[0] < w[1]))?;
    let sources = a(f(&body, 7)?)?;
    need(!sources.is_empty() && sources.len() <= 16 && sources.len() == floors.len())?;
    let mut domains = Vec::new();
    for (source, floor) in sources.iter().zip(floors) {
        let s = a(source)?;
        need(s.len() == 9)?;
        for k in [0, 1, 3, 4, 5, 6, 8] {
            bin(&s[k])?;
        }
        need(codec::uint(&s[2])? > 0 && s[4] == scope_digest)?;
        codec::uint(&s[7])?;
        let cut = by_digest
            .get(&<[u8; 32]>::try_from(bin(&s[5])?).map_err(|_| "role")?)
            .ok_or("cut role")?;
        let acceptance = by_digest
            .get(&<[u8; 32]>::try_from(bin(&s[6])?).map_err(|_| "role")?)
            .ok_or("acceptance role")?;
        need(
            cut[0] == t("source-cut")
                && acceptance[0] == t("source-acceptance")
                && cut[2] != acceptance[2],
        )?;
        let floor = a(floor)?;
        need(floor[0] == s[0] && floor[1] == s[2])?;
        domains.push(s[0].clone());
    }
    need(
        domains
            .windows(2)
            .all(|w| codec::encode(&w[0]) < codec::encode(&w[1])),
    )?;
    let artifacts = a(f(&body, 8)?)?;
    need(!artifacts.is_empty() && artifacts.len() <= 64)?;
    let mut artifact_refs = Vec::new();
    for artifact in artifacts {
        exact(artifact, 2)?;
        need(!b(f(artifact, 1)?)?.is_empty())?;
        artifact_refs.push(f(artifact, 0)?.clone());
    }
    refs(&V::Array(artifact_refs))?;
    let grant = f(&body, 9)?;
    exact(grant, 10)?;
    need(
        f(grant, 0)? == &t("NBSR-Connector-Publisher-Grant-draft1")
            && n(grant, 1)? == 1
            && (1..=64).contains(&b(f(grant, 2)?)?.len())
            && f(grant, 4)? == scope
            && f(grant, 5)? == &V::Array(domains)
            && n(grant, 8)? > 0
            && (1..=64).contains(&b(f(grant, 9)?)?.len()),
    )?;
    bin(f(grant, 3)?)?;
    let start = utc(f(grant, 6)?)?;
    let end = utc(f(grant, 7)?)?;
    need(start < end && end - start <= 86400)?;
    let publisher: Vec<_> = by_digest
        .values()
        .filter(|r| {
            r[0] == t("publisher") && &r[1] == f(grant, 2).unwrap() && &r[2] == f(grant, 3).unwrap()
        })
        .collect();
    let status_roles: Vec<_> = by_digest
        .values()
        .filter(|r| r[0] == t("status") && &r[1] == f(grant, 9).unwrap())
        .collect();
    need(publisher.len() == 1 && status_roles.len() == 1 && publisher[0][2] != status_roles[0][2])?;
    for r in [publisher[0], status_roles[0]] {
        need(utc(&r[6])? <= start && end <= utc(&r[7])?)?;
    }
    need(by_digest.values().any(|r| r[0] == t("recovery-anchor")))?;
    let clock = f(&body, 13)?;
    exact(clock, 9)?;
    need(f(clock, 0)? == &t("NBSR-Connector-Clock-Policy-review1"))?;
    for (k, v) in [(1, 1), (2, 2000000), (3, 1000000), (4, 250000)] {
        need(n(clock, k)? == v)?;
    }
    need(n(clock, 5)? > 0 && n(clock, 5)? < 1000000000)?;
    let times = a(f(clock, 6)?)?;
    need(!times.is_empty())?;
    let mut time_order = Vec::new();
    for v in times {
        bin(v)?;
        time_order.push(codec::encode(v));
    }
    need(time_order.windows(2).all(|w| w[0] < w[1]))?;
    let initial: [u8; 32] = bin(f(clock, 7)?)?.try_into().map_err(|_| "initial role")?;
    bin(f(clock, 8)?)?;
    need(
        by_digest
            .get(&initial)
            .is_some_and(|r| r[0] == t("initial-time")),
    )?;
    let endpoints = a(f(&body, 14)?)?;
    need(endpoints.len() == 3)?;
    let mut names = BTreeSet::new();
    for endpoint in endpoints {
        let e = a(endpoint)?;
        need(e.len() == 4)?;
        bin(&e[3])?;
        names.insert(text(&e[0])?);
        let origin = text(&e[1])?;
        let path = text(&e[2])?;
        https_origin(origin)?;
        need(
            path.is_ascii()
                && path.starts_with('/')
                && !path.starts_with("//")
                && !path.bytes().any(|c| c.is_ascii_whitespace() || c < 32)
                && !path.contains(['?', '#', '\\']),
        )?;
    }
    need(names == BTreeSet::from(["distribution", "recovery", "status"]))?;
    let mut approved = codec::map(&body)?.clone();
    approved.remove(&15);
    let expected = codec::encode(&V::Array(vec![
        t("LOCAL-TEST-COMMISSIONING-APPROVAL"),
        V::Map(approved),
    ]));
    need(evidence.approval == expected && h(evidence.approval) == approval.approval_digest)?;
    signature::verify_exact(
        evidence.approval_signature,
        &expected,
        b"commissioner",
        &approval.commissioner,
    )?;
    let delivery = codec::encode(&V::Array(vec![
        t("LOCAL-TEST-PACKAGE-DELIVERY"),
        V::Bytes(approval.package_digest.to_vec()),
        V::Bytes(approval.approval_digest.to_vec()),
    ]));
    signature::verify_exact(
        evidence.delivery_signature,
        &delivery,
        b"commissioner",
        &approval.commissioner,
    )?;
    need(evidence.leaves.len() <= 128)?;
    let mut used = BTreeSet::new();
    let mut leaf = |reference: &V, value: V| -> Result<()> {
        let key: [u8; 32] = bin(reference)?.try_into().map_err(|_| "evidence ref")?;
        let raw = evidence
            .leaves
            .get(&key)
            .ok_or("missing commissioning evidence")?;
        need(h(raw) == key && raw == &codec::encode(&value))?;
        used.insert(key);
        Ok(())
    };
    let mut source_allowlists = if profile == PROFILE_WITH_ALLOWLISTS {
        Some(BTreeMap::new())
    } else {
        None
    };
    for source in sources {
        let s = a(source)?;
        let mut contract = vec![
            t("LOCAL-TEST-SOURCE-CONTRACT"),
            f(&body, 2)?.clone(),
            s[0].clone(),
            s[1].clone(),
            s[2].clone(),
            s[4].clone(),
        ];
        if let Some(allowlists) = &mut source_allowlists {
            let key: [u8; 32] = bin(&s[3])?
                .try_into()
                .map_err(|_| "source contract reference")?;
            let value = codec::decode_value(
                evidence
                    .leaves
                    .get(&key)
                    .ok_or("source contract evidence")?,
            )?;
            let fields = a(&value)?;
            need(fields.len() == 7)?;
            let rows = a(&fields[6])?;
            need((1..=64).contains(&rows.len()))?;
            let mut allowed = BTreeSet::new();
            let mut order = Vec::new();
            for row in rows {
                let r = a(row)?;
                need(r.len() == 2)?;
                let V::Text(name) = &r[0] else {
                    return Err("source profile");
                };
                need(
                    !name.is_empty()
                        && name.len() <= 64
                        && allowed.insert((name.clone(), codec::uint(&r[1])?)),
                )?;
                order.push(codec::encode(row));
            }
            need(order.windows(2).all(|w| w[0] < w[1]))?;
            contract[0] = t("LOCAL-TEST-SOURCE-CONTRACT-V2");
            contract.push(fields[6].clone());
            allowlists.insert(
                bin(&s[0])?.try_into().map_err(|_| "source domain")?,
                allowed,
            );
        }
        leaf(&s[3], V::Array(contract))?;
    }
    for role in roles {
        let r = a(role)?;
        let reference = a(&r[8])?;
        need(reference[0] == t("local-commissioning-fixture") && reference[1] == V::Uint(1))?;
        let mut assigned = Vec::new();
        for source in sources {
            let s = a(source)?;
            if s[5] == digest(role) || s[6] == digest(role) {
                assigned.push(V::Array(s[..5].to_vec()));
            }
        }
        leaf(
            &reference[2],
            V::Array(vec![
                t("LOCAL-TEST-ROLE-ELIGIBILITY"),
                f(&body, 2)?.clone(),
                V::Array(r[..8].to_vec()),
                V::Array(assigned),
            ]),
        )?;
    }
    for identity in times {
        leaf(
            identity,
            V::Array(vec![
                t("LOCAL-TEST-TIME-SOURCE"),
                f(&body, 2)?.clone(),
                t("simulated-clock"),
            ]),
        )?;
    }
    leaf(
        f(clock, 8)?,
        V::Array(vec![
            t("LOCAL-TEST-OSCILLATOR"),
            f(&body, 2)?.clone(),
            f(clock, 5)?.clone(),
            f(clock, 6)?.clone(),
        ]),
    )?;
    need(used == evidence.leaves.keys().copied().collect())?;
    let context = h(&codec::encode(&V::Array(vec![
        t("NBSR-Connector-Provisioning-Context-draft1"),
        V::Uint(1),
        V::Bytes(raw.to_vec()),
    ])));
    let genesis = h(&codec::encode(&V::Array(vec![
        t("NBSR-Connector-Anchor-Genesis-review1"),
        V::Uint(1),
        V::Bytes(context.to_vec()),
        seed.clone(),
    ])));
    Ok(VerifiedCommissioning {
        raw: raw.to_vec(),
        body,
        context,
        genesis,
        source_allowlists,
    })
}
