//! Native R1.1 source-cut verification under explicitly supplied fixture roles.
//! Signed coverage is not governing authorization or a registration permit.
#![cfg(test)]
use crate::{
    codec::{self, Result, Value as V},
    signature,
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
fn need(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err("source contract rejected")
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
fn binary(v: &V) -> Result<&[u8]> {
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
#[derive(Clone)]
pub struct SuppliedRole {
    pub kid: Vec<u8>,
    pub key: [u8; 32],
    pub not_before: u64,
    pub expires: u64,
}
#[derive(Clone)]
pub struct SuppliedAssignment {
    pub cid: [u8; 32],
    pub scope: [u8; 32],
    pub domain: [u8; 32],
    pub source: [u8; 32],
    pub epoch: u64,
    pub cut: SuppliedRole,
    pub acceptance: SuppliedRole,
    pub allowlist: BTreeSet<(String, u64)>,
    pub initial_size: u64,
    pub initial_root: [u8; 32],
}
pub struct VerifiedCut {
    wire: Vec<u8>,
    body: V,
    signed: V,
}
impl VerifiedCut {
    pub fn body(&self) -> &V {
        &self.body
    }
    pub fn wire(&self) -> &[u8] {
        &self.wire
    }
    pub fn expires(&self) -> u64 {
        n(&self.signed, 5).expect("verified cut")
    }
}
fn refs(values: &V, assignment: &SuppliedAssignment) -> Result<Vec<Vec<u8>>> {
    let values = a(values)?;
    need(values.len() <= 64)?;
    let mut refs = Vec::new();
    for value in values {
        let r = a(value)?;
        need(r.len() == 3)?;
        let V::Text(name) = &r[0] else {
            return Err("ref name");
        };
        binary(&r[2])?;
        need(
            assignment
                .allowlist
                .contains(&(name.clone(), codec::uint(&r[1])?)),
        )?;
        refs.push(codec::encode(value));
    }
    need(refs.windows(2).all(|w| w[0] < w[1]))?;
    Ok(refs)
}
pub(crate) fn signed(wire: &[u8], role: &SuppliedRole) -> Result<V> {
    signed_with_decoder(wire, role, codec::decode_value)
}
pub(crate) fn signed_authority(wire: &[u8], role: &SuppliedRole) -> Result<V> {
    signed_with_decoder(wire, role, codec::decode_authority_value)
}
fn signed_with_decoder(
    wire: &[u8],
    role: &SuppliedRole,
    decode: fn(&[u8]) -> Result<V>,
) -> Result<V> {
    need(wire.len() <= 65536 && wire.first() == Some(&0xd2))?;
    let outer = decode(&wire[1..])?;
    let fields = a(&outer)?;
    need(fields.len() == 4)?;
    let payload = b(&fields[2])?;
    signature::verify_exact(wire, payload, &role.kid, &role.key)?;
    decode(payload)
}
pub fn authenticated_head(wire: &[u8], s: &SuppliedAssignment) -> Result<(u64, u64, V)> {
    let c = cut(wire, s)?;
    Ok((n(&c.body, 6)?, n(&c.body, 9)?, f(&c.body, 10)?.clone()))
}
fn validate_assignment(s: &SuppliedAssignment) -> Result<()> {
    need(
        s.epoch > 0
            && !s.allowlist.is_empty()
            && s.allowlist.len() <= 64
            && (s.initial_size != 0 || s.initial_root.as_slice() == hash(&[])),
    )?;
    for role in [&s.cut, &s.acceptance] {
        need((1..=64).contains(&role.kid.len()) && role.not_before < role.expires)?;
        utc(role.expires)?;
    }
    need(s.cut.key != s.acceptance.key && s.cut.kid != s.acceptance.kid)?;
    need(
        s.allowlist
            .iter()
            .all(|(name, _)| !name.is_empty() && name.len() <= 64),
    )
}
fn cut(wire: &[u8], s: &SuppliedAssignment) -> Result<VerifiedCut> {
    validate_assignment(s)?;
    let signed = signed(wire, &s.cut)?;
    exact(&signed, 6)?;
    need(f(&signed, 0)? == &text("NBSR-Connector-Source-Cut-review1") && n(&signed, 1)? == 1)?;
    let body = f(&signed, 2)?.clone();
    exact(&body, 15)?;
    need(f(&body, 0)? == &text("NBSR-Connector-Source-Cut-Body-review1") && n(&body, 1)? == 1)?;
    for (k, value) in [(2, s.cid), (3, s.scope), (4, s.domain), (5, s.source)] {
        need(binary(f(&body, k)?)? == value)?;
    }
    need(n(&body, 6)? == s.epoch && n(&body, 7)? > 0 && f(&signed, 3)? == &h(&body))?;
    let covered = n(&body, 8)?;
    utc(covered)?;
    let size = n(&body, 9)?;
    binary(f(&body, 10)?)?;
    let issued = n(&signed, 4)?;
    let expires = n(&signed, 5)?;
    utc(issued)?;
    utc(expires)?;
    need(
        covered <= issued
            && issued < expires
            && expires <= issued + 30
            && expires <= covered + 30
            && s.cut.not_before <= issued
            && issued < s.cut.expires,
    )?;
    let own = codec::encode(&V::Array(vec![
        text("connector-authority-contract-review1"),
        V::Uint(1),
        h(&signed),
    ]));
    for k in [11, 12, 13] {
        let rs = refs(f(&body, k)?, s)?;
        need(!rs.contains(&own))?;
        if size == 0 {
            need(rs.is_empty())?;
        }
    }
    if size == 0 {
        need(binary(f(&body, 10)?)? == hash(&[]))?;
    }
    let deps = a(f(&body, 14)?)?;
    need(deps.len() <= 16)?;
    let mut domains = Vec::new();
    for dep in deps {
        let d = a(dep)?;
        need(d.len() == 3)?;
        let domain = binary(&d[0])?;
        need(domain != s.domain && codec::uint(&d[1])? > 0 && codec::uint(&d[2])? > 0)?;
        domains.push(domain);
    }
    need(domains.windows(2).all(|w| w[0] < w[1]))?;
    Ok(VerifiedCut {
        wire: wire.to_vec(),
        body,
        signed,
    })
}
fn node(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut v = vec![1];
    v.extend(a);
    v.extend(b);
    hash(&v)
}
pub fn consistency(
    old: u64,
    new: u64,
    old_root: &[u8],
    new_root: &[u8],
    path: &[Vec<u8>],
) -> Result<()> {
    need(
        new >= old
            && old_root.len() == 32
            && new_root.len() == 32
            && path.len() <= 64
            && path.iter().all(|p| p.len() == 32),
    )?;
    if old == 0 {
        return need(old_root == hash(&[]) && path.is_empty());
    }
    if old == new {
        return need(old_root == new_root && path.is_empty());
    }
    let (mut first, mut second) = (old - 1, new - 1);
    while first & 1 != 0 {
        first >>= 1;
        second >>= 1;
    }
    let mut used = 0;
    let mut oh = if old.is_power_of_two() {
        old_root.to_vec()
    } else {
        used = 1;
        path.first().ok_or("missing proof")?.clone()
    };
    let mut nh = oh.clone();
    while first != 0 {
        let sibling = path.get(used).ok_or("short proof")?;
        if first & 1 != 0 || first == second {
            oh = node(sibling, &oh);
            nh = node(sibling, &nh);
            while first != 0 && first & 1 == 0 {
                first >>= 1;
                second >>= 1;
            }
        } else if first < second {
            nh = node(&nh, sibling);
        }
        first >>= 1;
        second >>= 1;
        used += 1;
    }
    while second != 0 {
        nh = node(&nh, path.get(used).ok_or("short proof")?);
        second >>= 1;
        used += 1;
    }
    need(used == path.len() && oh == old_root && nh == new_root)
}
pub fn verify_cut(
    wire: &[u8],
    assignment: &SuppliedAssignment,
    retained: Option<&[u8]>,
    path: &[Vec<u8>],
    lower: u64,
    upper: u64,
) -> Result<VerifiedCut> {
    utc(lower)?;
    utc(upper)?;
    need(lower <= upper && upper - lower <= 2)?;
    let candidate = cut(wire, assignment)?;
    let body = &candidate.body;
    need(
        assignment.cut.not_before <= lower
            && upper < assignment.cut.expires
            && n(body, 8)? <= lower
            && upper - n(body, 8)? <= 5
            && n(&candidate.signed, 4)? <= upper
            && upper < n(&candidate.signed, 5)?,
    )?;
    let (size, root) = if let Some(raw) = retained {
        let old = cut(raw, assignment)?;
        need(n(body, 7)? >= n(&old.body, 7)? && n(body, 8)? >= n(&old.body, 8)?)?;
        if n(body, 7)? == n(&old.body, 7)? {
            need(wire == raw)?;
        }
        (n(&old.body, 9)?, b(f(&old.body, 10)?)?.to_vec())
    } else {
        (assignment.initial_size, assignment.initial_root.to_vec())
    };
    consistency(size, n(body, 9)?, &root, b(f(body, 10)?)?, path)?;
    Ok(candidate)
}
/// Authenticate an acceptance under its distinct role and exact cut leaf.
/// The returned bytes are evidence, never governing authorization.
pub fn verify_acceptance(
    wire: &[u8],
    assignment: &SuppliedAssignment,
    cut_wire: &[u8],
    inclusion: &[Vec<u8>],
    lower: u64,
    upper: u64,
) -> Result<Vec<u8>> {
    // Reusing a cut is deliberate: consistency with a retained head belongs to
    // verify_cut/verify_set, while this gate proves the particular receipt leaf.
    let cut = verify_cut(cut_wire, assignment, Some(cut_wire), &[], lower, upper)?;
    let receipt = signed(wire, &assignment.acceptance)?;
    exact(&receipt, 11)?;
    need(
        f(&receipt, 0)? == &text("NBSR-Connector-Source-Acceptance-review1")
            && n(&receipt, 1)? == 1,
    )?;
    for (k, expected) in [
        (2, assignment.cid),
        (3, assignment.scope),
        (4, assignment.domain),
        (5, assignment.source),
    ] {
        need(binary(f(&receipt, k)?)? == expected)?;
    }
    let sequence = n(&receipt, 7)?;
    let size = n(&cut.body, 9)?;
    need(n(&receipt, 6)? == assignment.epoch && sequence > 0 && sequence <= size)?;
    refs(&V::Array(vec![f(&receipt, 8)?.clone()]), assignment)?;
    let accepted = n(&receipt, 9)?;
    utc(accepted)?;
    utc(n(&receipt, 10)?)?;
    need(
        assignment.acceptance.not_before <= accepted
            && accepted < assignment.acceptance.expires
            && accepted <= n(&cut.body, 8)?,
    )?;
    need(inclusion.len() <= 64 && inclusion.iter().all(|p| p.len() == 32))?;
    let payload = codec::encode(&receipt);
    let mut leaf = vec![0];
    leaf.extend(&payload);
    let mut digest = hash(&leaf);
    let (mut index, mut last, mut used) = (sequence - 1, size - 1, 0);
    while last > 0 {
        if index & 1 != 0 || index < last {
            let sibling = inclusion.get(used).ok_or("short inclusion proof")?;
            digest = if index & 1 != 0 {
                node(sibling, &digest)
            } else {
                node(&digest, sibling)
            };
            used += 1;
        }
        index >>= 1;
        last >>= 1;
    }
    need(used == inclusion.len() && digest == binary(f(&cut.body, 10)?)?)?;
    Ok(payload)
}
pub fn verify_set(
    assignments: &BTreeMap<[u8; 32], SuppliedAssignment>,
    wires: &BTreeMap<[u8; 32], Vec<u8>>,
    retained: &BTreeMap<[u8; 32], Option<Vec<u8>>>,
    paths: &BTreeMap<[u8; 32], Vec<Vec<u8>>>,
    lower: u64,
    upper: u64,
) -> Result<BTreeMap<[u8; 32], VerifiedCut>> {
    need(
        !assignments.is_empty()
            && assignments.len() <= 16
            && assignments.keys().eq(wires.keys())
            && assignments.keys().eq(retained.keys())
            && assignments.keys().eq(paths.keys()),
    )?;
    let mut cuts = BTreeMap::new();
    let first = assignments.values().next().ok_or("empty sources")?;
    let budget = codec::encode(&V::Array(vec![
        V::Array(wires.values().cloned().map(V::Bytes).collect()),
        V::Array(
            paths
                .values()
                .map(|p| V::Array(p.iter().cloned().map(V::Bytes).collect()))
                .collect(),
        ),
    ]));
    need(budget.len() <= 65536)?;
    for (domain, s) in assignments {
        need(domain == &s.domain && s.cid == first.cid && s.scope == first.scope)?;
        cuts.insert(
            *domain,
            verify_cut(
                &wires[domain],
                s,
                retained[domain].as_deref(),
                &paths[domain],
                lower,
                upper,
            )?,
        );
    }
    for cut in cuts.values() {
        for dep in a(f(&cut.body, 14)?)? {
            let d = a(dep)?;
            let key: [u8; 32] = binary(&d[0])?.try_into().map_err(|_| "domain")?;
            let other = cuts.get(&key).ok_or("missing dependency")?;
            need(
                n(&other.body, 6)? == codec::uint(&d[1])?
                    && n(&other.body, 7)? == codec::uint(&d[2])?,
            )?;
        }
    }
    Ok(cuts)
}
