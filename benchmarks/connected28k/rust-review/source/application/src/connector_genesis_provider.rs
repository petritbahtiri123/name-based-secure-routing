//! Native genesis composition under the closed development commissioning profile.
//! Uses the existing KAR/NOR/delegation verifier; negative evidence is not ignored.
#![cfg(test)]
use crate::{
    bootstrap,
    codec::{self, Result, Value as V},
    currentness, request_evidence,
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
fn need(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err("native genesis composition rejected")
    }
}
fn f(v: &V, k: u64) -> Result<&V> {
    codec::get(codec::map(v)?, k)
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
fn h(raw: &[u8]) -> [u8; 32] {
    Sha256::digest(raw).into()
}
fn hash(v: &V) -> V {
    V::Bytes(h(&codec::encode(v)).to_vec())
}
const PROFILE: &str = "connector-registration-development-v1";
fn expected(ctx: &request_evidence::Context<'_>) -> Result<BTreeMap<Vec<u8>, Vec<u8>>> {
    let mut expected = BTreeMap::new();
    for record in std::iter::once(&ctx.key).chain(ctx.chain.iter()) {
        let value = codec::decode_value(record.payload)?;
        let reference = V::Array(vec![
            V::Text(PROFILE.into()),
            f(&value, 1)?.clone(),
            V::Bytes(h(record.payload).to_vec()),
        ]);
        need(
            expected
                .insert(codec::encode(&reference), record.wire.to_vec())
                .is_none(),
        )?;
    }
    need(expected.len() == 3)?;
    Ok(expected)
}
fn artifacts(v: &V) -> Result<BTreeMap<Vec<u8>, Vec<u8>>> {
    let mut result = BTreeMap::new();
    let mut order = Vec::new();
    for artifact in a(v)? {
        let m = codec::map(artifact)?;
        need(m.len() == 2)?;
        let reference = codec::encode(f(artifact, 0)?);
        order.push(reference.clone());
        need(
            result
                .insert(reference, b(f(artifact, 1)?)?.to_vec())
                .is_none(),
        )?;
    }
    need(order.windows(2).all(|w| w[0] < w[1]))?;
    Ok(result)
}
fn binding(
    raw: &[u8],
    trust: &currentness::SuppliedPairTrust,
    required: &[[u8; 32]; 6],
) -> Result<V> {
    need(required.windows(2).all(|w| w[0] < w[1]) && trust.sources.keys().eq(required.iter()))?;
    let body = codec::decode_value(raw)?;
    codec::validate_body(codec::REQUEST, &body)?;
    let scope = V::Map(
        [
            (0, f(&body, 4)?.clone()),
            (1, f(&body, 3)?.clone()),
            (2, f(&body, 6)?.clone()),
            (3, f(&body, 8)?.clone()),
            (4, V::Text(PROFILE.into())),
        ]
        .into_iter()
        .collect(),
    );
    need(trust.scope == scope)?;
    Ok(body)
}
// Seal the independently supplied authority configuration, excluding only the
// advancing observation time. Later calls cannot substitute still-valid keys,
// signer metadata, domains or wider allowlists after commissioning.
fn role_value(r: &crate::source::SuppliedRole) -> V {
    V::Array(vec![
        V::Bytes(r.kid.clone()),
        V::Bytes(r.key.to_vec()),
        V::Uint(r.not_before),
        V::Uint(r.expires),
    ])
}
fn trust_digest(t: &currentness::SuppliedPairTrust) -> [u8; 32] {
    let sources = t
        .sources
        .iter()
        .map(|(key, s)| {
            V::Array(vec![
                V::Bytes(key.to_vec()),
                V::Bytes(s.cid.to_vec()),
                V::Bytes(s.scope.to_vec()),
                V::Bytes(s.domain.to_vec()),
                V::Bytes(s.source.to_vec()),
                V::Uint(s.epoch),
                role_value(&s.cut),
                role_value(&s.acceptance),
                V::Array(
                    s.allowlist
                        .iter()
                        .map(|(p, n)| V::Array(vec![V::Text(p.clone()), V::Uint(*n)]))
                        .collect(),
                ),
                V::Uint(s.initial_size),
                V::Bytes(s.initial_root.to_vec()),
            ])
        })
        .collect();
    h(&codec::encode(&V::Array(vec![
        V::Bytes(t.context.to_vec()),
        V::Bytes(t.cid.to_vec()),
        t.scope.clone(),
        t.grant.clone(),
        V::Array(sources),
        V::Bytes(t.status_domain.to_vec()),
        role_value(&t.status),
        V::Uint(t.status_epoch),
    ])))
}
fn governance_digest(c: &request_evidence::Context<'_>) -> [u8; 32] {
    let records = std::iter::once(&c.key)
        .chain(c.chain.iter())
        .map(|r| {
            let s = r.signer;
            V::Array(vec![
                V::Bytes(r.wire.to_vec()),
                V::Bytes(r.payload.to_vec()),
                V::Bytes(s.operator.to_vec()),
                V::Bytes(s.kid.clone()),
                V::Bytes(s.key.to_vec()),
                V::Uint(s.purpose),
                V::Uint(s.lifecycle),
                V::Uint(s.generation),
                V::Uint(s.sequence),
                V::Uint(s.not_before),
                V::Uint(s.expires),
                V::Bool(s.revoked),
            ])
        })
        .collect();
    h(&codec::encode(&V::Array(vec![
        V::Bytes(c.policy.to_vec()),
        V::Bytes(c.scope.to_vec()),
        c.inventory.clone(),
        V::Bytes(c.peer.to_vec()),
        V::Array(records),
    ])))
}
/// Verified immutable identity provenance, not current eligibility or work authority.
pub struct VerifiedServiceName {
    name: String,
    service: [u8; 32],
    digest: [u8; 32],
}
impl VerifiedServiceName {
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn service(&self) -> [u8; 32] {
        self.service
    }
    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }
}
pub struct VerifiedBootstrap {
    service_name: VerifiedServiceName,
    commissioned: bootstrap::VerifiedCommissioning,
    trust_digest: [u8; 32],
    governance_digest: [u8; 32],
    request_digest: [u8; 32],
}
impl VerifiedBootstrap {
    pub fn commissioned(&self) -> &bootstrap::VerifiedCommissioning {
        &self.commissioned
    }
    pub fn request_digest(&self) -> [u8; 32] {
        self.request_digest
    }
}
pub fn verify_bootstrap(
    commissioned: bootstrap::VerifiedCommissioning,
    raw: &[u8],
    ctx: &request_evidence::Context<'_>,
    trust: &currentness::SuppliedPairTrust,
    required: &[[u8; 32]; 6],
) -> Result<VerifiedBootstrap> {
    binding(raw, trust, required)?;
    let body = commissioned.body();
    need(
        f(body, 5)? == &trust.scope
            && b(f(body, 2)?)? == trust.cid
            && f(body, 9)? == &trust.grant
            && commissioned.context() == trust.context,
    )?;
    if let Some(allowlists) = commissioned.source_allowlists() {
        need(
            allowlists.len() == trust.sources.len()
                && trust
                    .sources
                    .iter()
                    .all(|(d, s)| allowlists.get(d) == Some(&s.allowlist)),
        )?;
    } else {
        need(trust.sources.values().all(|s| {
            s.allowlist
                .iter()
                .all(|(p, _)| p != "nbsr-federation-revocation-inclusion-dev-v2")
        }))?;
    }
    let sources = a(f(body, 7)?)?;
    need(sources.len() == 6)?;
    let roles: BTreeMap<_, _> = a(f(body, 10)?)?
        .iter()
        .map(|r| (codec::encode(&hash(r)), r))
        .collect();
    for (source, (domain, assignment)) in sources.iter().zip(&trust.sources) {
        let s = a(source)?;
        need(
            s.len() == 9
                && b(&s[0])? == domain
                && b(&s[1])? == assignment.source
                && codec::uint(&s[2])? == assignment.epoch
                && b(&s[4])? == assignment.scope
                && codec::uint(&s[7])? == assignment.initial_size
                && b(&s[8])? == assignment.initial_root
                && assignment.cid == trust.cid
                && assignment.domain == *domain,
        )?;
        for (ref_index, name, role) in [
            (5, "source-cut", &assignment.cut),
            (6, "source-acceptance", &assignment.acceptance),
        ] {
            let r = a(roles
                .get(&codec::encode(&s[ref_index]))
                .ok_or("missing commissioned role")?)?;
            need(
                r[0] == V::Text(name.into())
                    && b(&r[1])? == role.kid
                    && b(&r[2])? == role.key
                    && codec::uint(&r[6])? == role.not_before
                    && codec::uint(&r[7])? == role.expires,
            )?;
        }
    }
    // The publisher-status namespace is distinct from the C6 source domain.
    let status_seed = a(f(f(body, 11)?, 3)?)?;
    need(status_seed.len() == 4 && codec::uint(&status_seed[1])? == trust.status_epoch)?;
    let status: Vec<_> = a(f(body, 10)?)?
        .iter()
        .filter_map(|v| a(v).ok())
        .filter(|r| r[0] == V::Text("status".into()) && r[1] == V::Bytes(trust.status.kid.clone()))
        .collect();
    need(status.len() == 1)?;
    let s = status[0];
    need(
        b(&s[2])? == trust.status.key
            && codec::uint(&s[6])? == trust.status.not_before
            && codec::uint(&s[7])? == trust.status.expires,
    )?;
    need(
        artifacts(f(body, 8)?)? == expected(ctx)?
            && a(f(f(body, 11)?, 1)?)?.is_empty()
            && a(f(f(body, 11)?, 2)?)?.is_empty(),
    )?;
    let checked = request_evidence::verify(raw, ctx).map_err(|e| match e {
        crate::genesis::Reject::Invalid(reason) | crate::genesis::Reject::Unsupported(reason) => {
            reason
        }
    })?;
    // The existing verifier has authenticated the exact NOR payload and its
    // delegation/request binding. Extract only after that verification succeeds.
    let ownership = codec::decode_value(ctx.chain[0].payload)?;
    let name = match f(&ownership, 32)? {
        V::Text(name) => name.clone(),
        _ => return Err("verified ownership name"),
    };
    let service: [u8; 32] = codec::bytes(f(&ownership, 34)?, 32, false)?
        .try_into()
        .map_err(|_| "service length")?;
    need(codec::bytes(f(&codec::decode_value(raw)?, 3)?, 32, false)? == service)?;
    let service_name = VerifiedServiceName {
        digest: h(name.as_bytes()),
        name,
        service,
    };
    Ok(VerifiedBootstrap {
        service_name,
        trust_digest: trust_digest(trust),
        governance_digest: governance_digest(ctx),
        commissioned,
        request_digest: checked.request_digest,
    })
}
pub struct VerifiedCandidate {
    pair: currentness::PairedEvidence,
    request_digest: [u8; 32],
    expires: u64,
}
impl VerifiedCandidate {
    pub fn pair(&self) -> &currentness::PairedEvidence {
        &self.pair
    }
    pub fn request_digest(&self) -> [u8; 32] {
        self.request_digest
    }
    pub fn expires(&self) -> u64 {
        self.expires
    }
}
pub fn verify_candidate(
    bootstrap: &VerifiedBootstrap,
    raw: &[u8],
    ctx: &request_evidence::Context<'_>,
    request: &[u8],
    response: &[u8],
    trust: &currentness::SuppliedPairTrust,
    required: &[[u8; 32]; 6],
    retained: &BTreeMap<[u8; 32], Option<Vec<u8>>>,
    status: &currentness::RetainedStatus,
    retained_digest: [u8; 32],
    retained_state: Option<&[u8]>,
    lower: u64,
    upper: u64,
    status_unavailable: bool,
) -> Result<VerifiedCandidate> {
    verify_candidate_with_negatives(
        bootstrap,
        raw,
        ctx,
        request,
        response,
        trust,
        required,
        retained,
        status,
        retained_digest,
        retained_state,
        lower,
        upper,
        status_unavailable,
        &BTreeMap::new(),
    )
}
fn verify_candidate_with_negatives(
    bootstrap: &VerifiedBootstrap,
    raw: &[u8],
    ctx: &request_evidence::Context<'_>,
    request: &[u8],
    response: &[u8],
    trust: &currentness::SuppliedPairTrust,
    required: &[[u8; 32]; 6],
    retained: &BTreeMap<[u8; 32], Option<Vec<u8>>>,
    status: &currentness::RetainedStatus,
    retained_digest: [u8; 32],
    retained_state: Option<&[u8]>,
    lower: u64,
    upper: u64,
    status_unavailable: bool,
    negatives: &BTreeMap<Vec<u8>, Vec<u8>>,
) -> Result<VerifiedCandidate> {
    binding(raw, trust, required)?;
    need(
        bootstrap.trust_digest == trust_digest(trust)
            && bootstrap.governance_digest == governance_digest(ctx)
            && bootstrap.request_digest == h(raw)
            && bootstrap.commissioned.context() == trust.context
            && ctx.now == lower,
    )?;
    let pair = currentness::verify(
        request,
        response,
        trust,
        retained,
        status,
        retained_digest,
        retained_state,
        lower,
        upper,
        status_unavailable,
    )?;
    let state = pair.state();
    need(a(f(state, 4)?)?.is_empty())?;
    let denial_refs: BTreeSet<_> = a(f(state, 3)?)?.iter().map(codec::encode).collect();
    need(denial_refs == negatives.keys().cloned().collect())?;
    let expected = expected(ctx)?;
    let supplied = artifacts(f(state, 1)?)?;
    let governing: BTreeSet<_> = a(f(state, 5)?)?.iter().map(codec::encode).collect();
    need(
        governing.len() == a(f(state, 5)?)?.len()
            && governing == expected.keys().cloned().collect(),
    )?;
    for (r, w) in &expected {
        need(supplied.get(r) == Some(w))?;
    }
    let mut allowed: BTreeSet<_> = expected.keys().cloned().collect();
    for (reference, wire) in negatives {
        need(supplied.get(reference) == Some(wire))?;
        allowed.insert(reference.clone());
    }
    let mut covered_negatives = BTreeSet::new();
    for wire in pair.cuts().values() {
        let outer = codec::decode_value(&wire[1..])?;
        let payload = b(&a(&outer)?[2])?;
        let cut = codec::decode_value(payload)?;
        covered_negatives.extend(a(f(f(&cut, 2)?, 12)?)?.iter().map(codec::encode));
        allowed.insert(codec::encode(&V::Array(vec![
            V::Text("connector-authority-contract-review1".into()),
            V::Uint(1),
            V::Bytes(h(payload).to_vec()),
        ])));
    }
    need(covered_negatives == denial_refs && allowed == supplied.keys().cloned().collect())?;
    let checked = request_evidence::verify(raw, ctx).map_err(|e| match e {
        crate::genesis::Reject::Invalid(reason) | crate::genesis::Reject::Unsupported(reason) => {
            reason
        }
    })?;
    let expires = pair.expires().min(checked.evidence_expires);
    need(upper < expires)?;
    Ok(VerifiedCandidate {
        pair,
        request_digest: checked.request_digest,
        expires,
    })
}

/// One first-generation registration attempt in the development owner. There
/// is no runtime export; subsequent publications require a fresh provider view.
pub struct GenesisAuthority<'a> {
    bootstrap: &'a VerifiedBootstrap,
    context: &'a request_evidence::Context<'a>,
    trust: &'a currentness::SuppliedPairTrust,
    required: [[u8; 32]; 6],
    journal: crate::publication::Journal,
    time: crate::initial::VerifiedInitialTime,
    time_trust: crate::initial::SuppliedInitialTimeTrust,
    monotonic: Box<dyn FnMut() -> u64 + 'a>,
    request: Vec<u8>,
    response: Vec<u8>,
    registration: Vec<u8>,
    retained_digest: [u8; 32],
    snapshot: Option<Vec<u8>>,
    confirmed_at: Option<u64>,
    retry_confirmed: bool,
    bound: Option<crate::owner::Binding>,
    gateway_instance: Option<std::sync::Arc<()>>,
    retired: Option<crate::owner::Binding>,
    failed: bool,
    denied: bool,
    negatives: BTreeMap<Vec<u8>, Vec<u8>>,
    view_negatives: BTreeMap<Vec<u8>, Vec<u8>>,
    retained_cuts: BTreeMap<[u8; 32], Option<Vec<u8>>>,
    retained_state: Option<Vec<u8>>,
}
impl<'a> GenesisAuthority<'a> {
    /// Immutable signed identity only. Callers still need current owner checks
    /// and independent application authority; this reference never means READY.
    pub fn verified_service_name(&self) -> &VerifiedServiceName {
        &self.bootstrap.service_name
    }

    pub fn new(
        bootstrap: &'a VerifiedBootstrap,
        context: &'a request_evidence::Context<'a>,
        trust: &'a currentness::SuppliedPairTrust,
        required: [[u8; 32]; 6],
        journal: crate::publication::Journal,
        time: crate::initial::VerifiedInitialTime,
        time_trust: crate::initial::SuppliedInitialTimeTrust,
        monotonic: impl FnMut() -> u64 + 'a,
        registration: Vec<u8>,
        request: Vec<u8>,
        response: Vec<u8>,
        retained_digest: [u8; 32],
    ) -> Result<Self> {
        let body = bootstrap.commissioned.body();
        let clock = f(body, 13)?;
        let role = a(f(body, 10)?)?
            .iter()
            .find(|r| hash(r) == *f(clock, 7).unwrap())
            .ok_or("initial-time commissioned role")?;
        let role = a(role)?;
        need(
            time_trust.cid == trust.cid
                && V::Bytes(time_trust.scope_digest.to_vec()) == hash(&trust.scope)
                && role[0] == V::Text("initial-time".into())
                && b(&role[1])? == time_trust.kid
                && b(&role[2])? == time_trust.public_key
                && codec::uint(&role[6])? == time_trust.not_before
                && codec::uint(&role[7])? == time_trust.expires_at
                && codec::uint(f(clock, 5)?)? == time_trust.max_drift_ppb
                && h(&registration) == bootstrap.request_digest,
        )?;
        Ok(Self {
            bootstrap,
            context,
            trust,
            required,
            journal,
            time,
            time_trust,
            monotonic: Box::new(monotonic),
            request,
            response,
            registration,
            retained_digest,
            snapshot: None,
            confirmed_at: None,
            retry_confirmed: false,
            bound: None,
            gateway_instance: None,
            retired: None,
            failed: false,
            denied: false,
            negatives: BTreeMap::new(),
            view_negatives: BTreeMap::new(),
            retained_cuts: trust.sources.keys().map(|d| (*d, None)).collect(),
            retained_state: None,
        })
    }
    fn observe(&mut self) -> Result<(u64, crate::clock::TimeWindow)> {
        need(!self.failed)?;
        let now = (self.monotonic)();
        match self.time.interval_for(&self.time_trust, now) {
            Ok(t) => Ok((now, t)),
            Err(e) => {
                self.failed = true;
                Err(e)
            }
        }
    }
    /// Preserve continuous confidence and commissioned role across a new signed
    /// sample. Like LocalAuthorityProvider, a missed interval cannot be healed.
    pub fn install_initial_time(
        &mut self,
        mut measurement: crate::initial::VerifiedInitialTime,
    ) -> Result<()> {
        let (now, _) = self.observe()?;
        let previous = self.time.lower_bound_us(&self.time_trust, now)?;
        let checked = measurement
            .lower_bound_us(&self.time_trust, now)
            .and_then(|lower| {
                need(lower >= previous)?;
                Ok(())
            });
        if let Err(error) = checked {
            self.failed = true;
            return Err(error);
        }
        self.time = measurement;
        Ok(())
    }
    /// Only the existing gateway's exact successful ticket releases this binding.
    /// Durable floors, denial and failed-clock latches survive session retirement.
    pub fn finish_cleanup_for_reconnect(
        &mut self,
        gateway: &mut crate::owner::Gateway,
        ticket: &crate::cleanup::CleanupTicket,
    ) -> Result<()> {
        need(
            self.gateway_instance
                .as_ref()
                .is_some_and(|id| gateway.has_instance(id)),
        )?;
        let old = self.bound.as_ref().ok_or("no bound registration attempt")?;
        need(ticket.connection == old.connection && ticket.session == old.session)?;
        if let Some(owner) = &ticket.owner {
            need(self.same_owner_scope(&owner.binding))?;
        }
        gateway.finish_cleanup(ticket)?;
        self.retired = self.bound.take();
        Ok(())
    }
    fn candidate(&mut self, t: crate::clock::TimeWindow) -> Result<VerifiedCandidate> {
        let status = self
            .journal
            .read_status(self.trust)
            .map_err(|_| "status journal unavailable")?;
        let negative = self
            .journal
            .poll_publisher_effects(self.trust, t.earliest, t.latest)
            .map_err(|_| "status observation failed")?;
        let ctx = request_evidence::Context {
            policy: self.context.policy,
            scope: self.context.scope,
            inventory: self.context.inventory,
            signers: self.context.signers,
            peer: self.context.peer,
            key: crate::genesis::SignedInput {
                wire: self.context.key.wire,
                payload: self.context.key.payload,
                signer: self.context.key.signer,
            },
            chain: self.context.chain,
            now: t.earliest,
        };
        verify_candidate_with_negatives(
            self.bootstrap,
            &self.registration,
            &ctx,
            &self.request,
            &self.response,
            self.trust,
            &self.required,
            &self.retained_cuts,
            &status,
            self.retained_digest,
            self.retained_state.as_deref(),
            t.earliest,
            t.latest,
            negative.blocks_new_use,
            &self.view_negatives,
        )
    }
    fn snapshot_for(
        &self,
        candidate: &VerifiedCandidate,
        transaction: [u8; 32],
    ) -> Result<Vec<u8>> {
        self.snapshot_at(
            candidate,
            transaction,
            1,
            self.bootstrap.commissioned.genesis(),
        )
    }
    fn snapshot_at(
        &self,
        candidate: &VerifiedCandidate,
        transaction: [u8; 32],
        sequence: u64,
        predecessor: [u8; 32],
    ) -> Result<Vec<u8>> {
        let mut floors = Vec::new();
        for (domain, wire) in candidate.pair.cuts() {
            let outer = codec::decode_value(&wire[1..])?;
            let signed = codec::decode_value(b(&a(&outer)?[2])?)?;
            let body = f(&signed, 2)?;
            floors.push(V::Array(vec![
                V::Bytes(domain.to_vec()),
                f(body, 6)?.clone(),
                f(body, 7)?.clone(),
                hash(body),
            ]));
        }
        let seed = f(self.bootstrap.commissioned.body(), 11)?;
        let status_seed = a(f(seed, 3)?)?;
        let row = V::Array(vec![
            V::Uint(1),
            status_seed[3].clone(),
            V::Array(vec![]),
            V::Array(vec![]),
        ]);
        floors.push(V::Array(vec![
            status_seed[0].clone(),
            status_seed[1].clone(),
            V::Uint(1),
            currentness::status_commitment(&row, self.trust)?,
        ]));
        floors.sort_by_key(codec::encode);
        let state = candidate.pair.state();
        let snapshot = V::Map(
            vec![
                V::Text("NBSR-Connector-Safety-Snapshot-review1".into()),
                V::Uint(1),
                V::Bytes(self.trust.context.to_vec()),
                f(self.bootstrap.commissioned.body(), 12)?.clone(),
                V::Uint(sequence),
                V::Bytes(transaction.to_vec()),
                V::Bytes(predecessor.to_vec()),
                V::Array(floors),
                f(state, 3)?.clone(),
                f(state, 4)?.clone(),
                f(state, 5)?.clone(),
                f(state, 1)?.clone(),
            ]
            .into_iter()
            .enumerate()
            .map(|(k, v)| (k as u64, v))
            .collect(),
        );
        Ok(codec::encode(&snapshot))
    }
    fn expected_snapshot(&self, candidate: &VerifiedCandidate, saved: &[u8]) -> Result<Vec<u8>> {
        let value = codec::decode_value(saved)?;
        self.snapshot_at(
            candidate,
            b(f(&value, 5)?)?.try_into().map_err(|_| "transaction")?,
            codec::uint(f(&value, 4)?)?,
            b(f(&value, 6)?)?.try_into().map_err(|_| "predecessor")?,
        )
    }
    fn semantic<'b>(
        expected: &'b [u8],
        seed: &'b [u8],
        negatives: &'b BTreeMap<Vec<u8>, Vec<u8>>,
    ) -> impl Fn(&[u8], &[u8], &[V]) -> crate::storage::Result<()> + 'b {
        move |raw, prior, deferred| {
            need(raw == expected)?;
            let retained: BTreeSet<_> = deferred
                .iter()
                .map(|v| b(v).map(Vec::from))
                .collect::<Result<_>>()?;
            need(retained == negatives.values().cloned().collect())?;
            if prior != seed {
                let old = codec::decode_value(prior)?;
                let new = codec::decode_value(raw)?;
                need(
                    f(&old, 2)? == f(&new, 2)?
                        && f(&old, 3)? == f(&new, 3)?
                        && f(&old, 10)? == f(&new, 10)?,
                )?;
                let old_floors = a(f(&old, 7)?)?;
                let new_floors = a(f(&new, 7)?)?;
                need(old_floors.len() == new_floors.len())?;
                for (o, n) in old_floors.iter().zip(new_floors) {
                    let o = a(o)?;
                    let n = a(n)?;
                    need(o.len() == 4 && n.len() == 4 && o[..2] == n[..2])?;
                    let ov = codec::uint(&o[2])?;
                    let nv = codec::uint(&n[2])?;
                    need(nv >= ov && (nv != ov || n[3] == o[3]))?;
                }
                for k in [8, 9] {
                    let old: BTreeSet<_> = a(f(&old, k)?)?.iter().map(codec::encode).collect();
                    let new: BTreeSet<_> = a(f(&new, k)?)?.iter().map(codec::encode).collect();
                    need(old.is_subset(&new))?;
                }
            }
            Ok(())
        }
    }
    pub fn prepare(
        &mut self,
        transaction: [u8; 32],
        challenge: [u8; 32],
    ) -> crate::storage::Result<Vec<u8>> {
        need(!self.denied)?;
        let (_, time) = self.observe()?;
        let candidate = self.candidate(time)?;
        let raw = self.snapshot_for(&candidate, transaction)?;
        let seed = codec::encode(f(self.bootstrap.commissioned.body(), 11)?);
        self.journal
            .prepare(&raw, Self::semantic(&raw, &seed, &self.negatives))?;
        self.snapshot = Some(raw.clone());
        self.confirmed_at = None;
        self.retry_confirmed = false;
        self.journal
            .advance_request(challenge, Self::semantic(&raw, &seed, &self.negatives))
    }
    /// A same-authority refresh may create one immutable pending successor.
    /// It does not change governance, ownership or the currentness deadline.
    pub fn prepare_refresh(
        &mut self,
        transaction: [u8; 32],
        challenge: [u8; 32],
    ) -> crate::storage::Result<Vec<u8>> {
        need(self.bound.is_some() && !self.denied)?;
        let (now, time) = self.observe()?;
        let candidate = self.current_view(now, time)?;
        let (sequence, predecessor) = self.journal.next_identity()?;
        let raw = self.snapshot_at(&candidate, transaction, sequence, predecessor)?;
        let seed = codec::encode(f(self.bootstrap.commissioned.body(), 11)?);
        self.journal
            .prepare(&raw, Self::semantic(&raw, &seed, &self.negatives))?;
        self.snapshot = Some(raw.clone());
        self.confirmed_at = None;
        self.retry_confirmed = false;
        self.journal
            .advance_request(challenge, Self::semantic(&raw, &seed, &self.negatives))
    }
    /// Recovery-only successor. Original verified R2 packages must appear in a
    /// fresh paired view, under a commissioned source allowlist and retained cuts.
    /// Finalization never clears the negative latch or revives an owner.
    pub fn prepare_negative_successor(
        &mut self,
        request: Vec<u8>,
        response: Vec<u8>,
        transaction: [u8; 32],
        challenge: [u8; 32],
    ) -> crate::storage::Result<Vec<u8>> {
        need(self.denied && !self.negatives.is_empty() && self.view_negatives.is_empty())?;
        let (_, time) = self.observe()?;
        let prior = self.candidate(time)?;
        let saved = self.snapshot.as_ref().ok_or("no recovery predecessor")?;
        let expected = self.expected_snapshot(&prior, saved)?;
        need(&expected == saved)?;
        let seed = codec::encode(f(self.bootstrap.commissioned.body(), 11)?);
        self.journal
            .recheck_committed(&expected, Self::semantic(&expected, &seed, &self.negatives))?;
        let retained = prior
            .pair
            .cuts()
            .iter()
            .map(|(d, w)| (*d, Some(w.clone())))
            .collect();
        let retained_state = codec::encode(prior.pair.state());
        let retained_digest = b(prior.pair.digest())?
            .try_into()
            .map_err(|_| "state digest")?;
        let status = self.journal.read_status(self.trust)?;
        let negative =
            self.journal
                .poll_publisher_effects(self.trust, time.earliest, time.latest)?;
        let ctx = request_evidence::Context {
            policy: self.context.policy,
            scope: self.context.scope,
            inventory: self.context.inventory,
            signers: self.context.signers,
            peer: self.context.peer,
            key: crate::genesis::SignedInput {
                wire: self.context.key.wire,
                payload: self.context.key.payload,
                signer: self.context.key.signer,
            },
            chain: self.context.chain,
            now: time.earliest,
        };
        let candidate = verify_candidate_with_negatives(
            self.bootstrap,
            &self.registration,
            &ctx,
            &request,
            &response,
            self.trust,
            &self.required,
            &retained,
            &status,
            retained_digest,
            Some(&retained_state),
            time.earliest,
            time.latest,
            negative.blocks_new_use,
            &self.negatives,
        )?;
        let (sequence, predecessor) = self.journal.next_identity()?;
        let raw = self.snapshot_at(&candidate, transaction, sequence, predecessor)?;
        self.journal
            .prepare(&raw, Self::semantic(&raw, &seed, &self.negatives))?;
        let advance = self
            .journal
            .advance_request(challenge, Self::semantic(&raw, &seed, &self.negatives))?;
        self.request = request;
        self.response = response;
        self.retained_cuts = retained;
        self.retained_state = Some(retained_state);
        self.retained_digest = retained_digest;
        self.view_negatives = self.negatives.clone();
        self.snapshot = Some(raw);
        self.confirmed_at = None;
        self.retry_confirmed = false;
        Ok(advance)
    }
    pub fn reconcile(
        &mut self,
        attempt: &mut crate::anchor::ReceiptAttempt,
        wire: &[u8],
    ) -> crate::storage::Result<crate::publication::Recovery> {
        self.confirmed_at = None;
        self.retry_confirmed = false;
        let package = self.bootstrap.commissioned.body();
        let anchors: Vec<_> = a(f(package, 10)?)?
            .iter()
            .filter_map(|v| a(v).ok())
            .filter(|r| r[0] == V::Text("recovery-anchor".into()))
            .collect();
        need(anchors.len() == 1)?;
        let role = anchors[0];
        let gateway = match f(&self.trust.scope, 2)? {
            V::Text(s) => s,
            _ => return Err("gateway".into()),
        };
        let binding = crate::anchor::Binding::supplied(
            self.trust.cid,
            self.trust.context,
            codec::bytes(f(package, 12)?, 32, false)?
                .try_into()
                .map_err(|_| "namespace")?,
            h(&codec::encode(&self.trust.scope)),
            gateway,
        )?;
        let expected_trust = crate::anchor::SuppliedReceiptTrust {
            binding,
            kid: b(&role[1])?.to_vec(),
            key: codec::bytes(&role[2], 32, false)?
                .try_into()
                .map_err(|_| "anchor key")?,
            not_before: codec::uint(&role[6])?,
            expires: codec::uint(&role[7])?,
        };
        need(attempt.matches_trust(&expected_trust))?;
        let (now, time) = self.observe()?;
        let candidate = self.candidate(time)?;
        let saved = self.snapshot.as_ref().ok_or("no prepared candidate")?;
        let expected = self.expected_snapshot(&candidate, saved)?;
        need(&expected == saved)?;
        let seed = codec::encode(f(self.bootstrap.commissioned.body(), 11)?);
        let result = self.journal.reconcile(
            attempt,
            wire,
            now,
            time.earliest,
            time.latest,
            Self::semantic(&expected, &seed, &self.negatives),
        )?;
        if self.denied {
            need(result != crate::publication::Recovery::RetrySamePending)?;
            return Ok(crate::publication::Recovery::ScopeUnavailableRecoveryOnly);
        }
        match result {
            crate::publication::Recovery::FinalizedRequiresFreshAuthority
            | crate::publication::Recovery::MatchedRequiresFreshAuthority => {
                self.confirmed_at = Some(now)
            }
            crate::publication::Recovery::RetrySamePending => self.retry_confirmed = true,
            crate::publication::Recovery::ScopeUnavailableRecoveryOnly => {
                return Err("scope unavailable".into());
            }
        }
        Ok(result)
    }
    /// Retry only the retained immutable pending transaction after a fresh
    /// authenticated anchor read. This does not recreate the candidate or owner.
    pub fn retry_prepared(&mut self, challenge: [u8; 32]) -> crate::storage::Result<Vec<u8>> {
        need(self.confirmed_at.is_none() && self.retry_confirmed)?;
        self.retry_confirmed = false;
        let (_, time) = self.observe()?;
        let candidate = self.candidate(time)?;
        let saved = self
            .snapshot
            .as_ref()
            .ok_or("no recovered pending candidate")?;
        let expected = self.expected_snapshot(&candidate, saved)?;
        need(&expected == saved)?;
        let seed = codec::encode(f(self.bootstrap.commissioned.body(), 11)?);
        self.journal
            .advance_request(challenge, Self::semantic(&expected, &seed, &self.negatives))
    }
    /// Restart never turns stored state into positive authority. Authenticate a
    /// fresh read from the separate anchor before the owner can use this view.
    pub fn recovery_request(&mut self, challenge: [u8; 32]) -> crate::storage::Result<Vec<u8>> {
        self.confirmed_at = None;
        self.retry_confirmed = false;
        let (_, time) = self.observe()?;
        let candidate = self.candidate(time)?;
        let raw = self.journal.recovery_candidate()?;
        need(self.expected_snapshot(&candidate, &raw)? == raw)?;
        self.snapshot = Some(raw);
        Ok(codec::encode(&V::Map(
            vec![
                V::Text("NBSR-Connector-Anchor-Request-review1".into()),
                V::Uint(1),
                V::Bytes(self.trust.context.to_vec()),
                f(self.bootstrap.commissioned.body(), 12)?.clone(),
                V::Text("read".into()),
                V::Bytes(challenge.to_vec()),
                V::Null,
                V::Null,
                V::Null,
                V::Null,
                V::Null,
            ]
            .into_iter()
            .enumerate()
            .map(|(k, v)| (k as u64, v))
            .collect(),
        )))
    }
    pub fn apply_status_history(
        &mut self,
        request: &[u8],
        signed: &[u8],
    ) -> crate::storage::Result<()> {
        let (_, t) = self.observe()?;
        let result = self
            .journal
            .apply_status_history(request, signed, self.trust, t.earliest, t.latest);
        // Even a malformed response never erases the prior durable view. A
        // verified conflict/write failure remains latched inside the journal.
        result.map(|_| ())
    }
    pub fn retain_verified_revocation(
        &mut self,
        event: &crate::authority::VerifiedOwnerEvent,
        owner: &crate::owner::Owner,
    ) -> crate::storage::Result<()> {
        need(self.same_owner_scope(&owner.binding) && event.matches_owner_binding(&owner.binding))?;
        self.denied = true;
        self.confirmed_at = None;
        self.retry_confirmed = false;
        let (reference, wire) = event.snapshot_artifact()?;
        let key = codec::encode(&reference);
        self.journal
            .retain_supplied_negative(event.retained_evidence())?;
        if self.negatives.get(&key).is_some_and(|old| old != &wire) {
            self.failed = true;
            return Err("ambiguous retained R2 artifact".into());
        }
        self.negatives.insert(key, wire);
        Ok(())
    }
    fn same_owner_scope(&self, binding: &crate::owner::Binding) -> bool {
        self.bound.as_ref().is_some_and(|old| {
            let mut scope = binding.clone();
            scope.digest = old.digest;
            &scope == old
        })
    }
    fn current_view(
        &mut self,
        monotonic: u64,
        time: crate::clock::TimeWindow,
    ) -> Result<VerifiedCandidate> {
        need(!self.denied)?;
        need(
            self.confirmed_at
                .is_some_and(|at| monotonic >= at && monotonic - at <= 3_000_000),
        )?;
        let candidate = self.candidate(time)?;
        let snapshot = self.snapshot.as_ref().ok_or("publication required")?;
        let expected = self.expected_snapshot(&candidate, snapshot)?;
        need(&expected == snapshot)?;
        let seed = codec::encode(f(self.bootstrap.commissioned.body(), 11)?);
        self.journal
            .recheck_committed(&expected, Self::semantic(&expected, &seed, &self.negatives))
            .map_err(|_| "durable publication unavailable")?;
        Ok(candidate)
    }
    fn matches_request(&self, binding: &crate::owner::Binding, request: &V) -> Result<()> {
        let raw = codec::encode(request);
        need(binding.digest == h(&raw))?;
        if raw != self.registration {
            // Gateway checks the current ACCEPT digest and counter before calling
            // Authority, and repeats owner validation at PROOF. Reuse that owner
            // boundary; the authority view only permits the unchanged statement.
            let reconnect = self.bound.is_none() && self.retired.is_some();
            let rebound = self
                .bound
                .as_ref()
                .is_some_and(|old| old.digest == binding.digest)
                && self.retired.is_some();
            if reconnect || (rebound && f(request, 1)? == &V::Text("register".into())) {
                need(f(request, 1)? == &V::Text("register".into()))?;
            } else {
                need(self.bound.is_some() && f(request, 1)? == &V::Text("renew".into()))?;
                codec::bytes(f(request, 15)?, 32, false)?;
            }
            let initial = codec::decode_value(&self.registration)?;
            let mut projected = codec::map(request)?.clone();
            projected.insert(1, f(&initial, 1)?.clone());
            projected.insert(15, f(&initial, 15)?.clone());
            // Gateway validates the fresh request timestamp before REQUEST and
            // binds its exact digest/counter through PROOF. Scope stays pinned.
            if self.retired.is_some() {
                projected.insert(14, f(&initial, 14)?.clone());
            }
            need(V::Map(projected) == initial)?;
        }
        need(self.bound.is_none() || self.same_owner_scope(binding))?;
        if self.bound.is_none() {
            if let Some(old) = &self.retired {
                need(binding.connection > old.connection && binding.session != old.session)?;
                let mut scope = binding.clone();
                scope.connection = old.connection;
                scope.session = old.session;
                scope.digest = old.digest;
                need(&scope == old)?;
            }
        }
        Ok(())
    }
    /// Final synchronous admission seam for the isolated gateway composition.
    /// No await/caller-supplied time can separate these checks from the commit.
    pub(crate) fn application_admission<T>(
        &mut self,
        gateway: &mut crate::owner::Gateway,
        expected: Option<&crate::owner::Owner>,
        commit: impl FnOnce(crate::clock::TimeWindow) -> Result<T>,
    ) -> Result<T> {
        let expected = expected.ok_or("missing registered application owner")?;
        need(
            self.gateway_instance
                .as_ref()
                .is_some_and(|instance| gateway.has_instance(instance)),
        )?;
        need(gateway.owner.as_ref() == Some(expected) && expected.eligible)?;
        need(self.same_owner_scope(&expected.binding))?;
        let checked = self.observe().and_then(|(monotonic, time)| {
            need(expected.expires > time.latest)?;
            self.current_view(monotonic, time)?;
            Ok(time)
        });
        let time = match checked {
            Ok(time) => time,
            Err(error) => {
                gateway.apply_local_verified_effect(expected, 1)?;
                return Err(error);
            }
        };
        commit(time)
    }

    /// Serialized polling restricts an existing owner but never releases quota
    /// or invents successful cleanup when authority/time becomes unavailable.
    pub fn poll_owner(&mut self, gateway: &mut crate::owner::Gateway) -> Result<()> {
        let owner = gateway.owner.clone().ok_or("missing owner")?;
        need(self.same_owner_scope(&owner.binding))?;
        let result = self.observe().and_then(|(monotonic, time)| {
            need(owner.expires > time.latest)?;
            self.current_view(monotonic, time).map(|_| ())
        });
        if result.is_err() {
            gateway.apply_local_verified_effect(&owner, 1)?;
        }
        result
    }
}
impl crate::owner::Authority for GenesisAuthority<'_> {
    fn verify_for_gateway(
        &mut self,
        instance: &std::sync::Arc<()>,
        binding: &crate::owner::Binding,
        request: &V,
        now: u64,
    ) -> Result<crate::owner::Decision> {
        match &self.gateway_instance {
            Some(retained) => need(std::sync::Arc::ptr_eq(retained, instance))?,
            None => need(self.bound.is_none())?,
        }
        let decision = self.verify(binding, request, now)?;
        if self.gateway_instance.is_none() {
            self.gateway_instance = Some(instance.clone());
        }
        Ok(decision)
    }

    fn revision(&self) -> u64 {
        if self.failed || self.denied { 0 } else { 1 }
    }
    fn verify(
        &mut self,
        binding: &crate::owner::Binding,
        request: &V,
        now: u64,
    ) -> Result<crate::owner::Decision> {
        let (monotonic, time) = self.observe()?;
        self.matches_request(binding, request)?;
        need(
            now == time.earliest
                && self
                    .confirmed_at
                    .is_some_and(|at| monotonic >= at && monotonic - at <= 3_000_000)
                && binding.profile == PROFILE
                && binding.action == codec::REQUEST
                && binding.peer == h(self.context.peer),
        )?;
        need(
            binding.connection > 0
                && binding.session != [0; 16]
                && codec::bytes(f(request, 3)?, 32, false)? == binding.service
                && f(request, 6)? == &V::Text(binding.gateway.clone())
                && codec::bytes(f(request, 4)?, 32, false)? == binding.operator
                && codec::bytes(f(request, 11)?, 32, false)? == binding.dependencies
                && codec::bytes(f(request, 12)?, 32, false)? == binding.policy,
        )?;
        let candidate = self.current_view(monotonic, time)?;
        if self.bound.is_none() {
            self.bound = Some(binding.clone());
        }
        Ok(crate::owner::Decision {
            binding: binding.clone(),
            revision: 1,
            expires: candidate.expires,
        })
    }
}
