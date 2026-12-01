#[path = "../../nbsr-transport/src/connector_anchor.rs"]
mod anchor;
#[path = "../../nbsr-transport/src/connector_authority.rs"]
mod authority;
#[path = "../../nbsr-transport/src/connector_bootstrap.rs"]
mod bootstrap;
#[path = "../../nbsr-transport/src/connector_control.rs"]
#[allow(dead_code)]
mod codec;
#[path = "../../nbsr-transport/src/connector_currentness.rs"]
mod currentness;
#[path = "../../nbsr-transport/tests/support/connector_genesis.rs"]
mod genesis;
#[path = "../../nbsr-transport/src/connector_genesis_provider.rs"]
mod genesis_provider;
use authority::clock;
#[path = "../../nbsr-transport/src/connector_cleanup.rs"]
mod cleanup;
#[path = "../../nbsr-transport/src/connector_initial_time.rs"]
mod initial;
#[path = "../../nbsr-transport/src/connector_kar.rs"]
mod kar;
#[path = "../../nbsr-transport/src/connector_registration.rs"]
mod owner;
#[path = "../../nbsr-transport/src/connector_publication.rs"]
mod publication;
#[path = "../../nbsr-transport/tests/support/connector_request_evidence.rs"]
mod request_evidence;
#[path = "../../nbsr-transport/src/connector_signature.rs"]
#[allow(dead_code)]
mod signature;
#[path = "../../nbsr-transport/src/connector_source.rs"]
mod source;
#[path = "../../nbsr-transport/src/connector_storage.rs"]
mod storage;
use storage::{History, Slot};

fn bootstrap_fixture() -> (serde_json::Value, bootstrap::SuppliedApproval) {
    bootstrap_fixture_json(include_str!(
        "../../nbsr-transport/tests/fixtures/connector_bootstrap_native.json"
    ))
}
fn bootstrap_fixture_json(raw: &str) -> (serde_json::Value, bootstrap::SuppliedApproval) {
    let j: serde_json::Value = serde_json::from_str(raw).unwrap();
    let pins = &j["pins"];
    let approval = bootstrap::SuppliedApproval {
        package_digest: unhex(&pins["package"]).try_into().unwrap(),
        approval_digest: unhex(&pins["approval"]).try_into().unwrap(),
        cid: unhex(&pins["cid"]).try_into().unwrap(),
        namespace: unhex(&pins["namespace"]).try_into().unwrap(),
        scope: codec::decode_value(&unhex(&pins["scope"])).unwrap(),
        references: pins["references"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| {
                (
                    k.clone(),
                    (
                        v[0].as_str().unwrap().into(),
                        unhex(&v[1]).try_into().unwrap(),
                    ),
                )
            })
            .collect(),
        commissioner: unhex(&j["commissioner"]).try_into().unwrap(),
    };
    (j, approval)
}
fn with_governing<T>(
    j: &serde_json::Value,
    now: u64,
    run: impl FnOnce(&request_evidence::Context<'_>) -> T,
) -> T {
    let records = j["records"].as_array().unwrap();
    let roots: Vec<_> = records
        .iter()
        .map(|r| {
            let s = &r["signer"];
            kar::SuppliedTestRoot {
                operator: unhex(&s["operator"]).try_into().unwrap(),
                kid: unhex(&s["kid"]),
                key: unhex(&s["key"]).try_into().unwrap(),
                purpose: s["purpose"].as_u64().unwrap(),
                lifecycle: s["lifecycle"].as_u64().unwrap(),
                generation: s["generation"].as_u64().unwrap(),
                sequence: s["sequence"].as_u64().unwrap(),
                not_before: s["not_before"].as_u64().unwrap(),
                expires: s["expires"].as_u64().unwrap(),
                revoked: s["revoked"].as_bool().unwrap(),
            }
        })
        .collect();
    let wires: Vec<_> = records.iter().map(|r| unhex(&r["wire"])).collect();
    let payloads: Vec<_> = records.iter().map(|r| unhex(&r["payload"])).collect();
    let signed = |i: usize| genesis::SignedInput {
        wire: &wires[i],
        payload: &payloads[i],
        signer: &roots[i],
    };
    let chain = [signed(1), signed(2)];
    let body = codec::decode_value(&unhex(&j["registration"])).unwrap();
    let inventory = codec::get(codec::map(&body).unwrap(), 10).unwrap();
    let signers = request_evidence::SignerInventory::supplied(&roots).unwrap();
    run(&request_evidence::Context {
        policy: &unhex(&j["policy"]),
        scope: &unhex(&j["governing_scope"]),
        inventory,
        signers: &signers,
        peer: &unhex(&j["peer"]).try_into().unwrap(),
        key: signed(0),
        chain: &chain,
        now,
    })
}
#[test]
fn native_commissioned_six_source_genesis_rechecks_governing_bytes_and_currentness() {
    let (j, approval) = bootstrap_fixture();
    let (_, trust, status) = stage3_fixture::pair_from_json(&j["pair"].to_string());
    let required: Vec<_> = trust.sources.keys().copied().collect();
    let required = required.try_into().unwrap();
    let raw = unhex(&j["registration"]);
    let retained = trust.sources.keys().map(|d| (*d, None)).collect();
    with_governing(&j, 1000, |ctx| {
        for mismatch in ["status-epoch", "source-domain"] {
            let (_, mut wrong, _) = stage3_fixture::pair_from_json(&j["pair"].to_string());
            match mismatch {
                "status-epoch" => wrong.status_epoch += 1,
                _ => wrong.sources.values_mut().next().unwrap().domain = [0xEE; 32],
            }
            assert!(
                genesis_provider::verify_bootstrap(
                    verify_bootstrap_fixture(&j, &approval).unwrap(),
                    &raw,
                    ctx,
                    &wrong,
                    &required
                )
                .is_err(),
                "{mismatch}"
            );
        }
        let commissioned = verify_bootstrap_fixture(&j, &approval).unwrap();
        let verified =
            genesis_provider::verify_bootstrap(commissioned, &raw, ctx, &trust, &required).unwrap();
        let query = unhex(&j["pair"]["request"]);
        let response = unhex(&j["pair"]["response"]);
        let candidate = genesis_provider::verify_candidate(
            &verified, &raw, ctx, &query, &response, &trust, &required, &retained, &status,
            [b'R'; 32], None, 1000, 1001, false,
        )
        .unwrap();
        assert_eq!(candidate.expires(), 1024);
        assert_eq!(candidate.pair().cuts().len(), 6);
        assert_eq!(candidate.request_digest(), verified.request_digest());
        // Signatures still verify under extended metadata; commissioning must not
        // permit replacing that independently supplied configuration afterwards.
        let (_, mut changed_trust, _) = stage3_fixture::pair_from_json(&j["pair"].to_string());
        changed_trust.status.expires += 1;
        assert!(
            currentness::verify(
                &query,
                &response,
                &changed_trust,
                &retained,
                &status,
                [b'R'; 32],
                None,
                1000,
                1001,
                false
            )
            .is_ok()
        );
        assert!(
            genesis_provider::verify_candidate(
                &verified,
                &raw,
                ctx,
                &query,
                &response,
                &changed_trust,
                &required,
                &retained,
                &status,
                [b'R'; 32],
                None,
                1000,
                1001,
                false
            )
            .is_err()
        );
        let mut changed_governance = j.clone();
        let expires = changed_governance["records"][0]["signer"]["expires"]
            .as_u64()
            .unwrap();
        changed_governance["records"][0]["signer"]["expires"] = (expires + 1).into();
        with_governing(&changed_governance, 1000, |changed_ctx| {
            assert!(request_evidence::verify(&raw, changed_ctx).is_ok());
            assert!(
                genesis_provider::verify_candidate(
                    &verified,
                    &raw,
                    changed_ctx,
                    &query,
                    &response,
                    &trust,
                    &required,
                    &retained,
                    &status,
                    [b'R'; 32],
                    None,
                    1000,
                    1001,
                    false
                )
                .is_err()
            );
        });

        assert!(
            genesis_provider::verify_candidate(
                &verified, &raw, ctx, &query, &response, &trust, &required, &retained, &status,
                [b'R'; 32], None, 1000, 1001, true
            )
            .is_err()
        );
        assert!(
            genesis_provider::verify_candidate(
                &verified, &raw, ctx, &query, &response, &trust, &required, &retained, &status,
                [b'R'; 32], None, 1006, 1007, false
            )
            .is_err()
        );
        let mut changed = raw.clone();
        *changed.last_mut().unwrap() ^= 1;
        assert!(
            genesis_provider::verify_candidate(
                &verified, &changed, ctx, &query, &response, &trust, &required, &retained, &status,
                [b'R'; 32], None, 1000, 1001, false
            )
            .is_err()
        );
    });
    let mut invalid = j.clone();
    let mut wire = unhex(&invalid["records"][1]["wire"]);
    *wire.last_mut().unwrap() ^= 1;
    invalid["records"][1]["wire"] =
        serde_json::Value::String(wire.iter().map(|b| format!("{b:02x}")).collect());
    with_governing(&invalid, 1000, |ctx| {
        assert!(
            genesis_provider::verify_bootstrap(
                verify_bootstrap_fixture(&j, &approval).unwrap(),
                &raw,
                ctx,
                &trust,
                &required
            )
            .is_err()
        );
    });
}
#[test]
fn native_bootstrap_import_preserves_pending_and_external_namespace_reservation() {
    let root = Root::new();
    let local = root.0.join("bootstrap.db");
    let custody = root.0.join("custody.db");
    let (j, approval) = bootstrap_fixture();
    let (_, trust, _) = stage3_fixture::pair_from_json(&j["pair"].to_string());
    let required: Vec<_> = trust.sources.keys().copied().collect();
    let required = required.try_into().unwrap();
    with_governing(&j, 1000, |ctx| {
        let verified = genesis_provider::verify_bootstrap(
            verify_bootstrap_fixture(&j, &approval).unwrap(),
            &unhex(&j["registration"]),
            ctx,
            &trust,
            &required,
        )
        .unwrap();
        let mut importer = bootstrap::Import::new(
            History::create(&local).unwrap(),
            History::create(&custody).unwrap(),
        );
        importer.prepare_first(&verified).unwrap();
        assert!(importer.prepare_first(&verified).is_err());
        assert!(
            importer
                .commit(&verified, |_| Err(
                    "injected external persistence failure".into()
                ))
                .is_err()
        );
        drop(importer);
        let mut restarted = bootstrap::Import::new(
            History::open(&local).unwrap(),
            History::open(&custody).unwrap(),
        );
        restarted.commit(&verified, |_| Ok(())).unwrap();
        restarted
            .commit(&verified, |_| {
                panic!("must not repeat committed initialization")
            })
            .unwrap();
        drop(restarted);
        let mut lost = bootstrap::Import::new(
            History::create(&root.0.join("lost.db")).unwrap(),
            History::open(&custody).unwrap(),
        );
        assert!(lost.prepare_first(&verified).is_err());
        assert!(
            lost.commit(&verified, |_| panic!("missing local state cannot commit"))
                .is_err()
        );
    });
}

#[derive(Default)]
struct LocalRegistrationTransport {
    fail_close: bool,
    closed: Vec<u64>,
}
impl owner::Transport for LocalRegistrationTransport {
    fn protocol(&self) -> &str {
        codec::ALPN
    }
    fn export(&mut self, label: &str, context: &[u8]) -> codec::Result<[u8; 32]> {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(b"EXPLICIT NON-TLS TEST FIXTURE");
        h.update(label);
        h.update(context);
        Ok(h.finalize().into())
    }
    fn nonce(&mut self) -> codec::Result<[u8; 32]> {
        Ok([0x63; 32])
    }
    fn close(&mut self, id: u64) -> codec::Result<()> {
        if self.fail_close {
            Err("fixture close failure")
        } else {
            self.closed.push(id);
            Ok(())
        }
    }
}
fn registration_envelope(body: codec::Value, kind: u64, seq: u64) -> Vec<u8> {
    registration_operation(body, kind, seq, 1)
}
fn registration_operation(body: codec::Value, kind: u64, seq: u64, counter: u64) -> Vec<u8> {
    use codec::Value as V;
    let mut rid = b"ssssssss".to_vec();
    rid.extend(counter.to_be_bytes());
    codec::encode(&fixture_object(vec![
        V::Uint(1),
        V::Uint(kind),
        V::Bytes(rid),
        V::Bytes(vec![b's'; 16]),
        V::Uint(seq),
        body,
    ]))
}
fn registration_proof(
    body: &codec::Value,
    challenge: &[u8],
    transport: &mut dyn owner::Transport,
) -> codec::Value {
    use codec::Value as V;
    let challenge = codec::decode(codec::ALPN, &challenge).unwrap();
    let cm = codec::map(codec::get(codec::map(&challenge).unwrap(), 5).unwrap()).unwrap();
    let req = codec::map(&body).unwrap();
    let rid = codec::get(codec::map(&challenge).unwrap(), 2)
        .unwrap()
        .clone();
    let context = codec::encode(&V::Array(vec![
        V::Text("NBSR-CONNECTOR-REGISTRATION-CONTEXT-v1".into()),
        V::Uint(1),
        codec::get(codec::map(&challenge).unwrap(), 3)
            .unwrap()
            .clone(),
        rid,
        cm[&1].clone(),
        cm[&2].clone(),
        req[&4].clone(),
        req[&5].clone(),
        req[&6].clone(),
        req[&8].clone(),
        req[&12].clone(),
    ]));
    fixture_object(vec![
        V::Uint(1),
        cm[&1].clone(),
        cm[&2].clone(),
        V::Bytes(
            transport
                .export("EXPORTER-NBSR-Connector-Registration-v1", &context)
                .unwrap()
                .to_vec(),
        ),
    ])
}
#[test]
fn native_commissioned_provider_reaches_owner_and_rechecks_interruptions() {
    use codec::Value as V;
    use owner::Transport;
    use sha2::{Digest, Sha256};
    for case in [
        "allow",
        "renew",
        "renew-wrong-previous",
        "renew-proof-clock-loss",
        "cleanup-retry",
        "pending-clock-loss",
        "proof-clock-loss",
        "withdrawal",
        "bad-anchor",
        "wrong-anchor-role",
        "owner-clock-loss",
        "restart",
        "restore-old",
        "r2-controller",
        "r2-normal",
        "r2-emergency",
    ] {
        let root = Root::new();
        let (j, approval) = if case.starts_with("r2-") {
            bootstrap_fixture_json(include_str!(
                "../../nbsr-transport/tests/fixtures/connector_bootstrap_native_epoch.json"
            ))
        } else {
            bootstrap_fixture()
        };
        let now = j["pair"]["lower"].as_u64().unwrap();
        let (_, trust, _) = stage3_fixture::pair_from_json(&j["pair"].to_string());
        let required: Vec<_> = trust.sources.keys().copied().collect();
        let required = required.try_into().unwrap();
        with_governing(&j, now, |ctx| {
            let raw = unhex(&j["registration"]);
            let body = codec::decode_value(&raw).unwrap();
            let verified = genesis_provider::verify_bootstrap(
                verify_bootstrap_fixture(&j, &approval).unwrap(),
                &raw,
                ctx,
                &trust,
                &required,
            )
            .unwrap();
            let scope_hash: [u8; 32] = Sha256::digest(codec::encode(&trust.scope)).into();
            let binding = anchor::Binding::supplied(
                trust.cid,
                trust.context,
                approval.namespace,
                scope_hash,
                "gateway-a",
            )
            .unwrap();
            let mut journal = publication::Journal::new(
                History::create(&root.0.join("publication.db")).unwrap(),
                binding.clone(),
            );
            let mut anchor = anchor::Ledger::new(
                History::create(&root.0.join("anchor.db")).unwrap(),
                binding.clone(),
            );
            let mut importer = bootstrap::Import::new(
                History::create(&root.0.join("bootstrap.db")).unwrap(),
                History::create(&root.0.join("custody.db")).unwrap(),
            );
            importer.prepare_first(&verified).unwrap();
            importer
                .commit(&verified, |package| {
                    let seed = codec::get(codec::map(package.body())?, 11)?;
                    assert_eq!(
                        journal.commission_supplied_seed(&codec::encode(seed))?,
                        V::Bytes(package.genesis().to_vec())
                    );
                    journal.commission_status(&trust)?;
                    anchor.commission_supplied_seed(package.genesis())
                })
                .unwrap();
            let time_trust = initial::SuppliedInitialTimeTrust {
                cid: trust.cid,
                scope_digest: scope_hash,
                kid: b"initial-time".to_vec(),
                public_key: ed25519_dalek::SigningKey::from_bytes(&[29; 32])
                    .verifying_key()
                    .to_bytes(),
                not_before: now - 100,
                expires_at: now + 1000,
                max_drift_ppb: 1000,
            };
            let payload = codec::encode(&fixture_object(vec![
                V::Text("NBSR-Connector-Initial-Time-review1".into()),
                V::Uint(1),
                V::Bytes(trust.cid.to_vec()),
                V::Bytes(vec![b'B'; 32]),
                V::Bytes(vec![b'T'; 32]),
                V::Uint(now * 1_000_000),
                V::Uint(now * 1_000_000),
            ]));
            let mut time_attempt = initial::InitialTimeAttempt::new(
                time_trust.clone(),
                trust.cid,
                scope_hash,
                [b'B'; 32],
                [b'T'; 32],
                10,
            )
            .unwrap();
            let time = time_attempt
                .accept_measurement(
                    &sign_fixture(&payload, b"initial-time", 29),
                    &payload,
                    10,
                    0,
                )
                .unwrap();
            let monotonic = std::cell::Cell::new(10);
            let mut provider = genesis_provider::GenesisAuthority::new(
                &verified,
                ctx,
                &trust,
                required,
                journal,
                time,
                time_trust.clone(),
                || monotonic.get(),
                raw,
                unhex(&j["pair"]["request"]),
                unhex(&j["pair"]["response"]),
                [b'R'; 32],
            )
            .unwrap();
            let mut backup_reader = History::open(&root.0.join("publication.db")).unwrap();
            let seed_slots = backup_reader
                .exclusive(|tx| {
                    Ok((
                        tx.read(Slot::Primary)?.unwrap(),
                        tx.read(Slot::Watermark)?.unwrap(),
                    ))
                })
                .unwrap();
            let request = provider.prepare([b'X'; 32], [b'Q'; 32]).unwrap();
            let committed = anchor
                .handle_supplied_identity(&request, "gateway-a")
                .unwrap();
            let payload = codec::encode(&fixture_object(vec![
                V::Text("NBSR-Connector-Anchor-Response-review1".into()),
                V::Uint(1),
                V::Bytes(trust.context.to_vec()),
                V::Bytes(approval.namespace.to_vec()),
                committed.request_digest,
                committed.challenge,
                V::Text(committed.status.into()),
                V::Uint(committed.sequence),
                committed.digest,
                committed.transaction,
                V::Uint(now),
                V::Uint(now + 3),
            ]));
            let mut wire = sign_fixture(
                &payload,
                b"anchor",
                if case == "wrong-anchor-role" { 31 } else { 30 },
            );
            let anchor_trust = anchor::SuppliedReceiptTrust {
                binding,
                kid: b"anchor".to_vec(),
                key: ed25519_dalek::SigningKey::from_bytes(
                    &[if case == "wrong-anchor-role" { 31 } else { 30 }; 32],
                )
                .verifying_key()
                .to_bytes(),
                not_before: now - 100,
                expires: now + 1000,
            };
            let mut attempt = anchor::ReceiptAttempt::new(
                &request,
                anchor_trust.clone(),
                10,
                (0, verified.commissioned().genesis()),
            )
            .unwrap();
            if case == "pending-clock-loss" {
                monotonic.set(1_000_011);
            }
            if case == "bad-anchor" {
                *wire.last_mut().unwrap() ^= 1;
            }
            let result = provider.reconcile(&mut attempt, &wire);
            if matches!(
                case,
                "pending-clock-loss" | "bad-anchor" | "wrong-anchor-role"
            ) {
                assert!(result.is_err(), "{case}");
                return;
            }
            result.unwrap();
            if matches!(case, "restart" | "restore-old") {
                if case == "restore-old" {
                    backup_reader
                        .exclusive(|tx| {
                            tx.replace(Slot::Primary, &seed_slots.0)?;
                            tx.replace(Slot::Watermark, &seed_slots.1)
                        })
                        .unwrap();
                }
                let payload = codec::encode(&fixture_object(vec![
                    V::Text("NBSR-Connector-Initial-Time-review1".into()),
                    V::Uint(1),
                    V::Bytes(trust.cid.to_vec()),
                    V::Bytes(vec![b'b'; 32]),
                    V::Bytes(vec![b't'; 32]),
                    V::Uint(now * 1_000_000),
                    V::Uint(now * 1_000_000),
                ]));
                let mut measurement = initial::InitialTimeAttempt::new(
                    time_trust.clone(),
                    trust.cid,
                    scope_hash,
                    [b'b'; 32],
                    [b't'; 32],
                    10,
                )
                .unwrap();
                let time = measurement
                    .accept_measurement(
                        &sign_fixture(&payload, b"initial-time", 29),
                        &payload,
                        10,
                        0,
                    )
                    .unwrap();
                drop(provider);
                provider = genesis_provider::GenesisAuthority::new(
                    &verified,
                    ctx,
                    &trust,
                    required,
                    publication::Journal::new(
                        History::open(&root.0.join("publication.db")).unwrap(),
                        anchor_trust.binding.clone(),
                    ),
                    time,
                    time_trust,
                    || monotonic.get(),
                    unhex(&j["registration"]),
                    unhex(&j["pair"]["request"]),
                    unhex(&j["pair"]["response"]),
                    [b'R'; 32],
                )
                .unwrap();
                let request = provider.recovery_request([b'r'; 32]);
                if case == "restore-old" {
                    assert!(request.is_err());
                    return;
                }
                let request = request.unwrap();
                let read = anchor
                    .handle_supplied_identity(&request, "gateway-a")
                    .unwrap();
                let payload = codec::encode(&fixture_object(vec![
                    V::Text("NBSR-Connector-Anchor-Response-review1".into()),
                    V::Uint(1),
                    V::Bytes(trust.context.to_vec()),
                    V::Bytes(approval.namespace.to_vec()),
                    read.request_digest,
                    read.challenge,
                    V::Text(read.status.into()),
                    V::Uint(read.sequence),
                    read.digest,
                    read.transaction,
                    V::Uint(now),
                    V::Uint(now + 3),
                ]));
                let mut attempt = anchor::ReceiptAttempt::new(
                    &request,
                    anchor_trust,
                    10,
                    (0, verified.commissioned().genesis()),
                )
                .unwrap();
                provider
                    .reconcile(&mut attempt, &sign_fixture(&payload, b"anchor", 30))
                    .unwrap();
            }
            let mut gateway = owner::Gateway::new(body.clone(), [8; 16], 0).unwrap();
            gateway
                .attach(1, [b's'; 16], Sha256::digest(ctx.peer).into(), now)
                .unwrap();
            let mut transport = LocalRegistrationTransport::default();
            let challenge = gateway
                .handle(
                    1,
                    &registration_envelope(body.clone(), 24576, 1),
                    now,
                    Some(&mut provider),
                    &mut transport,
                )
                .unwrap()
                .unwrap();
            let proof = registration_proof(&body, &challenge, &mut transport);
            if case == "proof-clock-loss" {
                monotonic.set(1_000_011);
            }
            if case == "withdrawal" {
                let base = V::Array(vec![
                    V::Uint(1),
                    V::Uint(now - 1),
                    V::Array(vec![]),
                    V::Array(vec![]),
                ]);
                let withdrawal = fixture_object(vec![
                    V::Text("NBSR-Connector-Publisher-Withdrawal-review1".into()),
                    V::Uint(1),
                    V::Bytes(trust.context.to_vec()),
                    fixture_hash(&trust.grant),
                    V::Uint(1),
                    V::Uint(2),
                    currentness::status_commitment(&base, &trust).unwrap(),
                    V::Uint(now),
                    V::Uint(now),
                    V::Uint(now + 3),
                    V::Text("withdraw".into()),
                ]);
                let reference = V::Array(vec![
                    V::Text("connector-authority-contract-review1".into()),
                    V::Uint(3),
                    fixture_hash(&withdrawal),
                ]);
                let artifact = fixture_object(vec![
                    reference.clone(),
                    V::Bytes(sign_fixture(&codec::encode(&withdrawal), b"status", 2)),
                ]);
                let row = V::Array(vec![
                    V::Uint(2),
                    V::Uint(now),
                    V::Array(vec![reference]),
                    V::Array(vec![]),
                ]);
                let (query, wire) = fixture_status_exchange(
                    &trust,
                    &base,
                    vec![base.clone(), row],
                    vec![artifact],
                    now,
                );
                provider.apply_status_history(&query, &wire).unwrap();
            }
            let accepted = gateway.handle(
                1,
                &registration_envelope(proof, 24578, 2),
                now,
                Some(&mut provider),
                &mut transport,
            );
            if matches!(case, "proof-clock-loss" | "withdrawal") {
                assert!(accepted.is_err(), "{case}");
                assert!(gateway.owner.is_none());
            } else {
                assert!(accepted.unwrap().is_some(), "{case}");
                assert!(gateway.owner.as_ref().unwrap().eligible);
            }
            if case.starts_with("renew") {
                let before = gateway.owner.clone().unwrap();
                let mut renewal = codec::map(&body).unwrap().clone();
                renewal.insert(1, V::Text("renew".into()));
                renewal.insert(
                    15,
                    V::Bytes(if case == "renew-wrong-previous" {
                        vec![0xEE; 32]
                    } else {
                        before.digest.to_vec()
                    }),
                );
                let renewal = V::Map(renewal);
                let challenge = gateway.handle(
                    1,
                    &registration_operation(renewal.clone(), 24576, 3, 2),
                    now,
                    Some(&mut provider),
                    &mut transport,
                );
                if case == "renew-wrong-previous" {
                    assert!(challenge.is_err());
                    assert_eq!(gateway.owner.as_ref(), Some(&before));
                } else {
                    let proof =
                        registration_proof(&renewal, &challenge.unwrap().unwrap(), &mut transport);
                    if case == "renew-proof-clock-loss" {
                        monotonic.set(1_000_011);
                    }
                    let result = gateway.handle(
                        1,
                        &registration_operation(proof, 24578, 4, 2),
                        now,
                        Some(&mut provider),
                        &mut transport,
                    );
                    if case == "renew-proof-clock-loss" {
                        assert!(result.is_err());
                        assert_eq!(gateway.owner.as_ref(), Some(&before));
                    } else {
                        assert!(result.unwrap().is_some());
                        let after = gateway.owner.as_ref().unwrap();
                        assert_eq!(after.registration, before.registration);
                        assert_eq!(after.generation, before.generation);
                        assert_ne!(after.digest, before.digest);
                        assert!(after.expires <= before.expires);
                        provider.poll_owner(&mut gateway).unwrap();
                    }
                }
            }
            if case == "renew-proof-clock-loss" {
                assert!(provider.poll_owner(&mut gateway).is_err());
                assert!(!gateway.owner.as_ref().unwrap().eligible);
            }
            if case == "owner-clock-loss" {
                monotonic.set(1_000_011);
                assert!(provider.poll_owner(&mut gateway).is_err());
                assert!(!gateway.owner.as_ref().unwrap().eligible);
            }
            if case.starts_with("r2-") {
                let fixture: serde_json::Value = serde_json::from_str(include_str!(
                    "../../nbsr-transport/tests/fixtures/connector_registered_r2_native.json"
                ))
                .unwrap();
                let index = match case {
                    "r2-controller" => 0,
                    "r2-normal" => 1,
                    _ => 2,
                };
                let mode = match index {
                    0 => authority::R2Mode::Controller,
                    1 => authority::R2Mode::Normal,
                    _ => authority::R2Mode::Emergency,
                };
                let row = &fixture["rows"][index];
                let trust_raw = serde_json::to_vec(&row["trust"]).unwrap();
                let binding = gateway.owner.as_ref().unwrap().binding.clone();
                let window = clock::TimeWindow {
                    earliest: now,
                    latest: now,
                };
                // Historical target-map inventories cannot substitute for the
                // actual registration's ordered record inventory and digest.
                assert!(
                    authority::LocalAuthorityProvider::from_r2_supplied_test_trust(
                        &trust_raw,
                        Sha256::digest(&trust_raw).into(),
                        binding.clone(),
                        window,
                        mode
                    )
                    .is_err()
                );
                let mut negative =
                    authority::LocalAuthorityProvider::from_registered_r2_supplied_test_trust(
                        &trust_raw,
                        Sha256::digest(&trust_raw).into(),
                        binding,
                        window,
                        mode,
                        &codec::encode(&body),
                    )
                    .unwrap_or_else(|e| panic!("{case}: {e}"));
                let event = negative
                    .verify_r2_event(
                        &unhex(&row["wire"]),
                        gateway.owner.as_ref().unwrap(),
                        window,
                    )
                    .unwrap();
                provider
                    .retain_verified_revocation(&event, gateway.owner.as_ref().unwrap())
                    .unwrap();
                let mut observed = History::open(&root.0.join("publication.db")).unwrap();
                observed
                    .exclusive(|tx| {
                        let value = codec::decode_value(&tx.read(Slot::Primary)?.unwrap())?;
                        let events = codec::get(codec::map(&value)?, 5)?;
                        let V::Array(events) = events else { panic!() };
                        assert!(events.contains(&V::Bytes(event.retained_evidence().to_vec())));
                        Ok(())
                    })
                    .unwrap();
                let applied = negative
                    .apply_verified_event(&mut gateway, event, window)
                    .unwrap();
                assert!(!gateway.owner.as_ref().unwrap().eligible);
                if let authority::Applied::Cleanup(ticket) = applied {
                    assert!(gateway.owner.is_some());
                    transport.close(1).unwrap();
                    ticket.complete(Ok(()));
                    gateway.finish_cleanup(&ticket).unwrap();
                    assert!(gateway.owner.is_none());
                    assert_eq!(transport.closed, vec![1]);
                    return;
                }
                assert_eq!(index, 2);
            }
            if case == "cleanup-retry" {
                transport.fail_close = true;
                assert!(gateway.close_attempt(1, &mut transport).is_err());
                assert!(gateway.owner.is_some());
                transport.fail_close = false;
            }
            gateway.close_attempt(1, &mut transport).unwrap();
            assert!(gateway.owner.is_none());
            assert_eq!(transport.closed, vec![1]);
        });
    }
}
fn verify_bootstrap_fixture(
    j: &serde_json::Value,
    approval: &bootstrap::SuppliedApproval,
) -> codec::Result<bootstrap::VerifiedCommissioning> {
    verify_bootstrap_fixture_profile(j, approval, bootstrap::PROFILE)
}
fn verify_bootstrap_fixture_profile(
    j: &serde_json::Value,
    approval: &bootstrap::SuppliedApproval,
    profile: &str,
) -> codec::Result<bootstrap::VerifiedCommissioning> {
    let references = j["references"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| (k.clone(), unhex(v)))
        .collect();
    let leaves = j["leaves"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| {
            (
                unhex(&serde_json::Value::String(k.clone()))
                    .try_into()
                    .unwrap(),
                unhex(v),
            )
        })
        .collect();
    bootstrap::verify(
        &unhex(&j["package"]),
        approval,
        &bootstrap::CommissioningEvidence {
            approval: &unhex(&j["approval_record"]),
            approval_signature: &unhex(&j["approval_signature"]),
            delivery_signature: &unhex(&j["delivery_signature"]),
            references: &references,
            leaves: &leaves,
        },
        profile,
    )
}
#[test]
fn native_bootstrap_reuses_signed_python_commissioning_and_independent_pins() {
    let (j, mut approval) = bootstrap_fixture();
    let checked = verify_bootstrap_fixture(&j, &approval).unwrap();
    assert_eq!(checked.context().as_slice(), unhex(&j["pair"]["context"]));
    assert_eq!(checked.raw(), unhex(&j["package"]));
    assert_ne!(checked.genesis(), [0; 32]);
    approval.commissioner = [0; 32];
    assert!(verify_bootstrap_fixture(&j, &approval).is_err());
    let (_, mut approval) = bootstrap_fixture();
    approval.package_digest = [0; 32];
    assert!(verify_bootstrap_fixture(&j, &approval).is_err());
    let (_, approval) = bootstrap_fixture();
    for field in [
        "approval_signature",
        "delivery_signature",
        "approval_record",
    ] {
        let mut bad = j.clone();
        let mut bytes = unhex(&bad[field]);
        *bytes.last_mut().unwrap() ^= 1;
        bad[field] = serde_json::Value::String(bytes.iter().map(|b| format!("{b:02x}")).collect());
        assert!(
            verify_bootstrap_fixture(&bad, &approval).is_err(),
            "{field}"
        );
    }
    let mut missing = j.clone();
    let key = missing["leaves"]
        .as_object()
        .unwrap()
        .keys()
        .next()
        .unwrap()
        .clone();
    missing["leaves"].as_object_mut().unwrap().remove(&key);
    assert!(verify_bootstrap_fixture(&missing, &approval).is_err());
}
#[test]
fn native_authority_decoder_is_explicit_and_preserves_connector_limits() {
    use codec::Value as V;
    let map = V::TextMap(std::collections::BTreeMap::from([
        ("zz".into(), V::Uint(1)),
        ("b".into(), V::Uint(2)),
    ]));
    let raw = codec::encode(&map);
    assert_eq!(codec::decode_authority_value(&raw).unwrap(), map);
    assert!(codec::decode_value(&raw).is_err());
    let long = codec::encode(&V::Array(vec![V::Null; 256]));
    assert!(codec::decode_authority_value(&long).is_ok());
    assert!(codec::decode_value(&long).is_err());
    assert!(codec::decode_authority_value(&codec::encode(&V::Array(vec![V::Null; 257]))).is_err());
    assert!(codec::decode_authority_value(&[0xa2, 0x61, b'b', 1, 0x61, b'b', 2]).is_err());
    assert!(codec::decode_authority_value(&[0xa2, 0x62, b'z', b'z', 1, 0x61, b'b', 2]).is_err());
    assert!(codec::decode_authority_value(&[0xa1, 0x61, b'b', 1, 0]).is_err());
}

fn fixture_object(values: Vec<codec::Value>) -> codec::Value {
    codec::Value::Map(
        values
            .into_iter()
            .enumerate()
            .map(|(i, v)| (i as u64, v))
            .collect(),
    )
}
fn fixture_hash(v: &codec::Value) -> codec::Value {
    use sha2::{Digest, Sha256};
    codec::Value::Bytes(Sha256::digest(codec::encode(v)).to_vec())
}
fn fixture_status_journal(
    path: &std::path::Path,
    trust: &currentness::SuppliedPairTrust,
) -> publication::Journal {
    use codec::Value as V;
    let mut journal = publication::Journal::new(History::create(path).unwrap(), anchor_binding());
    let seed = fixture_object(vec![
        V::Array(vec![]),
        V::Array(vec![]),
        V::Array(vec![]),
        V::Array(vec![
            V::Bytes(vec![b'Z'; 32]),
            V::Uint(1),
            V::Uint(1),
            V::Uint(100),
        ]),
    ]);
    journal
        .commission_supplied_seed(&codec::encode(&seed))
        .unwrap();
    journal.commission_status(trust).unwrap();
    journal
}
fn fixture_future_history(
    trust: &currentness::SuppliedPairTrust,
    base: &currentness::RetainedStatus,
) -> (Vec<u8>, Vec<u8>) {
    use codec::Value as V;
    let artifact = fixture_withdrawal(trust, &base.row, 105);
    let reference = codec::get(codec::map(&artifact).unwrap(), 0)
        .unwrap()
        .clone();
    let row = V::Array(vec![
        V::Uint(2),
        V::Uint(101),
        V::Array(vec![]),
        V::Array(vec![reference]),
    ]);
    fixture_status_exchange(
        trust,
        &base.row,
        vec![base.row.clone(), row],
        vec![artifact],
        101,
    )
}
#[test]
fn native_status_journal_retains_boundary_markers_across_restart() {
    let root = Root::new();
    let path = root.0.join("status.db");
    let (_, trust, base) = pair_fixture();
    let mut journal = fixture_status_journal(&path, &trust);
    assert!(journal.commission_status(&trust).is_err());
    let (q, w) = fixture_future_history(&trust, &base);
    let retained = journal
        .apply_status_history(&q, &w, &trust, 101, 102)
        .unwrap();
    let before = journal.poll_publisher_effects(&trust, 103, 104).unwrap();
    assert!(!before.blocks_new_use && before.due.is_empty());
    assert_eq!(before.next_effective, Some(105));
    let crossing = journal.poll_publisher_effects(&trust, 104, 105).unwrap();
    assert!(crossing.blocks_new_use && crossing.due.is_empty());
    let due = journal.poll_publisher_effects(&trust, 105, 106).unwrap();
    assert_eq!(due.due.len(), 1);
    assert_eq!(due.due[0].1, 105);
    drop(journal);
    let mut restarted = publication::Journal::new(History::open(&path).unwrap(), anchor_binding());
    assert_eq!(restarted.read_status(&trust).unwrap(), retained);
    // Retained marker cannot be undone even by an earlier restart clock sample.
    assert_eq!(
        restarted
            .poll_publisher_effects(&trust, 103, 104)
            .unwrap()
            .due,
        due.due
    );
    assert!(restarted.poll_publisher_effects(&trust, 102, 103).is_err());
    assert!(restarted.status_unavailable().unwrap());
    assert!(
        restarted
            .poll_publisher_effects(&trust, 106, 107)
            .unwrap()
            .blocks_new_use
    );
}
#[test]
fn native_status_conflict_is_durable_and_valid_history_cannot_clear_it() {
    use codec::Value as V;
    let root = Root::new();
    let path = root.0.join("conflict.db");
    let (_, trust, base) = pair_fixture();
    let mut journal = fixture_status_journal(&path, &trust);
    let mut artifacts = vec![
        fixture_withdrawal(&trust, &base.row, 105),
        fixture_withdrawal(&trust, &base.row, 106),
    ];
    artifacts.sort_by_key(|a| codec::encode(codec::get(codec::map(a).unwrap(), 0).unwrap()));
    let refs = artifacts
        .iter()
        .map(|a| codec::get(codec::map(a).unwrap(), 0).unwrap().clone())
        .collect();
    let row = V::Array(vec![
        V::Uint(2),
        V::Uint(101),
        V::Array(vec![]),
        V::Array(refs),
    ]);
    let (q, w) = fixture_status_exchange(
        &trust,
        &base.row,
        vec![base.row.clone(), row],
        artifacts,
        101,
    );
    assert!(
        journal
            .apply_status_history(&q, &w, &trust, 101, 102)
            .is_err()
    );
    assert!(journal.status_unavailable().unwrap());
    drop(journal);
    let mut restarted = publication::Journal::new(History::open(&path).unwrap(), anchor_binding());
    assert!(restarted.status_unavailable().unwrap());
    let (q, w) = fixture_status_exchange(&trust, &base.row, vec![base.row.clone()], vec![], 101);
    assert!(
        restarted
            .apply_status_history(&q, &w, &trust, 101, 102)
            .is_err()
    );
    assert_eq!(restarted.read_status(&trust).unwrap(), base);
    assert!(restarted.status_unavailable().unwrap());
}
#[test]
fn native_status_write_failure_rolls_back_both_slots_and_latches_instance() {
    let root = Root::new();
    let path = root.0.join("failure.db");
    let (_, trust, base) = pair_fixture();
    let mut journal = fixture_status_journal(&path, &trust);
    let db = rusqlite::Connection::open(&path).unwrap();
    let read = || {
        db.prepare("SELECT name,value FROM values_store ORDER BY name")
            .unwrap()
            .query_map([], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
            })
            .unwrap()
            .collect::<std::result::Result<Vec<_>, _>>()
            .unwrap()
    };
    let before = read();
    db.execute_batch("CREATE TRIGGER reject_status BEFORE UPDATE ON values_store WHEN NEW.name='.inclusion.json.watermark' BEGIN SELECT RAISE(ABORT,'injected status write failure'); END;").unwrap();
    let (q, w) = fixture_future_history(&trust, &base);
    assert!(
        journal
            .apply_status_history(&q, &w, &trust, 101, 102)
            .is_err()
    );
    assert!(journal.status_unavailable().unwrap());
    assert_eq!(before, read());
    db.execute_batch("DROP TRIGGER reject_status").unwrap();
    assert!(
        journal
            .apply_status_history(&q, &w, &trust, 101, 102)
            .is_err()
    );
    assert!(journal.status_unavailable().unwrap());
}
fn fixture_status_exchange(
    trust: &currentness::SuppliedPairTrust,
    base: &codec::Value,
    rows: Vec<codec::Value>,
    artifacts: Vec<codec::Value>,
    now: u64,
) -> (Vec<u8>, Vec<u8>) {
    use codec::Value as V;
    let query = fixture_object(vec![
        V::Text("NBSR-Connector-Status-Query-review1".into()),
        V::Uint(1),
        V::Bytes(trust.context.to_vec()),
        fixture_hash(&trust.grant),
        V::Bytes(vec![b'Q'; 32]),
        if let V::Array(r) = base {
            r[0].clone()
        } else {
            panic!()
        },
        currentness::status_commitment(base, trust).unwrap(),
    ]);
    let reply = fixture_object(vec![
        V::Text("NBSR-Connector-Status-History-review1".into()),
        V::Uint(1),
        fixture_hash(&query),
        V::Bytes(vec![b'Q'; 32]),
        V::Bytes(trust.context.to_vec()),
        fixture_hash(&trust.grant),
        V::Uint(trust.status_epoch),
        V::Array(rows),
        V::Array(artifacts),
        V::Uint(now),
        V::Uint(now + 20),
    ]);
    (
        codec::encode(&query),
        sign_fixture(&codec::encode(&reply), b"status", 2),
    )
}
fn fixture_withdrawal(
    trust: &currentness::SuppliedPairTrust,
    base: &codec::Value,
    effective: u64,
) -> codec::Value {
    use codec::Value as V;
    let value = fixture_object(vec![
        V::Text("NBSR-Connector-Publisher-Withdrawal-review1".into()),
        V::Uint(1),
        V::Bytes(trust.context.to_vec()),
        fixture_hash(&trust.grant),
        V::Uint(1),
        V::Uint(2),
        currentness::status_commitment(base, trust).unwrap(),
        V::Uint(effective),
        V::Uint(101),
        V::Uint(103),
        V::Text("withdraw".into()),
    ]);
    fixture_object(vec![
        V::Array(vec![
            V::Text("connector-authority-contract-review1".into()),
            V::Uint(3),
            fixture_hash(&value),
        ]),
        V::Bytes(sign_fixture(&codec::encode(&value), b"status", 2)),
    ])
}
#[test]
fn native_status_history_retains_expired_delivery_and_rejects_disappearing_negative() {
    use codec::Value as V;
    let (_, trust, base) = pair_fixture();
    let artifact = fixture_withdrawal(&trust, &base.row, 105);
    let reference = codec::get(codec::map(&artifact).unwrap(), 0)
        .unwrap()
        .clone();
    let future = V::Array(vec![
        V::Uint(2),
        V::Uint(101),
        V::Array(vec![]),
        V::Array(vec![reference.clone()]),
    ]);
    let (q, w) = fixture_status_exchange(
        &trust,
        &base.row,
        vec![base.row.clone(), future.clone()],
        vec![artifact.clone()],
        101,
    );
    let retained = currentness::verify_history(&q, &w, &trust, &base, 101, 102).unwrap();
    let effective = V::Array(vec![
        V::Uint(3),
        V::Uint(105),
        V::Array(vec![reference]),
        V::Array(vec![]),
    ]);
    let (q, w) = fixture_status_exchange(
        &trust,
        &future,
        vec![future.clone(), effective.clone()],
        vec![artifact],
        105,
    );
    let next = currentness::verify_history(&q, &w, &trust, &retained, 105, 106).unwrap();
    assert_eq!(next.row, effective);
    assert_eq!(next.artifacts, retained.artifacts);
    // A newly delivered expired negative is not equivalent to retained history.
    assert!(currentness::verify_history(&q, &w, &trust, &base, 105, 106).is_err());
    let empty = V::Array(vec![
        V::Uint(4),
        V::Uint(106),
        V::Array(vec![]),
        V::Array(vec![]),
    ]);
    let (q, w) = fixture_status_exchange(
        &trust,
        &effective,
        vec![effective.clone(), empty],
        vec![],
        106,
    );
    assert!(currentness::verify_history(&q, &w, &trust, &next, 106, 107).is_err());
}
#[test]
fn native_status_history_distinguishes_authenticated_conflict_from_bad_signature() {
    use codec::Value as V;
    let (_, trust, base) = pair_fixture();
    let mut artifacts = vec![
        fixture_withdrawal(&trust, &base.row, 105),
        fixture_withdrawal(&trust, &base.row, 106),
    ];
    artifacts.sort_by_key(|a| codec::encode(codec::get(codec::map(a).unwrap(), 0).unwrap()));
    let references = artifacts
        .iter()
        .map(|a| codec::get(codec::map(a).unwrap(), 0).unwrap().clone())
        .collect();
    let row = V::Array(vec![
        V::Uint(2),
        V::Uint(101),
        V::Array(vec![]),
        V::Array(references),
    ]);
    let (q, mut w) = fixture_status_exchange(
        &trust,
        &base.row,
        vec![base.row.clone(), row],
        artifacts,
        101,
    );
    assert_eq!(
        currentness::verify_history(&q, &w, &trust, &base, 101, 102),
        Err(currentness::STATUS_CONFLICT)
    );
    *w.last_mut().unwrap() ^= 1;
    assert_ne!(
        currentness::verify_history(&q, &w, &trust, &base, 101, 102),
        Err(currentness::STATUS_CONFLICT)
    );
    assert!(currentness::verify_history(&q, &w, &trust, &base, 101, 102).is_err());
}
#[test]
fn native_source_acceptance_binds_exact_leaf_role_and_inclusion() {
    use codec::Value as V;
    use sha2::{Digest, Sha256};
    let (_, trust, _) = pair_fixture();
    let assignment = trust.sources.values().next().unwrap();
    let receipt = fixture_object(vec![
        V::Text("NBSR-Connector-Source-Acceptance-review1".into()),
        V::Uint(1),
        V::Bytes(assignment.cid.to_vec()),
        V::Bytes(assignment.scope.to_vec()),
        V::Bytes(assignment.domain.to_vec()),
        V::Bytes(assignment.source.to_vec()),
        V::Uint(1),
        V::Uint(1),
        V::Array(vec![
            V::Text("fixture-governance".into()),
            V::Uint(2),
            V::Bytes(vec![b'R'; 32]),
        ]),
        V::Uint(100),
        V::Uint(110),
    ]);
    let raw = codec::encode(&receipt);
    let mut leaf = vec![0];
    leaf.extend(&raw);
    let body = fixture_object(vec![
        V::Text("NBSR-Connector-Source-Cut-Body-review1".into()),
        V::Uint(1),
        V::Bytes(assignment.cid.to_vec()),
        V::Bytes(assignment.scope.to_vec()),
        V::Bytes(assignment.domain.to_vec()),
        V::Bytes(assignment.source.to_vec()),
        V::Uint(1),
        V::Uint(1),
        V::Uint(100),
        V::Uint(1),
        V::Bytes(Sha256::digest(&leaf).to_vec()),
        V::Array(vec![]),
        V::Array(vec![]),
        V::Array(vec![]),
        V::Array(vec![]),
    ]);
    let cut = fixture_object(vec![
        V::Text("NBSR-Connector-Source-Cut-review1".into()),
        V::Uint(1),
        body.clone(),
        fixture_hash(&body),
        V::Uint(101),
        V::Uint(125),
    ]);
    let cut = sign_fixture(&codec::encode(&cut), b"cut", 3);
    let wire = sign_fixture(&raw, b"accept", 4);
    assert_eq!(
        source::verify_acceptance(&wire, assignment, &cut, &[], 101, 102).unwrap(),
        raw
    );
    assert!(source::verify_acceptance(&wire, assignment, &cut, &[vec![0; 32]], 101, 102).is_err());
    assert!(source::verify_acceptance(&wire, assignment, &cut, &[], 105, 106).is_err());
    let swapped = sign_fixture(&raw, b"cut", 3);
    assert!(source::verify_acceptance(&swapped, assignment, &cut, &[], 101, 102).is_err());
    let mut changed = receipt.clone();
    if let V::Map(m) = &mut changed {
        m.insert(10, V::Uint(111));
    }
    assert!(
        source::verify_acceptance(
            &sign_fixture(&codec::encode(&changed), b"accept", 4),
            assignment,
            &cut,
            &[],
            101,
            102
        )
        .is_err()
    );
}

fn anchor_binding() -> anchor::Binding {
    anchor::Binding::supplied(
        [b'I'; 32],
        [b'C'; 32],
        [b'N'; 32],
        [b'S'; 32],
        "gateway-test",
    )
    .unwrap()
}
fn anchor_request(read: bool, changes: &[(u64, codec::Value)]) -> Vec<u8> {
    use codec::Value as V;
    let mut map: std::collections::BTreeMap<u64, V> = vec![
        V::Text("NBSR-Connector-Anchor-Request-review1".into()),
        V::Uint(1),
        V::Bytes(vec![b'C'; 32]),
        V::Bytes(vec![b'N'; 32]),
        V::Text(if read { "read" } else { "advance" }.into()),
        V::Bytes(vec![b'Q'; 32]),
        V::Bytes(vec![b'T'; 32]),
        V::Uint(0),
        V::Bytes(vec![b'G'; 32]),
        V::Uint(1),
        V::Bytes(vec![b'D'; 32]),
    ]
    .into_iter()
    .enumerate()
    .map(|(k, v)| (k as u64, v))
    .collect();
    if read {
        for k in 6..11 {
            map.insert(k, V::Null);
        }
    }
    map.extend(changes.iter().cloned());
    codec::encode(&V::Map(map))
}
#[test]
fn native_anchor_commit_reopen_retry_and_stale_writer() {
    use codec::Value as V;
    let root = Root::new();
    let path = root.0.join("anchor.db");
    let mut a = anchor::Ledger::new(History::create(&path).unwrap(), anchor_binding());
    assert!(
        a.handle_supplied_identity(&anchor_request(true, &[]), "gateway-test")
            .is_err()
    );
    a.commission_supplied_seed([b'G'; 32]).unwrap();
    assert!(a.commission_supplied_seed([b'X'; 32]).is_err());
    assert!(
        a.handle_supplied_identity(&anchor_request(false, &[]), "other")
            .is_err()
    );
    let first = a
        .handle_supplied_identity(&anchor_request(false, &[]), "gateway-test")
        .unwrap();
    assert_eq!(first.status, "advanced");
    assert_eq!(first.sequence, 1);
    assert_eq!(first.transaction, V::Bytes(vec![b'T'; 32]));
    drop(a);
    let mut a = anchor::Ledger::new(History::open(&path).unwrap(), anchor_binding());
    let retry = a
        .handle_supplied_identity(
            &anchor_request(false, &[(5, V::Bytes(vec![b'R'; 32]))]),
            "gateway-test",
        )
        .unwrap();
    assert_eq!(retry.status, "duplicate");
    assert_ne!(retry.request_digest, first.request_digest);
    assert_eq!(retry.challenge, V::Bytes(vec![b'R'; 32]));
    for changes in [
        vec![(10, V::Bytes(vec![b'X'; 32]))],
        vec![(6, V::Bytes(vec![b'U'; 32]))],
    ] {
        assert_eq!(
            a.handle_supplied_identity(&anchor_request(false, &changes), "gateway-test")
                .unwrap()
                .status,
            "conflict"
        );
    }
    let result = a
        .handle_supplied_identity(&anchor_request(true, &[]), "gateway-test")
        .unwrap();
    assert_eq!(result.sequence, 1);
    assert_eq!(result.digest, V::Bytes(vec![b'D'; 32]));
}
#[test]
fn native_anchor_rejects_malformed_without_mutation() {
    use codec::Value as V;
    let root = Root::new();
    let mut a = anchor::Ledger::new(
        History::create(&root.0.join("anchor.db")).unwrap(),
        anchor_binding(),
    );
    a.commission_supplied_seed([b'G'; 32]).unwrap();
    let cases = vec![
        vec![(7, V::Bool(true))],
        vec![(9, V::Uint(2))],
        vec![(3, V::Bytes(vec![b'X'; 32]))],
        vec![(11, V::Null)],
        vec![(6, V::Null)],
        vec![(1, V::Bool(true))],
        vec![(4, V::Text("reset".into()))],
        vec![(5, V::Bytes(vec![0; 3]))],
        vec![(7, V::Uint(u64::MAX)), (9, V::Uint(0))],
    ];
    for changes in cases {
        assert!(
            a.handle_supplied_identity(&anchor_request(false, &changes), "gateway-test")
                .is_err()
        );
        assert_eq!(
            a.handle_supplied_identity(&anchor_request(true, &[]), "gateway-test")
                .unwrap()
                .sequence,
            0
        );
    }
}

fn signed_anchor_response(changes: &[(u64, codec::Value)]) -> Vec<u8> {
    use codec::Value as V;
    use sha2::{Digest, Sha256};
    let mut response: std::collections::BTreeMap<u64, V> = vec![
        V::Text("NBSR-Connector-Anchor-Response-review1".into()),
        V::Uint(1),
        V::Bytes(vec![b'C'; 32]),
        V::Bytes(vec![b'N'; 32]),
        V::Bytes(Sha256::digest(anchor_request(false, &[])).to_vec()),
        V::Bytes(vec![b'Q'; 32]),
        V::Text("advanced".into()),
        V::Uint(1),
        V::Bytes(vec![b'D'; 32]),
        V::Bytes(vec![b'T'; 32]),
        V::Uint(100),
        V::Uint(125),
    ]
    .into_iter()
    .enumerate()
    .map(|(k, v)| (k as u64, v))
    .collect();
    response.extend(changes.iter().cloned());
    let payload = codec::encode(&V::Map(response));
    sign_fixture(&payload, b"anchor", 30)
}

fn anchor_attempt() -> anchor::ReceiptAttempt {
    let trust = anchor::SuppliedReceiptTrust {
        binding: anchor_binding(),
        kid: b"anchor".to_vec(),
        key: ed25519_dalek::SigningKey::from_bytes(&[30; 32])
            .verifying_key()
            .to_bytes(),
        not_before: 90,
        expires: 200,
    };
    anchor::ReceiptAttempt::new(&anchor_request(false, &[]), trust, 100, (0, [b'G'; 32])).unwrap()
}
#[test]
fn native_anchor_signed_receipt_is_bound_and_single_use() {
    let mut attempt = anchor_attempt();
    let receipt = attempt
        .accept(&signed_anchor_response(&[]), 101, 101, 102)
        .unwrap();
    assert_eq!(receipt.sequence(), 1);
    assert!(receipt.matches_binding(&anchor_binding()));
    assert!(
        attempt
            .accept(&signed_anchor_response(&[]), 102, 101, 102)
            .is_err()
    );
}
#[test]
fn native_anchor_rejects_signed_binding_time_and_signature_failures() {
    use codec::Value as V;
    for change in [
        (1, V::Bool(true)),
        (2, V::Bytes(vec![b'X'; 32])),
        (3, V::Bytes(vec![b'X'; 32])),
        (4, V::Bytes(vec![b'X'; 32])),
        (5, V::Bytes(vec![b'X'; 32])),
        (6, V::Text("current".into())),
        (7, V::Uint(2)),
        (8, V::Bytes(vec![b'X'; 32])),
        (9, V::Bytes(vec![b'X'; 32])),
        (10, V::Uint(103)),
        (11, V::Uint(102)),
        (12, V::Null),
    ] {
        assert!(
            anchor_attempt()
                .accept(&signed_anchor_response(&[change]), 101, 101, 102)
                .is_err()
        );
    }
    let mut bad = signed_anchor_response(&[]);
    *bad.last_mut().unwrap() ^= 1;
    assert!(anchor_attempt().accept(&bad, 101, 101, 102).is_err());
    for now in [99, 3_000_101] {
        let mut a = anchor_attempt();
        assert!(
            a.accept(&signed_anchor_response(&[]), now, 101, 102)
                .is_err()
        );
        assert!(
            a.accept(&signed_anchor_response(&[]), 101, 101, 102)
                .is_err()
        );
    }
    assert!(
        anchor_attempt()
            .accept(&signed_anchor_response(&[]), 101, 101, 104)
            .is_err()
    );
}

#[test]
fn native_publication_anchor_commit_and_deferred_negative_recheck() {
    use codec::Value as V;
    use publication::{Journal, Recovery};
    let (j, pair_trust, pair_status) = pair_fixture();
    let pair_request = unhex(&j["cases"][0]["request"]);
    let pair_response = unhex(&j["cases"][0]["response"]);
    let retained = std::collections::BTreeMap::from([(pair_trust.status_domain, None)]);
    use sha2::{Digest, Sha256};
    let binding = anchor::Binding::supplied(
        pair_trust.cid,
        pair_trust.context,
        [b'N'; 32],
        Sha256::digest(codec::encode(&pair_trust.scope)).into(),
        "gateway-test",
    )
    .unwrap();
    let root = Root::new();
    let path = root.0.join("publication.db");
    let mut journal = Journal::new(History::create(&path).unwrap(), binding.clone());
    let seed = codec::encode(&V::Map((0..4).map(|k| (k, V::Array(vec![]))).collect()));
    let genesis = journal.commission_supplied_seed(&seed).unwrap();
    let paired = currentness::verify(
        &pair_request,
        &pair_response,
        &pair_trust,
        &retained,
        &pair_status,
        [b'R'; 32],
        None,
        101,
        102,
        false,
    )
    .unwrap();
    let source_assignment = pair_trust.sources[&pair_trust.status_domain].clone();
    let source_wire = paired.cuts()[&pair_trust.status_domain].clone();
    let checked =
        source::verify_cut(&source_wire, &source_assignment, None, &[], 101, 102).unwrap();
    let body_digest = V::Bytes(Sha256::digest(codec::encode(checked.body())).to_vec());
    let V::Array(cose) = codec::decode_value(&source_wire[1..]).unwrap() else {
        panic!("fixture COSE")
    };
    let V::Bytes(payload) = &cose[2] else {
        panic!("fixture payload")
    };
    let reference = V::Array(vec![
        V::Text("connector-authority-contract-review1".into()),
        V::Uint(1),
        V::Bytes(Sha256::digest(payload).to_vec()),
    ]);
    let artifact = V::Map(std::collections::BTreeMap::from([
        (0, reference),
        (1, V::Bytes(source_wire.clone())),
    ]));
    let make_snapshot = |transaction| {
        codec::encode(&V::Map(
            vec![
                V::Text("NBSR-Connector-Safety-Snapshot-review1".into()),
                V::Uint(1),
                V::Bytes(vec![b'C'; 32]),
                V::Bytes(vec![b'N'; 32]),
                V::Uint(1),
                V::Bytes(vec![transaction; 32]),
                genesis.clone(),
                V::Array(vec![V::Array(vec![
                    V::Bytes(source_assignment.domain.to_vec()),
                    V::Uint(1),
                    V::Uint(1),
                    body_digest.clone(),
                ])]),
                V::Array(vec![]),
                V::Array(vec![]),
                V::Array(vec![]),
                V::Array(vec![artifact.clone()]),
            ]
            .into_iter()
            .enumerate()
            .map(|(k, v)| (k as u64, v))
            .collect(),
        ))
    };
    let snapshot = make_snapshot(b'T');
    // Explicit semantic fixture, not an authority callback for registration.
    let verify = |raw: &[u8], prior: &[u8], negative: &[V]| -> storage::Result<()> {
        if raw != snapshot || prior != seed || !negative.is_empty() {
            return Err("fixture semantic rejection".into());
        }
        currentness::verify(
            &pair_request,
            &pair_response,
            &pair_trust,
            &retained,
            &pair_status,
            [b'R'; 32],
            None,
            101,
            102,
            false,
        )?;
        Ok(())
    };
    journal.prepare(&snapshot, verify).unwrap();
    assert!(journal.prepare(&make_snapshot(b'U'), verify).is_err());
    drop(journal);
    let mut journal = Journal::new(History::open(&path).unwrap(), binding.clone());
    let request = journal.advance_request([b'Q'; 32], verify).unwrap();
    let mut ledger = anchor::Ledger::new(
        History::create(&root.0.join("separate-anchor.db")).unwrap(),
        binding.clone(),
    );
    let g: [u8; 32] = codec::bytes(&genesis, 32, false)
        .unwrap()
        .try_into()
        .unwrap();
    ledger.commission_supplied_seed(g).unwrap();
    let committed = ledger
        .handle_supplied_identity(&request, "gateway-test")
        .unwrap();
    let response = signed_anchor_response(&[
        (4, committed.request_digest.clone()),
        (8, committed.digest.clone()),
    ]);
    let trust = anchor::SuppliedReceiptTrust {
        binding: binding.clone(),
        kid: b"anchor".to_vec(),
        key: ed25519_dalek::SigningKey::from_bytes(&[30; 32])
            .verifying_key()
            .to_bytes(),
        not_before: 90,
        expires: 200,
    };
    let mut attempt = anchor::ReceiptAttempt::new(&request, trust.clone(), 100, (0, g)).unwrap();
    assert_eq!(
        journal
            .reconcile(&mut attempt, &response, 101, 101, 102, verify)
            .unwrap(),
        Recovery::FinalizedRequiresFreshAuthority
    );
    assert!(journal.prepare(&snapshot, verify).is_err());
    // A separately restored predecessor cannot reconcile against the advanced anchor.
    let mut restored = Journal::new(
        History::create(&root.0.join("restored.db")).unwrap(),
        binding.clone(),
    );
    restored.commission_supplied_seed(&seed).unwrap();
    let read = anchor_request(true, &[]);
    let current = ledger
        .handle_supplied_identity(&read, "gateway-test")
        .unwrap();
    let current_wire = signed_anchor_response(&[
        (4, current.request_digest),
        (6, V::Text("current".into())),
        (8, current.digest),
    ]);
    let mut attempt = anchor::ReceiptAttempt::new(&read, trust.clone(), 100, (0, g)).unwrap();
    assert!(
        restored
            .reconcile(&mut attempt, &current_wire, 101, 101, 102, verify)
            .is_err()
    );
    restored.prepare(&snapshot, verify).unwrap();
    let event = codec::encode(&V::Array(vec![V::Text("SUPPLIED-NEGATIVE-FIXTURE".into())]));
    restored.retain_supplied_negative(&event).unwrap();
    assert!(restored.advance_request([b'Q'; 32], verify).is_err());
    let mut attempt = anchor::ReceiptAttempt::new(&request, trust, 100, (0, g)).unwrap();
    assert!(
        restored
            .reconcile(&mut attempt, &response, 101, 101, 102, verify)
            .is_err()
    );
    // Existing publisher-status state must never be silently dropped by the
    // currently narrower native journal, even when its primary is valid.
    let mut raw = History::open(&path).unwrap();
    raw.exclusive(|tx| tx.replace(Slot::Watermark, b"retained-status-fixture"))
        .unwrap();
    assert!(journal.prepare(&snapshot, verify).is_err());
    raw.exclusive(|tx| {
        assert_eq!(
            tx.read(Slot::Watermark)?,
            Some(b"retained-status-fixture".to_vec())
        );
        Ok(())
    })
    .unwrap();
}

fn source_fixture(changes: &[(u64, codec::Value)]) -> (source::SuppliedAssignment, Vec<u8>) {
    use codec::Value as V;
    use sha2::{Digest, Sha256};
    let role = |kid: &[u8], seed| source::SuppliedRole {
        kid: kid.to_vec(),
        key: ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
            .verifying_key()
            .to_bytes(),
        not_before: 90,
        expires: 200,
    };
    let assignment = source::SuppliedAssignment {
        cid: [b'I'; 32],
        scope: [b'S'; 32],
        domain: [b'D'; 32],
        source: [b'A'; 32],
        epoch: 1,
        cut: role(b"cut", 3),
        acceptance: role(b"accept", 4),
        allowlist: std::collections::BTreeSet::from([("fixture-governance".into(), 2)]),
        initial_size: 0,
        initial_root: Sha256::digest([]).into(),
    };
    let mut body: std::collections::BTreeMap<u64, V> = vec![
        V::Text("NBSR-Connector-Source-Cut-Body-review1".into()),
        V::Uint(1),
        V::Bytes(assignment.cid.to_vec()),
        V::Bytes(assignment.scope.to_vec()),
        V::Bytes(assignment.domain.to_vec()),
        V::Bytes(assignment.source.to_vec()),
        V::Uint(1),
        V::Uint(1),
        V::Uint(100),
        V::Uint(0),
        V::Bytes(assignment.initial_root.to_vec()),
        V::Array(vec![]),
        V::Array(vec![]),
        V::Array(vec![]),
        V::Array(vec![]),
    ]
    .into_iter()
    .enumerate()
    .map(|(k, v)| (k as u64, v))
    .collect();
    body.extend(changes.iter().cloned());
    let body = V::Map(body);
    let signed = V::Map(
        vec![
            V::Text("NBSR-Connector-Source-Cut-review1".into()),
            V::Uint(1),
            body.clone(),
            V::Bytes(Sha256::digest(codec::encode(&body)).to_vec()),
            V::Uint(101),
            V::Uint(125),
        ]
        .into_iter()
        .enumerate()
        .map(|(k, v)| (k as u64, v))
        .collect(),
    );
    (assignment, sign_fixture(&codec::encode(&signed), b"cut", 3))
}
#[test]
fn native_source_authenticates_empty_cut_and_rechecks_retained_currentness() {
    let (s, wire) = source_fixture(&[]);
    let cut = source::verify_cut(&wire, &s, None, &[], 101, 102).unwrap();
    assert_eq!(cut.wire(), wire);
    assert_eq!(cut.expires(), 125);
    assert_eq!(
        codec::uint(codec::get(codec::map(cut.body()).unwrap(), 7).unwrap()).unwrap(),
        1
    );
    assert!(source::verify_cut(&wire, &s, Some(&wire), &[], 101, 102).is_ok());
    assert!(source::verify_cut(&wire, &s, Some(&wire), &[], 105, 106).is_err());
    let (_, fork) = source_fixture(&[(8, codec::Value::Uint(101))]);
    assert!(source::verify_cut(&fork, &s, Some(&wire), &[], 101, 102).is_err());
}
#[test]
fn native_source_rejects_signed_wrong_bindings_empty_log_claims_and_roles() {
    use codec::Value as V;
    for change in [
        (1, V::Bool(true)),
        (2, V::Bytes(vec![b'X'; 32])),
        (3, V::Bytes(vec![b'X'; 32])),
        (4, V::Bytes(vec![b'X'; 32])),
        (5, V::Bytes(vec![b'X'; 32])),
        (6, V::Uint(2)),
        (7, V::Uint(0)),
        (8, V::Uint(103)),
        (10, V::Bytes(vec![0; 32])),
        (
            11,
            V::Array(vec![V::Array(vec![
                V::Text("fixture-governance".into()),
                V::Uint(2),
                V::Bytes(vec![0; 32]),
            ])]),
        ),
        (15, V::Null),
    ] {
        let (s, wire) = source_fixture(&[change]);
        assert!(source::verify_cut(&wire, &s, None, &[], 101, 102).is_err());
    }
    let (mut s, wire) = source_fixture(&[]);
    s.cut = s.acceptance.clone();
    assert!(source::verify_cut(&wire, &s, None, &[], 101, 102).is_err());
}
#[test]
fn native_source_complete_set_requires_exact_dependency_join() {
    use codec::Value as V;
    use std::collections::BTreeMap;
    let (s, wire) = source_fixture(&[]);
    let assignments = BTreeMap::from([(s.domain, s.clone())]);
    let wires = BTreeMap::from([(s.domain, wire)]);
    let retained = BTreeMap::from([(s.domain, None)]);
    let paths = BTreeMap::from([(s.domain, vec![])]);
    assert_eq!(
        source::verify_set(&assignments, &wires, &retained, &paths, 101, 102)
            .unwrap()
            .len(),
        1
    );
    assert!(
        source::verify_set(&assignments, &BTreeMap::new(), &retained, &paths, 101, 102).is_err()
    );
    let (_, wire) = source_fixture(&[(
        14,
        V::Array(vec![V::Array(vec![
            V::Bytes(vec![b'E'; 32]),
            V::Uint(1),
            V::Uint(1),
        ])]),
    )]);
    assert!(
        source::verify_set(
            &assignments,
            &BTreeMap::from([(s.domain, wire)]),
            &retained,
            &paths,
            101,
            102
        )
        .is_err()
    );
}
#[test]
fn native_source_consistency_rejects_extra_nodes_and_checks_non_power_of_two() {
    use sha2::{Digest, Sha256};
    let leaf = |c| Sha256::digest([0, c]).to_vec();
    let node = |a: &[u8], b: &[u8]| {
        let mut x = vec![1];
        x.extend(a);
        x.extend(b);
        Sha256::digest(x).to_vec()
    };
    let (a, b, c, d) = (leaf(1), leaf(2), leaf(3), leaf(4));
    let ab = node(&a, &b);
    let abc = node(&ab, &c);
    let cd = node(&c, &d);
    let abcd = node(&ab, &cd);
    let proof = vec![c.clone(), d, ab];
    source::consistency(3, 4, &abc, &abcd, &proof).unwrap();
    let mut bad = proof.clone();
    bad[0][0] ^= 1;
    assert!(source::consistency(3, 4, &abc, &abcd, &bad).is_err());
    let mut extra = proof;
    extra.push(a);
    assert!(source::consistency(3, 4, &abc, &abcd, &extra).is_err());
    assert!(source::consistency(4, 3, &abcd, &abc, &[]).is_err());
}

#[test]
fn native_currentness_matches_twenty_existing_python_signed_cases() {
    let (j, trust, status) = pair_fixture();
    let retained = std::collections::BTreeMap::from([(trust.status_domain, None)]);
    for case in j["cases"].as_array().unwrap() {
        let result = currentness::verify(
            &unhex(&case["request"]),
            &unhex(&case["response"]),
            &trust,
            &retained,
            &status,
            [b'R'; 32],
            None,
            101,
            102,
            false,
        );
        assert_eq!(
            result.is_ok(),
            case["accepted"].as_bool().unwrap(),
            "{}",
            case["name"]
        );
        if let Ok(checked) = result {
            assert_eq!(checked.expires(), 125);
            assert_eq!(checked.cuts().len(), 1);
            assert_eq!(codec::bytes(checked.digest(), 32, false).unwrap().len(), 32);
            assert!(!codec::encode(checked.state()).is_empty());
        }
    }
}
#[test]
fn native_currentness_preserves_latch_retained_state_and_freshness() {
    let (j, trust, status) = pair_fixture();
    let request = unhex(&j["cases"][0]["request"]);
    let response = unhex(&j["cases"][0]["response"]);
    let retained = std::collections::BTreeMap::from([(trust.status_domain, None)]);
    let result = currentness::verify(
        &request, &response, &trust, &retained, &status, [b'R'; 32], None, 101, 102, false,
    )
    .unwrap();
    assert!(
        currentness::verify(
            &request, &response, &trust, &retained, &status, [b'R'; 32], None, 101, 102, true
        )
        .is_err()
    );
    assert!(
        currentness::verify(
            &request, &response, &trust, &retained, &status, [b'R'; 32], None, 105, 106, false
        )
        .is_err()
    );
    assert!(
        currentness::verify(
            &request, &response, &trust, &retained, &status, [b'X'; 32], None, 101, 102, false
        )
        .is_err()
    );
    let retained = result
        .cuts()
        .iter()
        .map(|(d, w)| (*d, Some(w.clone())))
        .collect();
    let state = codec::encode(result.state());
    assert!(
        currentness::verify(
            &request,
            &response,
            &trust,
            &retained,
            &status,
            [b'R'; 32],
            Some(&state),
            101,
            102,
            false
        )
        .is_ok()
    );
    assert!(
        currentness::verify(
            &request, &response, &trust, &retained, &status, [b'R'; 32], None, 101, 102, false
        )
        .is_err()
    );
    let mut bad = response;
    *bad.last_mut().unwrap() ^= 1;
    assert!(
        currentness::verify(
            &request,
            &bad,
            &trust,
            &retained,
            &status,
            [b'R'; 32],
            Some(&state),
            101,
            102,
            false
        )
        .is_err()
    );
}

#[test]
fn wal_full_atomic_slots_reopen_with_python_schema() {
    let root = Root::new();
    let path = root.0.join("history.db");
    let mut db = History::create(&path).unwrap();
    db.exclusive(|tx| {
        assert!(tx.read(Slot::Primary)?.is_none());
        tx.replace(Slot::Watermark, b"floor")?;
        tx.replace(Slot::Primary, b"state")
    })
    .unwrap();
    drop(db);
    let mut db = History::open(&path).unwrap();
    db.exclusive(|tx| {
        assert_eq!(tx.read(Slot::Primary)?, Some(b"state".to_vec()));
        assert_eq!(tx.read(Slot::Watermark)?, Some(b"floor".to_vec()));
        Ok(())
    })
    .unwrap();
    drop(db);
    let raw = rusqlite::Connection::open(&path).unwrap();
    let names: Vec<String> = raw
        .prepare("SELECT name FROM values_store ORDER BY name")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(names, [".inclusion.json.watermark", "inclusion.json"]);
}
#[test]
fn rollback_discards_both_slots_and_allows_known_retry() {
    let root = Root::new();
    let mut db = History::create(&root.0.join("history.db")).unwrap();
    let failed: storage::Result<()> = db.exclusive(|tx| {
        tx.replace(Slot::Watermark, b"floor")?;
        tx.replace(Slot::Primary, b"state")?;
        Err("injected before commit".into())
    });
    assert!(failed.is_err());
    db.exclusive(|tx| {
        assert!(tx.read(Slot::Primary)?.is_none());
        assert!(tx.read(Slot::Watermark)?.is_none());
        tx.replace(Slot::Primary, b"retry")
    })
    .unwrap();
}
#[test]
fn competing_writer_is_rejected_without_poisoning_retry() {
    let root = Root::new();
    let path = root.0.join("history.db");
    let mut first = History::create(&path).unwrap();
    let mut second = History::open(&path).unwrap();
    first
        .exclusive(|tx| {
            tx.replace(Slot::Primary, b"first")?;
            assert!(second.exclusive(|_| Ok(())).is_err());
            Ok(())
        })
        .unwrap();
    second
        .exclusive(|tx| {
            assert_eq!(tx.read(Slot::Primary)?, Some(b"first".to_vec()));
            Ok(())
        })
        .unwrap();
}
#[test]
fn missing_existing_and_wrong_mode_never_bootstrap_or_migrate() {
    let root = Root::new();
    let path = root.0.join("history.db");
    assert!(History::open(&path).is_err());
    assert!(!path.exists());
    let raw = rusqlite::Connection::open(&path).unwrap();
    raw.execute_batch("CREATE TABLE values_store(name TEXT PRIMARY KEY,value BLOB NOT NULL)")
        .unwrap();
    drop(raw);
    assert!(History::open(&path).is_err());
    assert!(History::create(&path).is_err());
    let raw = rusqlite::Connection::open(&path).unwrap();
    let mode: String = raw
        .pragma_query_value(None, "journal_mode", |r| r.get(0))
        .unwrap();
    assert_eq!(mode, "delete");
}
#[test]
fn caught_unwind_retains_uncertain_latch_and_rolls_back() {
    let root = Root::new();
    let path = root.0.join("history.db");
    let mut db = History::create(&path).unwrap();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _: storage::Result<()> = db.exclusive(|tx| {
            tx.replace(Slot::Primary, b"pending")?;
            panic!("injected unwind")
        });
    }));
    assert!(result.is_err());
    assert!(db.exclusive(|_| Ok(())).is_err());
    drop(db);
    let mut reopened = History::open(&path).unwrap();
    reopened
        .exclusive(|tx| {
            assert!(tx.read(Slot::Primary)?.is_none());
            Ok(())
        })
        .unwrap();
}

#[path = "../../nbsr-transport/tests/support/connector_stage3_fixture.rs"]
mod stage3_fixture;
use stage3_fixture::{Root, pair_fixture, sign_fixture, unhex};

#[test]
fn native_publication_capacity_reject_keeps_readable_retained_negatives() {
    use codec::Value as V;
    let root = Root::new();
    let path = root.0.join("history.db");
    let mut journal = publication::Journal::new(History::create(&path).unwrap(), anchor_binding());
    let seed = codec::encode(&V::Map((0..4).map(|k| (k, V::Array(vec![]))).collect()));
    journal.commission_supplied_seed(&seed).unwrap();
    for i in 0..64 {
        journal
            .retain_supplied_negative(&codec::encode(&V::Uint(i)))
            .unwrap();
    }
    let mut reader = History::open(&path).unwrap();
    let before = reader
        .exclusive(|tx| tx.read(Slot::Primary))
        .unwrap()
        .unwrap();
    assert!(
        journal
            .retain_supplied_negative(&codec::encode(&V::Uint(64)))
            .is_err()
    );
    assert_eq!(
        reader
            .exclusive(|tx| tx.read(Slot::Primary))
            .unwrap()
            .unwrap(),
        before
    );
    drop(journal);
    let mut journal = publication::Journal::new(History::open(&path).unwrap(), anchor_binding());
    journal
        .retain_supplied_negative(&codec::encode(&V::Uint(0)))
        .unwrap();
    codec::decode_value(&before).unwrap();
}

#[test]
fn native_publication_rejects_event_that_cannot_fit_nested_byte_string() {
    use codec::Value as V;
    let root = Root::new();
    let path = root.0.join("history.db");
    let mut journal = publication::Journal::new(History::create(&path).unwrap(), anchor_binding());
    let seed = codec::encode(&V::Map((0..4).map(|k| (k, V::Array(vec![]))).collect()));
    journal.commission_supplied_seed(&seed).unwrap();
    let event = codec::encode(&V::Array(vec![
        V::Bytes(vec![1; 9000]),
        V::Bytes(vec![2; 9000]),
    ]));
    assert!(codec::decode_value(&event).is_ok());
    let mut reader = History::open(&path).unwrap();
    let before = reader.exclusive(|tx| tx.read(Slot::Primary)).unwrap();
    assert!(journal.retain_supplied_negative(&event).is_err());
    assert_eq!(
        reader.exclusive(|tx| tx.read(Slot::Primary)).unwrap(),
        before
    );
}

#[test]
fn native_publication_rejects_seed_that_cannot_be_reopened() {
    use codec::Value as V;
    let root = Root::new();
    let path = root.0.join("history.db");
    let mut journal = publication::Journal::new(History::create(&path).unwrap(), anchor_binding());
    let seed = codec::encode(&V::Map(
        (0..4).map(|k| (k, V::Bytes(vec![1; 5000]))).collect(),
    ));
    assert!(codec::decode_value(&seed).is_ok());
    assert!(journal.commission_supplied_seed(&seed).is_err());
    let mut reader = History::open(&path).unwrap();
    assert!(
        reader
            .exclusive(|tx| tx.read(Slot::Primary))
            .unwrap()
            .is_none()
    );
}

#[test]
fn native_currentness_rechecks_retained_signed_withdrawal_boundary() {
    use codec::Value as V;
    let (j, trust, _) = pair_fixture();
    let request = unhex(&j["cases"][0]["request"]);
    let original = codec::decode_value(&unhex(&j["cases"][0]["response"])).unwrap();
    let V::Array(pair) = original else { panic!() };
    let payload = |value: &V| {
        let V::Bytes(wire) = value else { panic!() };
        let V::Array(parts) = codec::decode_value(&wire[1..]).unwrap() else {
            panic!()
        };
        let V::Bytes(raw) = &parts[2] else { panic!() };
        codec::decode_value(raw).unwrap()
    };
    let mut publisher = payload(&pair[0]);
    let mut status_wire = payload(&pair[1]);
    use sha2::{Digest, Sha256};
    let h = |v: &V| V::Bytes(Sha256::digest(codec::encode(v)).to_vec());
    let txt = |s: &str| V::Text(s.into());
    let grant = h(&trust.grant);
    let withdrawal = V::Map(
        vec![
            txt("NBSR-Connector-Publisher-Withdrawal-review1"),
            V::Uint(1),
            V::Bytes(trust.context.to_vec()),
            grant.clone(),
            V::Uint(1),
            V::Uint(2),
            V::Bytes(vec![b'W'; 32]),
            V::Uint(103),
            V::Uint(100),
            V::Uint(125),
            txt("withdraw"),
        ]
        .into_iter()
        .enumerate()
        .map(|(k, v)| (k as u64, v))
        .collect(),
    );
    let reference = V::Array(vec![
        txt("connector-authority-contract-review1"),
        V::Uint(3),
        h(&withdrawal),
    ]);
    let wire = sign_fixture(&codec::encode(&withdrawal), b"status", 2);
    let mut state = codec::get(codec::map(&publisher).unwrap(), 6)
        .unwrap()
        .clone();
    if let V::Map(m) = &mut state {
        let V::Array(artifacts) = m.get_mut(&1).unwrap() else {
            panic!()
        };
        artifacts.push(V::Map(std::collections::BTreeMap::from([
            (0, reference.clone()),
            (1, V::Bytes(wire.clone())),
        ])));
        artifacts.sort_by_key(|v| codec::encode(codec::get(codec::map(v).unwrap(), 0).unwrap()));
        m.insert(4, V::Array(vec![reference.clone()]));
    }
    let state_digest = h(&V::Array(vec![
        txt("NBSR-Connector-Currentness-State-draft1"),
        V::Uint(1),
        V::Bytes(trust.context.to_vec()),
        state.clone(),
    ]));
    if let V::Map(m) = &mut publisher {
        m.insert(6, state);
        m.insert(7, state_digest.clone());
    }
    let row = V::Array(vec![
        V::Uint(2),
        V::Uint(100),
        V::Array(vec![]),
        V::Array(vec![reference.clone()]),
    ]);
    let mut commitment = vec![
        txt("NBSR-Connector-Publisher-Ledger-review1"),
        V::Uint(1),
        V::Bytes(trust.context.to_vec()),
        grant,
        V::Uint(1),
    ];
    if let V::Array(r) = &row {
        commitment.extend_from_slice(r);
    }
    if let V::Map(m) = &mut status_wire {
        m.insert(6, state_digest);
        m.insert(7, V::Uint(2));
        m.insert(8, h(&V::Array(commitment)));
    }
    let response = codec::encode(&V::Array(vec![
        V::Bytes(sign_fixture(&codec::encode(&publisher), b"publisher", 1)),
        V::Bytes(sign_fixture(&codec::encode(&status_wire), b"status", 2)),
    ]));
    let mut retained_status = currentness::RetainedStatus {
        row,
        artifacts: vec![(codec::encode(&reference), wire)],
    };
    let retained = std::collections::BTreeMap::from([(trust.status_domain, None)]);
    assert_eq!(
        currentness::verify(
            &request,
            &response,
            &trust,
            &retained,
            &retained_status,
            [b'R'; 32],
            None,
            101,
            102,
            false
        )
        .unwrap()
        .expires(),
        103
    );
    assert!(
        currentness::verify(
            &request,
            &response,
            &trust,
            &retained,
            &retained_status,
            [b'R'; 32],
            None,
            102,
            103,
            false
        )
        .is_err()
    );
    retained_status.artifacts.clear();
    assert!(
        currentness::verify(
            &request,
            &response,
            &trust,
            &retained,
            &retained_status,
            [b'R'; 32],
            None,
            101,
            102,
            false
        )
        .is_err()
    );
}

#[path = "../../nbsr-transport/tests/support/connector_commissioned_fixture.rs"]
mod commissioned_fixture;
