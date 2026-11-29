//! Composed development control-plane trial; not application admission.
use super::*;
use codec::Value as V;
use sha2::{Digest, Sha256};
pub(crate) fn with_fixture(
    run: impl FnOnce(&mut genesis_provider::GenesisAuthority<'_>, &V, u64, &std::cell::Cell<u64>),
) {
    let root = Root::new();
    with_fixture_at(&root, "none", false, run)
}
fn with_fixture_at(
    root: &Root,
    phase: &str,
    reopen: bool,
    run: impl FnOnce(&mut genesis_provider::GenesisAuthority<'_>, &V, u64, &std::cell::Cell<u64>),
) {
    with_fixture_extended(root, phase, reopen, false, |p, b, n, m, _, _, _| {
        run(p, b, n, m)
    })
}
fn with_fixture_extended(
    root: &Root,
    phase: &str,
    reopen: bool,
    r2: bool,
    run: impl FnOnce(
        &mut genesis_provider::GenesisAuthority<'_>,
        &V,
        u64,
        &std::cell::Cell<u64>,
        &mut anchor::Ledger,
        &anchor::SuppliedReceiptTrust,
        &genesis_provider::VerifiedBootstrap,
    ),
) {
    let open = |name: &str| {
        let path = root.0.join(name);
        if reopen {
            History::open(&path)
        } else {
            History::create(&path)
        }
        .unwrap()
    };
    let (j, approval) = bootstrap_fixture_json(if r2 {
        include_str!("../fixtures/connector_bootstrap_native_r2_epoch.json")
    } else {
        include_str!("../fixtures/connector_bootstrap_native_epoch.json")
    });
    let now = j["pair"]["lower"].as_u64().unwrap();
    let (_, trust, _) = stage3_fixture::pair_from_json(&j["pair"].to_string());
    let required: Vec<_> = trust.sources.keys().copied().collect();
    let required = required.try_into().unwrap();
    with_governing(&j, now, |ctx| {
        let raw = unhex(&j["registration"]);
        let body = codec::decode_value(&raw).unwrap();
        if r2 {
            assert!(
                verify_bootstrap_fixture(&j, &approval).is_err(),
                "v1 must not accept v2 evidence"
            );
            let (_, mut altered, _) = stage3_fixture::pair_from_json(&j["pair"].to_string());
            let source = altered
                .sources
                .values_mut()
                .find(|s| {
                    s.allowlist
                        .iter()
                        .any(|(p, _)| p == "nbsr-federation-revocation-inclusion-dev-v2")
                })
                .unwrap();
            source
                .allowlist
                .retain(|(p, _)| p != "nbsr-federation-revocation-inclusion-dev-v2");
            assert!(
                genesis_provider::verify_bootstrap(
                    verify_bootstrap_fixture_profile(
                        &j,
                        &approval,
                        bootstrap::PROFILE_WITH_ALLOWLISTS
                    )
                    .unwrap(),
                    &raw,
                    ctx,
                    &altered,
                    &required
                )
                .is_err(),
                "source allowlist is bound by signed commissioning"
            );
        }
        let verified = genesis_provider::verify_bootstrap(
            verify_bootstrap_fixture_profile(
                &j,
                &approval,
                if r2 {
                    bootstrap::PROFILE_WITH_ALLOWLISTS
                } else {
                    bootstrap::PROFILE
                },
            )
            .unwrap(),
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
        let mut journal = publication::Journal::new(open("publication.db"), binding.clone());
        let mut anchor = anchor::Ledger::new(open("anchor.db"), binding.clone());
        let mut importer = bootstrap::Import::new(open("bootstrap.db"), open("custody.db"));
        if !reopen {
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
        } else {
            importer
                .commit(&verified, |_| Err("restart must not reimport".into()))
                .unwrap();
        }
        let boot = if reopen { b'b' } else { b'B' };
        let nonce = if reopen { b't' } else { b'T' };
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
            V::Bytes(vec![boot; 32]),
            V::Bytes(vec![nonce; 32]),
            V::Uint(now * 1_000_000),
            V::Uint(now * 1_000_000),
        ]));
        let mut time_attempt = initial::InitialTimeAttempt::new(
            time_trust.clone(),
            trust.cid,
            scope_hash,
            [boot; 32],
            [nonce; 32],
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
        let anchor_trust = anchor::SuppliedReceiptTrust {
            binding,
            kid: b"anchor".to_vec(),
            key: ed25519_dalek::SigningKey::from_bytes(&[30; 32])
                .verifying_key()
                .to_bytes(),
            not_before: now - 100,
            expires: now + 1000,
        };
        let crash = |at: &str| {
            if !reopen && phase == at {
                std::process::exit(73);
            }
        };
        crash("before-pending");
        let mut request = if reopen && phase != "before-pending" {
            provider.recovery_request([b'r'; 32]).unwrap()
        } else {
            provider.prepare([b'X'; 32], [b'Q'; 32]).unwrap()
        };
        if !reopen {
            assert!(provider.retry_prepared([b'u'; 32]).is_err());
        }
        crash("after-pending");
        loop {
            let committed = anchor
                .handle_supplied_identity(&request, "gateway-a")
                .unwrap();
            crash("after-anchor");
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
            let mut attempt = anchor::ReceiptAttempt::new(
                &request,
                anchor_trust.clone(),
                10,
                (0, verified.commissioned().genesis()),
            )
            .unwrap();
            let result = provider.reconcile(&mut attempt, &sign_fixture(&payload, b"anchor", 30));
            if reopen && phase == "restore-old" {
                assert!(
                    result.is_err(),
                    "older finalized slots must reject the newer anchor"
                );
                return;
            }
            let result = result.unwrap();
            if result == publication::Recovery::RetrySamePending {
                assert!(reopen && phase == "after-pending");
                request = provider.retry_prepared([b'u'; 32]).unwrap();
                continue;
            }
            assert!(matches!(
                result,
                publication::Recovery::FinalizedRequiresFreshAuthority
                    | publication::Recovery::MatchedRequiresFreshAuthority
            ));
            break;
        }
        crash("after-finalization");
        if !reopen && phase == "restore-old" {
            let mut retained = History::open(&root.0.join("publication.db")).unwrap();
            let slots = retained
                .exclusive(|tx| {
                    Ok((
                        tx.read(Slot::Primary)?.unwrap(),
                        tx.read(Slot::Watermark)?.unwrap(),
                    ))
                })
                .unwrap();
            let mut backup = History::create(&root.0.join("old-backup.db")).unwrap();
            backup
                .exclusive(|tx| {
                    tx.replace(Slot::Primary, &slots.0)?;
                    tx.replace(Slot::Watermark, &slots.1)
                })
                .unwrap();
            drop(backup);
            drop(retained);
            let mut gateway = owner::Gateway::new(body.clone(), [8; 16], 0).unwrap();
            let peer = codec::bytes(
                codec::get(codec::map(&body).unwrap(), 8).unwrap(),
                32,
                false,
            )
            .unwrap()
            .try_into()
            .unwrap();
            gateway.attach(1, [b's'; 16], peer, now).unwrap();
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
            gateway
                .handle(
                    1,
                    &registration_envelope(proof, 24578, 2),
                    now,
                    Some(&mut provider),
                    &mut transport,
                )
                .unwrap()
                .unwrap();
            let request = provider.prepare_refresh([b'Y'; 32], [b'y'; 32]).unwrap();
            assert_eq!(
                anchor
                    .handle_supplied_identity(&request, "gateway-a")
                    .unwrap()
                    .sequence,
                2
            );
            std::process::exit(73);
        }
        run(
            &mut provider,
            &body,
            now,
            &monotonic,
            &mut anchor,
            &anchor_trust,
            &verified,
        )
    })
}

#[test]
fn process_crash_worker() {
    let Ok(path) = std::env::var("NBSR_STAGE3_CRASH_ROOT") else {
        return;
    };
    let phase = std::env::var("NBSR_STAGE3_CRASH_PHASE").unwrap();
    assert!(
        [
            "before-pending",
            "after-pending",
            "after-anchor",
            "after-finalization",
            "restore-old"
        ]
        .contains(&phase.as_str())
    );
    let root = Root(std::path::PathBuf::from(path));
    assert_eq!(root.0.canonicalize().unwrap(), root.0);
    assert_eq!(
        root.0.parent().unwrap(),
        std::env::temp_dir().canonicalize().unwrap()
    );
    assert!(
        root.0
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("nbsr-storage-")
    );
    assert_eq!(std::fs::read_dir(&root.0).unwrap().count(), 0);
    with_fixture_at(&root, &phase, false, |_, _, _, _| {
        panic!("crash point not reached")
    });
}
#[test]
fn process_crash_recovery_rechecks_native_provider() {
    use std::{
        process::{Command, Stdio},
        time::{Duration, Instant},
    };
    struct Child(std::process::Child);
    impl Drop for Child {
        fn drop(&mut self) {
            if self.0.try_wait().ok().flatten().is_none() {
                let _ = self.0.kill();
            }
            let _ = self.0.wait();
        }
    }
    for phase in [
        "before-pending",
        "after-pending",
        "after-anchor",
        "after-finalization",
        "restore-old",
    ] {
        let root = Root::new();
        let mut child = Child(
            Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "commissioned_fixture::process_crash_worker",
                    "--test-threads=1",
                ])
                .env("NBSR_STAGE3_CRASH_ROOT", &root.0)
                .env("NBSR_STAGE3_CRASH_PHASE", phase)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let start = Instant::now();
        let status = loop {
            if let Some(s) = child.0.try_wait().unwrap() {
                break s;
            }
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "owned crash worker deadline"
            );
            std::thread::sleep(Duration::from_millis(10));
        };
        assert_eq!(status.code(), Some(73), "{phase}");
        if phase == "restore-old" {
            let mut backup = History::open(&root.0.join("old-backup.db")).unwrap();
            let slots = backup
                .exclusive(|tx| {
                    Ok((
                        tx.read(Slot::Primary)?.unwrap(),
                        tx.read(Slot::Watermark)?.unwrap(),
                    ))
                })
                .unwrap();
            let mut restored = History::open(&root.0.join("publication.db")).unwrap();
            restored
                .exclusive(|tx| {
                    tx.replace(Slot::Primary, &slots.0)?;
                    tx.replace(Slot::Watermark, &slots.1)
                })
                .unwrap();
        }
        let registered = std::cell::Cell::new(false);
        with_fixture_at(&root, phase, true, |provider, body, now, _| {
            registered.set(true);
            let mut gateway = owner::Gateway::new(body.clone(), [8; 16], 0).unwrap();
            assert!(
                gateway.owner.is_none(),
                "restart must not restore live owner"
            );
            let peer = codec::bytes(codec::get(codec::map(body).unwrap(), 8).unwrap(), 32, false)
                .unwrap()
                .try_into()
                .unwrap();
            gateway.attach(1, [b's'; 16], peer, now).unwrap();
            let mut transport = LocalRegistrationTransport::default();
            let challenge = gateway
                .handle(
                    1,
                    &registration_envelope(body.clone(), 24576, 1),
                    now,
                    Some(provider),
                    &mut transport,
                )
                .unwrap()
                .unwrap();
            let proof = registration_proof(body, &challenge, &mut transport);
            gateway
                .handle(
                    1,
                    &registration_envelope(proof, 24578, 2),
                    now,
                    Some(provider),
                    &mut transport,
                )
                .unwrap()
                .unwrap();
            assert!(gateway.owner.as_ref().unwrap().eligible);
            provider.poll_owner(&mut gateway).unwrap();
            let ticket = gateway.begin_cleanup(1).unwrap();
            assert!(gateway.finish_cleanup(&ticket).is_err());
            ticket.complete(Ok(()));
            gateway.finish_cleanup(&ticket).unwrap();
            assert!(gateway.owner.is_none());
        });
        assert_eq!(registered.get(), phase != "restore-old");
    }
}

#[test]
fn pending_r2_negative_requires_anchored_safe_successor() {
    for (index, mode) in [
        (0, authority::R2Mode::Controller),
        (1, authority::R2Mode::Normal),
        (2, authority::R2Mode::Emergency),
    ] {
        let root = Root::new();
        with_fixture_extended(
            &root,
            "none",
            false,
            true,
            |provider, body, now, _, ledger, anchor_trust, bootstrap| {
                let mut gateway = owner::Gateway::new(body.clone(), [8; 16], 0).unwrap();
                let peer =
                    codec::bytes(codec::get(codec::map(body).unwrap(), 8).unwrap(), 32, false)
                        .unwrap()
                        .try_into()
                        .unwrap();
                gateway.attach(1, [b's'; 16], peer, now).unwrap();
                let mut transport = LocalRegistrationTransport::default();
                let challenge = gateway
                    .handle(
                        1,
                        &registration_envelope(body.clone(), 24576, 1),
                        now,
                        Some(provider),
                        &mut transport,
                    )
                    .unwrap()
                    .unwrap();
                let proof = registration_proof(body, &challenge, &mut transport);
                gateway
                    .handle(
                        1,
                        &registration_envelope(proof, 24578, 2),
                        now,
                        Some(provider),
                        &mut transport,
                    )
                    .unwrap()
                    .unwrap();
                let pending = provider.prepare_refresh([b'Y'; 32], [b'j'; 32]).unwrap();
                let advanced = ledger
                    .handle_supplied_identity(&pending, "gateway-a")
                    .unwrap();
                let mut retained = History::open(&root.0.join("publication.db")).unwrap();
                let pending_bytes = retained
                    .exclusive(|tx| {
                        let raw = tx.read(Slot::Primary)?.unwrap();
                        let value = codec::decode_value(&raw)?;
                        Ok(codec::get(codec::map(&value)?, 4)?.clone())
                    })
                    .unwrap();
                let response = |answer: anchor::Committed| {
                    codec::encode(&fixture_object(vec![
                        V::Text("NBSR-Connector-Anchor-Response-review1".into()),
                        V::Uint(1),
                        V::Bytes(bootstrap.commissioned().context().to_vec()),
                        V::Bytes(vec![b'N'; 32]),
                        answer.request_digest,
                        answer.challenge,
                        V::Text(answer.status.into()),
                        V::Uint(answer.sequence),
                        answer.digest,
                        answer.transaction,
                        V::Uint(now),
                        V::Uint(now + 3),
                    ]))
                };
                let fixture: serde_json::Value = serde_json::from_str(include_str!(
                    "../fixtures/connector_registered_r2_native.json"
                ))
                .unwrap();
                let row = &fixture["rows"][index];
                let trust = serde_json::to_vec(&row["trust"]).unwrap();
                let window = clock::TimeWindow {
                    earliest: now,
                    latest: now,
                };
                let mut negative =
                    authority::LocalAuthorityProvider::from_registered_r2_supplied_test_trust(
                        &trust,
                        Sha256::digest(&trust).into(),
                        gateway.owner.as_ref().unwrap().binding.clone(),
                        window,
                        mode,
                        &codec::encode(body),
                    )
                    .unwrap();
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
                let ticket = match negative
                    .apply_verified_event(&mut gateway, event, window)
                    .unwrap()
                {
                    authority::Applied::Cleanup(ticket) => Some(*ticket),
                    _ => None,
                };
                assert!(!gateway.owner.as_ref().unwrap().eligible);
                retained
                    .exclusive(|tx| {
                        let raw = tx.read(Slot::Primary)?.unwrap();
                        let value = codec::decode_value(&raw)?;
                        assert_eq!(codec::get(codec::map(&value)?, 4)?, &pending_bytes);
                        Ok(())
                    })
                    .unwrap();
                let mut late = anchor::ReceiptAttempt::new(
                    &pending,
                    anchor_trust.clone(),
                    10,
                    (0, bootstrap.commissioned().genesis()),
                )
                .unwrap();
                let payload = response(advanced);
                assert_eq!(
                    provider
                        .reconcile(&mut late, &sign_fixture(&payload, b"anchor", 30))
                        .unwrap(),
                    publication::Recovery::ScopeUnavailableRecoveryOnly
                );
                assert!(provider.poll_owner(&mut gateway).is_err());
                let fresh: serde_json::Value = serde_json::from_str(include_str!(
                    "../fixtures/connector_bootstrap_native_r2_epoch.json"
                ))
                .unwrap();
                assert!(
                    provider
                        .prepare_negative_successor(
                            unhex(&fresh["pair"]["request"]),
                            unhex(&fresh["pair"]["response"]),
                            [b'W'; 32],
                            [b'w'; 32]
                        )
                        .is_err(),
                    "old positive view omits retained denial"
                );
                let row = &fresh["successors"][index];
                let request = provider
                    .prepare_negative_successor(
                        unhex(&row["request"]),
                        unhex(&row["response"]),
                        [b'Z'; 32],
                        [b'z'; 32],
                    )
                    .unwrap();
                let advanced = ledger
                    .handle_supplied_identity(&request, "gateway-a")
                    .unwrap();
                assert_eq!(advanced.sequence, 3);
                let mut attempt = anchor::ReceiptAttempt::new(
                    &request,
                    anchor_trust.clone(),
                    10,
                    (0, bootstrap.commissioned().genesis()),
                )
                .unwrap();
                let payload = response(advanced);
                assert_eq!(
                    provider
                        .reconcile(&mut attempt, &sign_fixture(&payload, b"anchor", 30))
                        .unwrap(),
                    publication::Recovery::ScopeUnavailableRecoveryOnly
                );
                assert!(provider.poll_owner(&mut gateway).is_err());
                retained
                    .exclusive(|tx| {
                        let raw = tx.read(Slot::Primary)?.unwrap();
                        let value = codec::decode_value(&raw)?;
                        let m = codec::map(&value)?;
                        assert_eq!(codec::get(m, 4)?, &V::Null);
                        let V::Array(entries) = codec::get(m, 3)? else {
                            panic!("entries")
                        };
                        assert_eq!(entries.len(), 3);
                        let V::Array(last) = entries.last().unwrap() else {
                            panic!("entry")
                        };
                        let V::Bytes(raw) = &last[0] else {
                            panic!("snapshot")
                        };
                        let value = codec::decode_value(raw)?;
                        let V::Array(denials) = codec::get(codec::map(&value)?, 8)? else {
                            panic!("denials")
                        };
                        assert_eq!(denials.len(), 1);
                        Ok(())
                    })
                    .unwrap();
                let ticket = ticket.unwrap_or_else(|| gateway.begin_cleanup(1).unwrap());
                assert!(gateway.finish_cleanup(&ticket).is_err());
                ticket.complete(Ok(()));
                gateway.finish_cleanup(&ticket).unwrap();
                assert!(gateway.owner.is_none());
            },
        );
    }
}
