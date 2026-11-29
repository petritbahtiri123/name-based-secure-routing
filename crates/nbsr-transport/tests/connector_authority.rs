use authority::clock;
#[path = "../src/connector_authority.rs"]
mod authority;
#[path = "../src/connector_cleanup.rs"]
#[allow(dead_code)] // This target exercises only the connected authority seam.
mod cleanup;
#[path = "../src/connector_control.rs"]
#[allow(dead_code)]
mod codec;
#[path = "../src/connector_initial_time.rs"]
#[allow(dead_code)]
mod initial;
#[path = "../src/connector_registration.rs"]
#[allow(dead_code)]
mod owner;
#[path = "../src/connector_signature.rs"]
#[allow(dead_code)]
mod signature;
use authority::{Applied, LocalAuthorityProvider, TimeWindow};
use codec::{Value as V, bytes, get, map};
use owner::{Binding, Gateway, Owner};
use sha2::{Digest, Sha256};

#[test]
fn r1_interval_failure_latches_existing_authority_clock() {
    let (_, mut provider) = setup();
    let observation = authority::Observation {
        earliest_us: 1_750_000_100_000_000,
        latest_us: 1_750_000_100_000_000,
        monotonic_us: 10,
        read_latency_us: 0,
    };
    assert!(provider.observe_interval(observation, 10, 1).is_ok());
    assert!(
        provider
            .observe_interval(observation, 1_000_011, 1)
            .is_err()
    );
    assert!(provider.observe_interval(observation, 10, 1).is_err());
    assert!(!provider.registration_ready());
}

#[path = "support/connector_normal_kar.rs"]
mod normal_kar;

#[test]
fn r1_subsecond_monotonic_rollback_latches_even_when_utc_floor_is_unchanged() {
    let (_, mut provider) = setup();
    let observation = authority::Observation {
        earliest_us: 1_750_000_100_000_000,
        latest_us: 1_750_000_100_000_000,
        monotonic_us: 10,
        read_latency_us: 0,
    };
    let first = provider.observe_interval(observation, 20, 1).unwrap();
    assert_eq!(first, observation.interval(19, 1).unwrap());
    assert_eq!(
        provider.observe_interval(observation, 20, 1).unwrap(),
        first
    );
    assert!(provider.observe_interval(observation, 19, 1).is_err());
    assert!(provider.observe_interval(observation, 21, 1).is_err());
    assert!(!provider.registration_ready());
}

fn fixture() -> serde_json::Value {
    serde_json::from_str(include_str!(
        "../../../vectors/connector-authority-local-v1/cases.json"
    ))
    .unwrap()
}
fn hex(s: &str) -> Vec<u8> {
    s.as_bytes()
        .chunks_exact(2)
        .map(|v| u8::from_str_radix(std::str::from_utf8(v).unwrap(), 16).unwrap())
        .collect()
}
fn wire(name: &str) -> Vec<u8> {
    hex(fixture()["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == name)
        .unwrap()["wire"]
        .as_str()
        .unwrap())
}
fn clock() -> TimeWindow {
    TimeWindow {
        earliest: 1750000100,
        latest: 1750000100,
    }
}
fn setup() -> (Gateway, LocalAuthorityProvider) {
    setup_with(|_| {})
}
fn setup_with(change: impl FnOnce(&mut serde_json::Value)) -> (Gateway, LocalAuthorityProvider) {
    let raw = include_bytes!("../../../vectors/connector-registration-development-v1/request.cbor");
    let envelope = codec::decode(codec::ALPN, raw).unwrap();
    let mut request = get(map(&envelope).unwrap(), 5).unwrap().clone();
    if let V::Map(fields) = &mut request {
        fields.insert(3, V::Bytes(vec![b'S'; 32]));
        fields.insert(4, V::Bytes(vec![b'O'; 32]));
        let inventory = hex(fixture()["trust"]["dependency_inventory"].as_str().unwrap());
        fields.insert(12, V::Bytes(Sha256::digest(inventory).to_vec()));
    }
    let fields = map(&request).unwrap();
    let b32 = |k| -> [u8; 32] {
        bytes(get(fields, k).unwrap(), 32, false)
            .unwrap()
            .try_into()
            .unwrap()
    };
    let gateway = if let V::Text(s) = get(fields, 6).unwrap() {
        s.clone()
    } else {
        panic!()
    };
    let mut g = Gateway::new(request.clone(), [8; 16], 0).unwrap();
    g.attach(1, [b's'; 16], b32(8), clock().earliest).unwrap();
    // Explicit synthetic owner setup, NOT an admission by the new provider.
    g.owner = Some(Owner {
        binding: Binding {
            profile: "connector-registration-development-v1".into(),
            action: 24576,
            connection: 1,
            session: [b's'; 16],
            peer: b32(8),
            service: b32(3),
            gateway,
            operator: b32(4),
            digest: Sha256::digest(codec::encode(&request)).into(),
            dependencies: b32(12),
            policy: b32(5),
        },
        registration: [1; 16],
        generation: 1,
        expires: 1750000300,
        digest: [9; 32],
        eligible: true,
    });
    let mut trust = fixture()["trust"].clone();
    change(&mut trust);
    let data = serde_json::to_vec(&trust).unwrap();
    let pin = Sha256::digest(&data).into(); // Test caller explicitly supplies this trust, not a network pin.
    let provider = LocalAuthorityProvider::from_supplied_test_trust(
        &data,
        pin,
        g.owner.as_ref().unwrap().binding.clone(),
        clock(),
    )
    .unwrap();
    (g, provider)
}

fn provider_for(
    trust: &serde_json::Value,
    binding: Binding,
) -> codec::Result<LocalAuthorityProvider> {
    let data = serde_json::to_vec(trust).unwrap();
    LocalAuthorityProvider::from_supplied_test_trust(
        &data,
        Sha256::digest(&data).into(),
        binding,
        clock(),
    )
}

#[test]
fn supplied_dependency_inventory_must_bind_exact_owner_and_target() {
    let (g, _) = setup();
    let binding = g.owner.as_ref().unwrap().binding.clone();
    let trust = fixture()["trust"].clone();
    let mut wrong = binding.clone();
    wrong.dependencies = [99; 32];
    assert!(
        provider_for(&trust, wrong).is_err(),
        "unrelated dependency digest"
    );
    let mut wrong_trust = trust.clone();
    let unrelated = codec::encode(&V::Array(vec![]));
    wrong_trust["dependency_inventory"] = hex_string(&unrelated).into();
    let mut wrong = binding;
    wrong.dependencies = Sha256::digest(unrelated).into();
    assert!(
        provider_for(&wrong_trust, wrong).is_err(),
        "target absent from inventory"
    );
}

fn hex_string(raw: &[u8]) -> String {
    raw.iter().map(|b| format!("{b:02x}")).collect()
}

fn change_cbor(trust: &mut serde_json::Value, name: &str, change: impl FnOnce(&mut V)) {
    let mut value = codec::decode_value(&hex(trust[name].as_str().unwrap())).unwrap();
    change(&mut value);
    let raw = codec::encode(&value);
    trust[name] = hex_string(&raw).into();
    if name == "bundle" {
        trust["bundle_digest"] = hex_string(&Sha256::digest(&raw)).into();
    }
}

#[test]
fn inconsistent_supplied_configuration_is_rejected_even_when_repinned() {
    let (g, _) = setup();
    let mut accepted = Vec::new();
    for case in [
        "logs",
        "witnesses",
        "thresholds",
        "profiles",
        "roots",
        "controllers",
        "staleness",
        "classes",
        "messages",
        "effects",
        "required",
        "class_minimum",
        "independence",
        "signer_key_alias",
        "witness_key_alias",
    ] {
        let mut trust = fixture()["trust"].clone();
        match case {
            "signer_key_alias" => trust["signers"][1]["key"] = trust["signers"][0]["key"].clone(),
            "witness_key_alias" => {
                trust["witnesses"][1]["key"] = trust["witnesses"][0]["key"].clone()
            }
            "classes" | "messages" | "effects" | "required" | "class_minimum" | "independence" => {
                change_cbor(&mut trust, "policy", |value| {
                    let V::Map(fields) = value else { panic!() };
                    match case {
                        "classes" => {
                            fields.insert(6, V::Array(vec![V::Uint(5)]));
                        }
                        "messages" => {
                            fields.insert(7, V::Array(vec![V::Uint(1)]));
                        }
                        "effects" => {
                            fields.insert(9, V::Array(vec![V::Text("allow".into())]));
                        }
                        "required" => {
                            fields.insert(4, V::Bool(false));
                        }
                        _ => {
                            let V::Array(groups) = fields.get_mut(&5).unwrap() else {
                                panic!()
                            };
                            let V::Map(group) = &mut groups[0] else {
                                panic!()
                            };
                            if case == "class_minimum" {
                                group.insert(5, V::Array(vec![]));
                            } else {
                                group.insert(9, V::Bool(false));
                            }
                        }
                    }
                    fields.insert(2, V::Null);
                    let digest = Sha256::digest(codec::encode(&V::Map(fields.clone()))).to_vec();
                    fields.insert(2, V::Bytes(digest));
                });
                let policy = codec::decode_value(&hex(trust["policy"].as_str().unwrap())).unwrap();
                change_cbor(&mut trust, "bundle", |value| {
                    let V::Map(fields) = value else { panic!() };
                    fields.insert(41, get(map(&policy).unwrap(), 2).unwrap().clone());
                });
            }
            _ => change_cbor(&mut trust, "bundle", |value| {
                let V::Map(fields) = value else { panic!() };
                let key = match case {
                    "logs" => 35,
                    "witnesses" => 36,
                    "thresholds" => 37,
                    "profiles" => 38,
                    "roots" => 33,
                    "controllers" => 39,
                    "staleness" => 40,
                    _ => unreachable!(),
                };
                fields.insert(
                    key,
                    if case == "staleness" {
                        V::Uint(901)
                    } else {
                        V::Array(vec![])
                    },
                );
            }),
        }
        if provider_for(&trust, g.owner.as_ref().unwrap().binding.clone()).is_ok() {
            accepted.push(case);
        }
    }
    assert!(
        accepted.is_empty(),
        "inconsistent contexts accepted: {accepted:?}"
    );
}

#[test]
fn signed_malformed_records_reject_without_owner_mutation() {
    let mut accepted = Vec::new();
    for name in [
        "finite-terminal",
        "invalid-reason",
        "boolean-reason",
        "zero-validity",
        "timestamp-overflow",
    ] {
        let (g, mut p) = setup();
        let before = g.owner.clone();
        if p.verify_normal_event(&wire(name), g.owner.as_ref().unwrap(), clock())
            .is_ok()
        {
            accepted.push(name);
        }
        assert_eq!(g.owner, before);
    }
    assert!(
        accepted.is_empty(),
        "signed malformed records accepted: {accepted:?}"
    );
}

#[test]
fn fresh_event_for_same_record_retains_binding_without_reapplying_effect() {
    for row in fixture()["replays"].as_array().unwrap() {
        let (mut g, mut p) = setup();
        let first = hex(row["first"].as_str().unwrap());
        let fresh = hex(row["fresh"].as_str().unwrap());
        let event = p
            .verify_normal_event(&first, g.owner.as_ref().unwrap(), clock())
            .unwrap();
        let applied = p.apply_verified_event(&mut g, event, clock()).unwrap();
        let before = g.owner.clone();
        let event = p
            .verify_normal_event(&fresh, g.owner.as_ref().unwrap(), clock())
            .unwrap();
        assert!(matches!(
            p.apply_verified_event(&mut g, event, clock()).unwrap(),
            Applied::Idempotent
        ));
        assert_eq!(g.owner, before);
        // The same fresh binding also retries idempotently. A pending cleanup
        // remains owned by its original ticket, with no second close attempt.
        let event = p
            .verify_normal_event(&fresh, g.owner.as_ref().unwrap(), clock())
            .unwrap();
        assert!(matches!(
            p.apply_verified_event(&mut g, event, clock()).unwrap(),
            Applied::Idempotent
        ));
        if let Applied::Cleanup(ticket) = applied {
            ticket.complete(Ok(()));
            g.finish_cleanup(&ticket).unwrap();
            assert!(g.owner.is_none());
        }
    }
}

#[test]
fn final_apply_rechecks_all_selected_evidence_deadlines() {
    // Existing signed witness statements expire at 1750000200.
    for boundary in [1750000200, 1750000201] {
        let (mut g, mut p) = setup();
        let event = p
            .verify_normal_event(&wire("deny"), g.owner.as_ref().unwrap(), clock())
            .unwrap();
        let before = g.owner.clone();
        let result = p.apply_verified_event(
            &mut g,
            event,
            TimeWindow {
                earliest: boundary,
                latest: boundary,
            },
        );
        assert_eq!(
            result.is_ok(),
            boundary == 1750000200,
            "witness statement boundary {boundary}"
        );
        if result.is_err() {
            assert_eq!(g.owner, before);
        }
    }
    for role in ["signers", "log", "witnesses"] {
        for boundary in [1750000101, 1750000102] {
            let (mut g, mut p) = setup_with(|trust| {
                if role == "log" {
                    trust[role]["expires"] = 1750000101u64.into();
                } else {
                    for row in trust[role].as_array_mut().unwrap() {
                        row["expires"] = 1750000101u64.into();
                    }
                }
            });
            let event = p
                .verify_normal_event(&wire("deny"), g.owner.as_ref().unwrap(), clock())
                .unwrap();
            let before = g.owner.clone();
            let result = p.apply_verified_event(
                &mut g,
                event,
                TimeWindow {
                    earliest: boundary,
                    latest: boundary,
                },
            );
            assert_eq!(
                result.is_ok(),
                boundary == 1750000101,
                "{role} deadline {boundary}"
            );
            if result.is_err() {
                assert_eq!(g.owner, before);
            }
        }
    }
}

#[test]
fn native_cases_match_independent_oracle_without_positive_authority() {
    for row in fixture()["cases"].as_array().unwrap() {
        let (g, mut p) = setup_with(|trust| {
            if let Some(anchor) = row.get("supplied_anchor") {
                trust["anchor"] = anchor.clone();
            }
        });
        assert!(!p.registration_ready());
        let result = p.verify_normal_event(
            &hex(row["wire"].as_str().unwrap()),
            g.owner.as_ref().unwrap(),
            clock(),
        );
        assert_eq!(
            result.is_ok(),
            row["accepted"].as_bool().unwrap(),
            "{}: {:?}",
            row["name"],
            result.err()
        );
    }
}

#[test]
fn old_retained_anchor_accepts_fresh_containing_checkpoint() {
    let row = fixture()["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "old-retained-anchor")
        .unwrap()
        .clone();
    assert_eq!(row["accepted"], true);
    let (mut g, mut p) = setup_with(|t| t["anchor"] = row["supplied_anchor"].clone());
    let event = p
        .verify_normal_event(
            &wire("old-retained-anchor"),
            g.owner.as_ref().unwrap(),
            clock(),
        )
        .unwrap();
    assert!(matches!(
        p.apply_verified_event(&mut g, event, clock()).unwrap(),
        Applied::Cleanup(_)
    ));
}
#[test]
fn verified_termination_retains_owner_until_exact_confirmation() {
    let (mut g, mut p) = setup();
    let event = p
        .verify_normal_event(&wire("terminate"), g.owner.as_ref().unwrap(), clock())
        .unwrap();
    let Applied::Cleanup(ticket) = p.apply_verified_event(&mut g, event, clock()).unwrap() else {
        panic!()
    };
    assert!(g.owner.is_some());
    assert!(!g.owner.as_ref().unwrap().eligible);
    assert!(g.finish_cleanup(&ticket).is_err());
    ticket.complete(Err("synthetic failure"));
    assert!(g.finish_cleanup(&ticket).is_err());
    let retry = g.retry_cleanup(&ticket).unwrap();
    retry.complete(Ok(()));
    assert!(g.finish_cleanup(&ticket).is_err());
    g.finish_cleanup(&retry).unwrap();
    assert!(g.owner.is_none());
}
#[test]
fn deny_new_retains_owner_and_retry_is_idempotent() {
    let (mut g, mut p) = setup();
    let event = p
        .verify_normal_event(&wire("deny"), g.owner.as_ref().unwrap(), clock())
        .unwrap();
    assert!(matches!(
        p.apply_verified_event(&mut g, event, clock()).unwrap(),
        Applied::Denied
    ));
    assert!(g.owner.is_some());
    assert!(!g.owner.as_ref().unwrap().eligible);
    let event = p
        .verify_normal_event(&wire("deny"), g.owner.as_ref().unwrap(), clock())
        .unwrap();
    assert!(matches!(
        p.apply_verified_event(&mut g, event, clock()).unwrap(),
        Applied::Idempotent
    ));
}
#[test]
fn wrong_owner_after_verification_cannot_mutate_replacement() {
    let (mut g, mut p) = setup();
    let event = p
        .verify_normal_event(&wire("terminate"), g.owner.as_ref().unwrap(), clock())
        .unwrap();
    g.owner.as_mut().unwrap().generation += 1;
    let before = g.owner.clone();
    assert!(p.apply_verified_event(&mut g, event, clock()).is_err());
    assert_eq!(g.owner, before);
}

#[test]
fn changed_session_request_dependency_or_provider_cannot_apply() {
    for field in ["session", "request", "dependency", "provider", "revision"] {
        let (mut g, mut p) = setup();
        let event = p
            .verify_normal_event(&wire("deny"), g.owner.as_ref().unwrap(), clock())
            .unwrap();
        match field {
            "session" => g.owner.as_mut().unwrap().binding.session = [44; 16],
            "request" => g.owner.as_mut().unwrap().binding.digest = [44; 32],
            "dependency" => g.owner.as_mut().unwrap().binding.dependencies = [44; 32],
            "provider" => p = setup().1,
            "revision" => {
                let other = p
                    .verify_normal_event(&wire("deny"), g.owner.as_ref().unwrap(), clock())
                    .unwrap();
                p.apply_verified_event(&mut g, other, clock()).unwrap();
                // Restore the exact synthetic owner snapshot to isolate revision.
                g.owner.as_mut().unwrap().eligible = true;
            }
            _ => unreachable!(),
        }
        let before = g.owner.clone();
        assert!(
            p.apply_verified_event(&mut g, event, clock()).is_err(),
            "{field}"
        );
        assert_eq!(g.owner, before);
    }
}

#[test]
fn retained_fresh_event_rejects_rebinding_to_another_signed_record() {
    let value = fixture();
    let pairs = value["replays"].as_array().unwrap();
    let (mut g, mut p) = setup();
    for name in ["first", "fresh"] {
        let event = p
            .verify_normal_event(
                &hex(pairs[0][name].as_str().unwrap()),
                g.owner.as_ref().unwrap(),
                clock(),
            )
            .unwrap();
        p.apply_verified_event(&mut g, event, clock()).unwrap();
    }
    let before = g.owner.clone();
    assert!(
        p.verify_normal_event(
            &hex(pairs[1]["fresh"].as_str().unwrap()),
            g.owner.as_ref().unwrap(),
            clock()
        )
        .is_err()
    );
    assert_eq!(g.owner, before);
}
#[test]
fn stale_clock_and_bad_evidence_preserve_owner() {
    let (mut g, mut p) = setup();
    let before = g.owner.clone();
    assert!(
        p.verify_normal_event(&wire("bad-signature"), g.owner.as_ref().unwrap(), clock())
            .is_err()
    );
    assert!(
        p.verify_normal_event(
            &wire("deny"),
            g.owner.as_ref().unwrap(),
            TimeWindow {
                earliest: 1750000500,
                latest: 1750000500
            }
        )
        .is_err()
    );
    assert_eq!(g.owner, before);
    let (_, mut p) = setup();
    let event = p
        .verify_normal_event(&wire("deny"), g.owner.as_ref().unwrap(), clock())
        .unwrap();
    assert!(
        p.apply_verified_event(
            &mut g,
            event,
            TimeWindow {
                earliest: 99,
                latest: 99
            }
        )
        .is_err()
    );
    assert_eq!(g.owner, before);
}

fn time_role() -> initial::SuppliedInitialTimeTrust {
    initial::SuppliedInitialTimeTrust {
        cid: [3; 32],
        scope_digest: [4; 32],
        kid: b"tim".to_vec(),
        public_key: ed25519_dalek::SigningKey::from_bytes(&[1; 32])
            .verifying_key()
            .to_bytes(),
        not_before: 1750000000,
        expires_at: 1750000200,
        max_drift_ppb: 1000,
    }
}
fn signed_measurement(
    t: initial::SuppliedInitialTimeTrust,
    sent: u64,
    received: u64,
    seed: u8,
) -> initial::VerifiedInitialTime {
    use ed25519_dalek::Signer;
    let value = V::Map(
        [
            (0, V::Text("NBSR-Connector-Initial-Time-review1".into())),
            (1, V::Uint(1)),
            (2, V::Bytes(t.cid.to_vec())),
            (3, V::Bytes(vec![5; 32])),
            (4, V::Bytes(vec![6; 32])),
            (5, V::Uint(1750000100000000)),
            (6, V::Uint(1750000100000000)),
        ]
        .into_iter()
        .collect(),
    );
    let raw = codec::encode(&value);
    assert_eq!(t.kid.len(), 3);
    let mut protected = vec![0xa2, 1, 0x27, 4, 0x43];
    protected.extend(&t.kid);
    let transcript = codec::encode(&V::Array(vec![
        V::Text("Signature1".into()),
        V::Bytes(protected.clone()),
        V::Bytes(vec![]),
        V::Bytes(raw.clone()),
    ]));
    let signature = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]).sign(&transcript);
    let mut signed = vec![0xd2];
    signed.extend(codec::encode(&V::Array(vec![
        V::Bytes(protected),
        V::Map(Default::default()),
        V::Bytes(raw.clone()),
        V::Bytes(signature.to_bytes().to_vec()),
    ])));
    let (cid, scope) = (t.cid, t.scope_digest);
    initial::InitialTimeAttempt::new(t, cid, scope, [5; 32], [6; 32], sent)
        .unwrap()
        .accept_measurement(&signed, &raw, received, 0)
        .unwrap()
}

#[test]
fn signed_clock_is_rechecked_at_native_negative_commit() {
    let (mut g, mut p) = setup();
    p.bind_initial_time_test_role(time_role()).unwrap();
    p.install_initial_time(signed_measurement(time_role(), 10, 110, 1), 110)
        .unwrap();
    let event = p
        .verify_normal_event_with_initial_time(&wire("deny"), g.owner.as_ref().unwrap(), 120)
        .unwrap();
    assert!(matches!(
        p.apply_verified_event_with_initial_time(&mut g, event, 130)
            .unwrap(),
        Applied::Denied
    ));
    assert!(!g.owner.as_ref().unwrap().eligible);
    assert!(!p.registration_ready());
}

#[test]
fn signed_clock_expiry_before_commit_preserves_owner_and_latches_provider() {
    let (mut g, mut p) = setup();
    p.bind_initial_time_test_role(time_role()).unwrap();
    p.install_initial_time(signed_measurement(time_role(), 10, 110, 1), 110)
        .unwrap();
    let event = p
        .verify_normal_event_with_initial_time(&wire("deny"), g.owner.as_ref().unwrap(), 120)
        .unwrap();
    let owner = g.owner.clone();
    assert!(
        p.apply_verified_event_with_initial_time(&mut g, event, 1_000_111)
            .is_err()
    );
    assert_eq!(g.owner, owner);
    assert!(
        p.install_initial_time(
            signed_measurement(time_role(), 1_000_200, 1_000_210, 1),
            1_000_210
        )
        .is_err()
    );
    assert!(p.bind_initial_time_test_role(time_role()).is_err());
}

#[test]
fn signed_clock_role_binding_covers_identity_key_policy_and_validity() {
    for field in 0..7 {
        let (_, mut p) = setup();
        p.bind_initial_time_test_role(time_role()).unwrap();
        let mut other = time_role();
        let mut seed = 1;
        match field {
            0 => other.cid = [9; 32],
            1 => other.scope_digest = [9; 32],
            2 => other.kid = b"bad".to_vec(),
            3 => {
                seed = 2;
                other.public_key = ed25519_dalek::SigningKey::from_bytes(&[2; 32])
                    .verifying_key()
                    .to_bytes();
            }
            4 => other.max_drift_ppb = 2000,
            5 => other.not_before -= 1,
            _ => other.expires_at += 1,
        }
        assert!(
            p.install_initial_time(signed_measurement(other, 10, 110, seed), 110)
                .is_err()
        );
        assert!(
            p.install_initial_time(signed_measurement(time_role(), 10, 110, 1), 110)
                .is_err()
        );
    }
}

#[test]
fn signed_clock_replacement_cannot_hide_provider_monotonic_rollback() {
    let (_, mut p) = setup();
    p.bind_initial_time_test_role(time_role()).unwrap();
    p.install_initial_time(signed_measurement(time_role(), 10, 110, 1), 110)
        .unwrap();
    p.observe_initial_time(130).unwrap();
    assert!(
        p.install_initial_time(signed_measurement(time_role(), 100, 120, 1), 120)
            .is_err()
    );
    assert!(p.observe_initial_time(140).is_err());
}

#[test]
fn signed_clock_mode_cannot_fall_back_to_caller_supplied_time() {
    for entry in 0..3 {
        let (mut g, mut p) = setup();
        let event = p
            .verify_normal_event(&wire("deny"), g.owner.as_ref().unwrap(), clock())
            .unwrap();
        p.bind_initial_time_test_role(time_role()).unwrap();
        match entry {
            0 => assert!(
                p.verify_normal_event(&wire("deny"), g.owner.as_ref().unwrap(), clock())
                    .is_err()
            ),
            1 => assert!(p.apply_verified_event(&mut g, event, clock()).is_err()),
            _ => assert!(
                p.observe_interval(
                    authority::Observation {
                        earliest_us: 1750000100000000,
                        latest_us: 1750000100000000,
                        monotonic_us: 110,
                        read_latency_us: 0
                    },
                    110,
                    1000
                )
                .is_err()
            ),
        }
        assert!(
            p.install_initial_time(signed_measurement(time_role(), 10, 110, 1), 110)
                .is_err()
        );
        assert!(g.owner.as_ref().unwrap().eligible);
    }
}

#[test]
fn signed_clock_requires_explicit_role_and_measurement() {
    let (_, mut p) = setup();
    assert!(
        p.install_initial_time(signed_measurement(time_role(), 10, 110, 1), 110)
            .is_err()
    );
    let (_, mut p) = setup();
    p.bind_initial_time_test_role(time_role()).unwrap();
    assert!(p.observe_initial_time(110).is_err());
    assert!(
        p.install_initial_time(signed_measurement(time_role(), 10, 110, 1), 110)
            .is_err()
    );
}

#[test]
fn signed_clock_replacement_cannot_hide_unpolled_staleness() {
    let (_, mut p) = setup();
    p.bind_initial_time_test_role(time_role()).unwrap();
    p.install_initial_time(signed_measurement(time_role(), 10, 110, 1), 110)
        .unwrap();
    assert!(
        p.install_initial_time(
            signed_measurement(time_role(), 1_000_200, 1_000_210, 1),
            1_000_210
        )
        .is_err()
    );
    assert!(p.observe_initial_time(1_000_220).is_err());
}

#[test]
fn signed_clock_fresh_replacement_keeps_provider_usable() {
    let (g, mut p) = setup();
    p.bind_initial_time_test_role(time_role()).unwrap();
    p.install_initial_time(signed_measurement(time_role(), 10, 110, 1), 110)
        .unwrap();
    p.install_initial_time(signed_measurement(time_role(), 200, 210, 1), 210)
        .unwrap();
    assert!(
        p.verify_normal_event_with_initial_time(&wire("deny"), g.owner.as_ref().unwrap(), 220)
            .is_ok()
    );
}

fn r2_fixture() -> serde_json::Value {
    serde_json::from_str(include_str!("fixtures/connector_r2_native.json")).unwrap()
}
fn r2_mode(n: u64) -> authority::R2Mode {
    match n {
        1 => authority::R2Mode::Controller,
        2 => authority::R2Mode::Normal,
        3 => authority::R2Mode::Emergency,
        _ => panic!("mode"),
    }
}
fn r2_provider(row: &serde_json::Value, g: &Gateway) -> LocalAuthorityProvider {
    let data = serde_json::to_vec(&row["trust"]).unwrap();
    LocalAuthorityProvider::from_r2_supplied_test_trust(
        &data,
        Sha256::digest(&data).into(),
        g.owner.as_ref().unwrap().binding.clone(),
        clock(),
        r2_mode(row["mode"].as_u64().unwrap()),
    )
    .unwrap()
}
#[test]
fn r2_modes_reuse_existing_owner_denial_and_cleanup_path() {
    for row in r2_fixture()["rows"].as_array().unwrap() {
        for case in row["cases"].as_array().unwrap() {
            let (mut g, _) = setup();
            let mut p = r2_provider(row, &g);
            let before = g.owner.clone();
            let raw = hex(case["wire"].as_str().unwrap());
            assert!(
                p.verify_normal_event(&raw, g.owner.as_ref().unwrap(), clock())
                    .is_err()
            );
            let result = p.verify_r2_event(&raw, g.owner.as_ref().unwrap(), clock());
            assert_eq!(
                result.is_ok(),
                case["accepted"].as_bool().unwrap(),
                "mode {} case {}",
                row["mode"],
                case["name"]
            );
            assert_eq!(g.owner, before);
            if let Ok(event) = result {
                let outcome = p.apply_verified_event(&mut g, event, clock()).unwrap();
                assert!(!g.owner.as_ref().unwrap().eligible);
                if case["name"] == "terminate" {
                    let Applied::Cleanup(ticket) = outcome else {
                        panic!("retained cleanup required")
                    };
                    assert!(g.owner.is_some());
                    ticket.complete(Ok(()));
                    g.finish_cleanup(&ticket).unwrap();
                    assert!(g.owner.is_none());
                } else {
                    assert!(matches!(outcome, Applied::Denied));
                    assert!(g.owner.is_some());
                }
            }
            assert!(!p.registration_ready());
        }
    }
}
#[test]
fn r2_mode_and_controller_assignment_cannot_be_substituted() {
    for row in r2_fixture()["rows"].as_array().unwrap() {
        let (g, _) = setup();
        let data = serde_json::to_vec(&row["trust"]).unwrap();
        for mode in [
            authority::R2Mode::Controller,
            authority::R2Mode::Normal,
            authority::R2Mode::Emergency,
        ] {
            let result = LocalAuthorityProvider::from_r2_supplied_test_trust(
                &data,
                Sha256::digest(&data).into(),
                g.owner.as_ref().unwrap().binding.clone(),
                clock(),
                mode,
            );
            assert_eq!(
                result.is_ok(),
                mode == r2_mode(row["mode"].as_u64().unwrap())
            );
        }
    }
    let row = &r2_fixture()["rows"][0];
    let (g, _) = setup();
    for field in ["authority_id", "operator_id", "kid", "scope", "target"] {
        let mut changed = row.clone();
        changed["trust"]["controller"][field] = "00".into();
        let data = serde_json::to_vec(&changed["trust"]).unwrap();
        assert!(
            LocalAuthorityProvider::from_r2_supplied_test_trust(
                &data,
                Sha256::digest(&data).into(),
                g.owner.as_ref().unwrap().binding.clone(),
                clock(),
                authority::R2Mode::Controller
            )
            .is_err()
        );
    }
}
#[test]
fn r2_commit_rechecks_signed_time_and_retains_owner_on_failure() {
    for row in r2_fixture()["rows"].as_array().unwrap() {
        let (mut g, _) = setup();
        let mut p = r2_provider(row, &g);
        p.bind_initial_time_test_role(time_role()).unwrap();
        p.install_initial_time(signed_measurement(time_role(), 10, 110, 1), 110)
            .unwrap();
        let raw = hex(row["cases"][0]["wire"].as_str().unwrap());
        let event = p
            .verify_r2_event_with_initial_time(&raw, g.owner.as_ref().unwrap(), 120)
            .unwrap();
        let before = g.owner.clone();
        assert!(
            p.apply_verified_event_with_initial_time(&mut g, event, 1_000_111)
                .is_err()
        );
        assert_eq!(g.owner, before);
        assert!(
            p.verify_r2_event_with_initial_time(&raw, g.owner.as_ref().unwrap(), 120)
                .is_err()
        );
    }
}

#[cfg(feature = "connector-storage-fixture")]
#[path = "../src/connector_anchor.rs"]
mod anchor;
#[cfg(feature = "connector-storage-fixture")]
#[path = "../src/connector_currentness.rs"]
mod currentness;
#[cfg(feature = "connector-storage-fixture")]
#[path = "../src/connector_publication.rs"]
mod publication;
#[cfg(feature = "connector-storage-fixture")]
#[path = "../src/connector_source.rs"]
mod source;
#[cfg(feature = "connector-storage-fixture")]
#[path = "support/connector_stage3_fixture.rs"]
mod stage3_fixture;
#[cfg(feature = "connector-storage-fixture")]
#[path = "../src/connector_storage.rs"]
mod storage;
#[cfg(feature = "connector-storage-fixture")]
#[test]
fn native_pair_publication_r2_negative_keeps_pending_immutable_and_owned() {
    use storage::History;
    for mode in [1, 2, 3] {
        let root = stage3_fixture::Root::new();
        let (j, trust, status) = stage3_fixture::pair_from_json(include_str!(
            "fixtures/connector_currentness_native_epoch.json"
        ));
        let request = stage3_fixture::unhex(&j["cases"][0]["request"]);
        let response = stage3_fixture::unhex(&j["cases"][0]["response"]);
        let retained = std::collections::BTreeMap::from([(trust.status_domain, None)]);
        let pair = currentness::verify(
            &request, &response, &trust, &retained, &status, [b'R'; 32], None, 1750000100,
            1750000101, false,
        )
        .unwrap();
        let scope = codec::encode(&trust.scope);
        let binding = anchor::Binding::supplied(
            trust.cid,
            trust.context,
            [b'N'; 32],
            Sha256::digest(scope).into(),
            "gateway-test",
        )
        .unwrap();
        let mut journal = publication::Journal::new(
            History::create(&root.0.join("publication.db")).unwrap(),
            binding.clone(),
        );
        let seed = codec::encode(&V::Map((0..4).map(|k| (k, V::Array(vec![]))).collect()));
        let genesis = journal.commission_supplied_seed(&seed).unwrap();
        let state = map(pair.state()).unwrap();
        let mut floors = Vec::new();
        for (domain, wire) in pair.cuts() {
            let cut = source::verify_cut(
                wire,
                &trust.sources[domain],
                None,
                &[],
                1750000100,
                1750000101,
            )
            .unwrap();
            floors.push(V::Array(vec![
                V::Bytes(domain.to_vec()),
                V::Uint(1),
                get(map(cut.body()).unwrap(), 7).unwrap().clone(),
                V::Bytes(Sha256::digest(codec::encode(cut.body())).to_vec()),
            ]));
        }
        let snapshot = codec::encode(&V::Map(
            vec![
                V::Text("NBSR-Connector-Safety-Snapshot-review1".into()),
                V::Uint(1),
                V::Bytes(trust.context.to_vec()),
                V::Bytes(vec![b'N'; 32]),
                V::Uint(1),
                V::Bytes(vec![b'T'; 32]),
                genesis.clone(),
                V::Array(floors),
                V::Array(vec![]),
                V::Array(vec![]),
                state[&5].clone(),
                state[&1].clone(),
            ]
            .into_iter()
            .enumerate()
            .map(|(k, v)| (k as u64, v))
            .collect(),
        ));
        let verify = |raw: &[u8], prior: &[u8], negative: &[V]| -> storage::Result<()> {
            if raw != snapshot || prior != seed || !negative.is_empty() {
                return Err("fixture snapshot invalidated".into());
            }
            currentness::verify(
                &request, &response, &trust, &retained, &status, [b'R'; 32], None, 1750000100,
                1750000101, false,
            )?;
            Ok(())
        };
        journal.prepare(&snapshot, verify).unwrap();
        let advance = journal.advance_request([b'Q'; 32], verify).unwrap();
        let mut ledger = anchor::Ledger::new(
            History::create(&root.0.join("independent-anchor.db")).unwrap(),
            binding,
        );
        ledger
            .commission_supplied_seed(
                codec::bytes(&genesis, 32, false)
                    .unwrap()
                    .try_into()
                    .unwrap(),
            )
            .unwrap();
        assert_eq!(
            ledger
                .handle_supplied_identity(&advance, "gateway-test")
                .unwrap()
                .status,
            "advanced"
        );
        // Existing owner setup is explicitly synthetic; this is not admission.
        let (mut g, _) = setup();
        let row = r2_fixture()["rows"][(mode - 1) as usize].clone();
        let mut provider = r2_provider(&row, &g);
        let case = if mode == 3 { 0 } else { 1 };
        let raw = hex(row["cases"][case]["wire"].as_str().unwrap());
        provider.bind_initial_time_test_role(time_role()).unwrap();
        provider
            .install_initial_time(signed_measurement(time_role(), 10, 110, 1), 110)
            .unwrap();
        let event = provider
            .verify_r2_event_with_initial_time(&raw, g.owner.as_ref().unwrap(), 120)
            .unwrap();
        journal
            .retain_supplied_negative(event.retained_evidence())
            .unwrap();
        let outcome = provider
            .apply_verified_event_with_initial_time(&mut g, event, 121)
            .unwrap();
        assert!(!g.owner.as_ref().unwrap().eligible);
        assert!(journal.advance_request([b'Q'; 32], verify).is_err());
        let mut stored = History::open(&root.0.join("publication.db")).unwrap();
        stored
            .exclusive(|tx| {
                let state = codec::decode_value(&tx.read(storage::Slot::Primary)?.unwrap())?;
                assert_eq!(get(map(&state)?, 4)?, &V::Bytes(snapshot.clone()));
                Ok(())
            })
            .unwrap();
        if let Applied::Cleanup(ticket) = outcome {
            assert!(g.owner.is_some());
            ticket.complete(Ok(()));
            g.finish_cleanup(&ticket).unwrap();
            assert!(g.owner.is_none());
        } else {
            assert_eq!(mode, 3);
            assert!(matches!(outcome, Applied::Denied));
            assert!(g.owner.is_some());
        }
        assert!(!provider.registration_ready());
    }
}

#[test]
fn r2_rejects_selected_issuer_class_and_operator_drift() {
    for row in r2_fixture()["rows"].as_array().unwrap() {
        for field in [1, 4] {
            let mut trust = row["trust"].clone();
            let mut issuer = codec::decode_value(&hex(trust["issuer"].as_str().unwrap())).unwrap();
            if let V::Map(m) = &mut issuer {
                m.insert(
                    field,
                    if field == 1 {
                        V::Uint(99)
                    } else {
                        V::Bytes(vec![b'X'; 32])
                    },
                );
            }
            trust["issuer"] = codec::encode(&issuer)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
                .into();
            let data = serde_json::to_vec(&trust).unwrap();
            let (g, _) = setup();
            assert!(
                LocalAuthorityProvider::from_r2_supplied_test_trust(
                    &data,
                    Sha256::digest(&data).into(),
                    g.owner.as_ref().unwrap().binding.clone(),
                    clock(),
                    r2_mode(row["mode"].as_u64().unwrap())
                )
                .is_err()
            );
        }
    }
}
