#[path = "../src/connector_clock.rs"]
mod clock;
#[path = "../src/connector_control.rs"]
#[allow(dead_code)]
mod codec;
#[path = "../src/connector_initial_time.rs"]
mod initial;
#[path = "../src/connector_signature.rs"]
mod signature;

use codec::Value as V;
use ed25519_dalek::{Signer, SigningKey};
use initial::{InitialTimeAttempt, SuppliedInitialTimeTrust};

fn trust() -> SuppliedInitialTimeTrust {
    SuppliedInitialTimeTrust {
        cid: [3; 32],
        scope_digest: [4; 32],
        kid: b"tim".to_vec(),
        public_key: SigningKey::from_bytes(&[1; 32]).verifying_key().to_bytes(),
        not_before: 900,
        expires_at: 1020,
        max_drift_ppb: 1_000_000,
    }
}
fn attempt() -> InitialTimeAttempt {
    InitialTimeAttempt::new(trust(), [3; 32], [4; 32], [5; 32], [6; 32], 10).unwrap()
}
fn payload() -> V {
    V::Map(
        [
            (0, V::Text("NBSR-Connector-Initial-Time-review1".into())),
            (1, V::Uint(1)),
            (2, V::Bytes(vec![3; 32])),
            (3, V::Bytes(vec![5; 32])),
            (4, V::Bytes(vec![6; 32])),
            (5, V::Uint(1_000_000_000)),
            (6, V::Uint(1_000_000_000)),
        ]
        .into(),
    )
}
fn sign(p: &V) -> (Vec<u8>, Vec<u8>) {
    // Existing openly known seed 01*32; never a deployment key.
    let raw = codec::encode(p);
    let protected = vec![0xa2, 1, 0x27, 4, 0x43, b't', b'i', b'm'];
    let transcript = codec::encode(&V::Array(vec![
        V::Text("Signature1".into()),
        V::Bytes(protected.clone()),
        V::Bytes(vec![]),
        V::Bytes(raw.clone()),
    ]));
    let sig = SigningKey::from_bytes(&[1; 32]).sign(&transcript);
    let mut wire = vec![0xd2];
    wire.extend(codec::encode(&V::Array(vec![
        V::Bytes(protected),
        V::Map(Default::default()),
        V::Bytes(raw.clone()),
        V::Bytes(sig.to_bytes().to_vec()),
    ])));
    (wire, raw)
}
fn change(p: &mut V, key: u64, value: V) {
    if let V::Map(fields) = p {
        fields.insert(key, value);
    }
}

#[test]
fn signed_bootstrap_is_bound_and_single_use() {
    let (wire, raw) = sign(&payload());
    let mut a = attempt();
    let result = a.accept(&wire, &raw, 110, 0).unwrap();
    assert_eq!(
        result,
        clock::TimeWindow {
            earliest: 1000,
            latest: 1001
        }
    );
    assert!(a.accept(&wire, &raw, 110, 0).is_err());
}

#[test]
fn wrong_boot_cid_challenge_and_unknown_fields_reject() {
    for field in [2, 3, 4, 7] {
        let mut p = payload();
        change(&mut p, field, V::Bytes(vec![9; 32]));
        let (wire, raw) = sign(&p);
        let mut a = attempt();
        assert!(a.accept(&wire, &raw, 110, 0).is_err());
        let (wire, raw) = sign(&payload());
        assert!(a.accept(&wire, &raw, 111, 0).is_ok());
    }
}

#[test]
fn independently_supplied_key_scope_and_validity_are_enforced() {
    assert!(InitialTimeAttempt::new(trust(), [3; 32], [9; 32], [5; 32], [6; 32], 10).is_err());
    assert!(InitialTimeAttempt::new(trust(), [9; 32], [4; 32], [5; 32], [6; 32], 10).is_err());
    let (wire, raw) = sign(&payload());
    for kind in 0..4 {
        let mut t = trust();
        match kind {
            0 => t.public_key = SigningKey::from_bytes(&[2; 32]).verifying_key().to_bytes(),
            1 => t.kid = b"bad".to_vec(),
            2 => t.not_before = 1001,
            _ => t.expires_at = 1001,
        }
        let mut a = InitialTimeAttempt::new(t, [3; 32], [4; 32], [5; 32], [6; 32], 10).unwrap();
        assert!(a.accept(&wire, &raw, 110, 0).is_err());
    }
}

#[test]
fn tampered_signature_or_detached_payload_never_supplies_time() {
    let (mut wire, raw) = sign(&payload());
    *wire.last_mut().unwrap() ^= 1;
    assert!(attempt().accept(&wire, &raw, 110, 0).is_err());
    let (wire, _) = sign(&payload());
    assert!(
        attempt()
            .accept(&wire, b"different payload", 110, 0)
            .is_err()
    );
}

#[test]
fn timeout_and_monotonic_rollback_close_the_attempt() {
    let (wire, raw) = sign(&payload());
    assert!(attempt().accept(&wire, &raw, 1_000_010, 0).is_ok());
    for now in [9, 1_000_011] {
        let mut a = attempt();
        assert!(a.accept(&wire, &raw, now, 0).is_err());
        assert!(a.accept(&wire, &raw, 110, 0).is_err());
    }
    let mut a = attempt();
    assert!(a.accept(b"bad", &raw, 110, 0).is_err());
    assert!(a.accept(&wire, &raw, 109, 0).is_err());
    assert!(a.accept(&wire, &raw, 111, 0).is_err());
}

#[test]
fn slow_clock_round_trip_uses_conservative_outward_rounding() {
    let mut p = payload();
    for field in [5, 6] {
        change(&mut p, field, V::Uint(998_999_000));
    }
    let (wire, raw) = sign(&p);
    // The old denominator would end at exactly 1000s and incorrectly pass.
    assert!(attempt().accept(&wire, &raw, 1_000_010, 0).is_err());
    let (wire, raw) = sign(&payload());
    assert!(attempt().accept(&wire, &raw, 110, u64::MAX).is_err());
}

#[test]
fn malformed_signed_semantics_and_unqualified_numeric_policy_reject() {
    for (field, value) in [
        (0, V::Text("wrong-profile".into())),
        (1, V::Bool(true)),
        (5, V::Uint(1_000_000_001)),
        (6, V::Uint(u64::MAX)),
        (6, V::Uint(1_003_000_000)),
        (3, V::Bytes(vec![5; 31])),
    ] {
        let mut p = payload();
        change(&mut p, field, value);
        let (wire, raw) = sign(&p);
        assert!(attempt().accept(&wire, &raw, 110, 0).is_err());
    }
    for kind in 0..5 {
        let mut t = trust();
        match kind {
            0 => t.max_drift_ppb = 0,
            1 => t.max_drift_ppb = 1_000_000_000,
            2 => t.not_before = t.expires_at,
            3 => t.expires_at = u64::MAX,
            _ => t.kid.clear(),
        }
        assert!(InitialTimeAttempt::new(t, [3; 32], [4; 32], [5; 32], [6; 32], 10).is_err());
    }
    assert!(InitialTimeAttempt::new(trust(), [3; 32], [4; 32], [5; 32], [5; 32], 10).is_err());
}

#[test]
fn retained_signed_measurement_cannot_refresh_its_age() {
    let (wire, raw) = sign(&payload());
    let mut a = attempt();
    let mut measurement = a.accept_measurement(&wire, &raw, 110, 0).unwrap();
    assert!(a.accept_measurement(&wire, &raw, 111, 0).is_err());
    assert!(measurement.interval(110).is_ok());
    assert!(measurement.interval(500_110).is_ok());
    assert!(measurement.interval(1_000_111).is_err());
    assert!(measurement.interval(110).is_err());
}

#[test]
fn retained_signed_measurement_latches_subsecond_rollback() {
    let (wire, raw) = sign(&payload());
    let mut measurement = attempt().accept_measurement(&wire, &raw, 110, 0).unwrap();
    assert!(measurement.interval(120).is_ok());
    assert!(measurement.interval(119).is_err());
    assert!(measurement.interval(121).is_err());
}

#[test]
fn retained_signed_measurement_keeps_role_expiry() {
    let (wire, raw) = sign(&payload());
    let mut t = trust();
    t.expires_at = 1002;
    let mut a = InitialTimeAttempt::new(t, [3; 32], [4; 32], [5; 32], [6; 32], 10).unwrap();
    let mut measurement = a.accept_measurement(&wire, &raw, 110, 0).unwrap();
    assert!(measurement.interval(110).is_ok());
    assert!(measurement.interval(999_110).is_err());
    assert!(measurement.interval(110).is_err());
}
