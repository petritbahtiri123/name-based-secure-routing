use super::*;
use crate::codec::Value as V;
use sha2::{Digest, Sha256};
#[test]
fn gateway_admission_requires_registration() {
    commissioned_fixture::with_fixture(|provider, body, _, _| {
        let mut gateway = owner::Gateway::new(body.clone(), [8; 16], 0).unwrap();
        assert!(
            provider
                .application_admission(&mut gateway, None, |_| Ok(()))
                .is_err()
        );
    });
}

pub(super) fn fixture() -> serde_json::Value {
    if let Some(local) = commissioned_fixture::CURRENT.get() {
        return local["route"].clone();
    }
    serde_json::from_str(include_str!(
        "../fixtures/connector_gateway_route_development.json"
    ))
    .unwrap()
}
fn admission(
    provider: &genesis_provider::GenesisAuthority<'_>,
    gateway: &owner::Gateway,
) -> gateway_route::GatewayRouteAdmission {
    let (policy, issuers) = policy();
    gateway_route::GatewayRouteAdmission::new(
        provider,
        gateway,
        policy,
        issuers,
        &gateway.owner.as_ref().unwrap().binding.gateway,
    )
    .unwrap()
}
#[test]
fn gateway_valid_grant_pop_and_replay() {
    commissioned_fixture::with_registered_gateway_fixture(
        false,
        |provider, gateway, _, _, _, _| {
            let mut a = admission(provider, gateway);
            let raw = unhex(&fixture()["route_open"]);
            a.admit(provider, gateway, &raw).unwrap();
            assert_eq!(a.candidates(), 1);
            assert!(a.admit(provider, gateway, &raw).is_err());
            assert_eq!(a.candidates(), 1);
        },
    );
}
#[test]
fn gateway_rejects_corrupt_signature_and_pop_without_reservation() {
    for field in [2, 7] {
        commissioned_fixture::with_registered_gateway_fixture(
            false,
            |provider, gateway, _, _, _, _| {
                let mut a = admission(provider, gateway);
                let before = gateway.owner.clone();
                let mut envelope = codec::decode_value(&unhex(&fixture()["route_open"])).unwrap();
                if let V::Map(ref mut entries) = envelope {
                    let body = entries.get_mut(&5).unwrap();
                    if let V::Map(entries) = body {
                        let value = entries.get_mut(&field).unwrap();
                        if let V::Bytes(bytes) = value {
                            let last = bytes.len() - 1;
                            bytes[last] ^= 1;
                        }
                    }
                }
                assert_eq!(
                    a.admit(provider, gateway, &codec::encode(&envelope))
                        .unwrap_err(),
                    if field == 2 {
                        "RouteGrant signature"
                    } else {
                        "destination RouteGrant/PoP admission"
                    }
                );
                assert_eq!(a.candidates(), 0);
                assert_eq!(gateway.owner, before);
            },
        );
    }
}
#[test]
fn gateway_pending_request_rejected_at_registration_expiry() {
    commissioned_fixture::with_registered_gateway_fixture(
        false,
        |provider, gateway, _, now, mono, trust| {
            let mut a = admission(provider, gateway);
            let raw = unhex(&fixture()["route_open"]);
            mono.set(500_010);
            provider
                .install_initial_time(commissioned_fixture::reconnect_time(
                    trust,
                    now * 1_000_000 + 500_000,
                    500_010,
                    1,
                ))
                .unwrap();
            mono.set(1_000_010);
            provider
                .install_initial_time(commissioned_fixture::reconnect_time(
                    trust,
                    (now + 1) * 1_000_000,
                    1_000_010,
                    2,
                ))
                .unwrap();
            assert!(a.admit(provider, gateway, &raw).is_err());
            assert_eq!(a.candidates(), 0);
            assert!(!gateway.owner.as_ref().unwrap().eligible);
        },
    );
}
pub(super) fn r2_row(index: usize) -> serde_json::Value {
    if let Some(current) = commissioned_fixture::CURRENT.get() {
        let row = &current["revocations"][index];
        assert!(row["mode"] == index + 1 && row["trust"]["now"] == current["route"]["now"]);
        return row.clone();
    }
    let legacy: serde_json::Value = serde_json::from_str(include_str!(
        "../fixtures/connector_registered_r2_native.json"
    ))
    .unwrap();
    legacy["rows"][index].clone()
}
#[test]
pub(super) fn gateway_pending_request_rejected_after_all_signed_revocation_modes() {
    for (index, mode) in [
        (0, authority::R2Mode::Controller),
        (1, authority::R2Mode::Normal),
        (2, authority::R2Mode::Emergency),
    ] {
        commissioned_fixture::with_registered_gateway_fixture(
            true,
            |provider, gateway, body, now, _, _| {
                let mut a = admission(provider, gateway);
                let row = r2_row(index);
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
                negative
                    .apply_verified_event(gateway, event, window)
                    .unwrap();
                assert!(
                    a.admit(provider, gateway, &unhex(&fixture()["route_open"]))
                        .is_err()
                );
                assert_eq!(a.candidates(), 0);
                assert!(gateway.owner.is_some());
            },
        );
    }
}
#[test]
fn gateway_wrong_instance_cannot_reuse_registered_owner() {
    commissioned_fixture::with_registered_gateway_fixture(
        false,
        |provider, gateway, body, _, _, _| {
            let mut a = admission(provider, gateway);
            let mut other = owner::Gateway::new(body.clone(), [8; 16], 0).unwrap();
            other.owner = gateway.owner.clone();
            assert!(
                a.admit(provider, &mut other, &unhex(&fixture()["route_open"]))
                    .is_err()
            );
            assert_eq!(a.candidates(), 0);
        },
    );
}

#[test]
fn gateway_signed_wrong_name_is_not_registration_authority() {
    commissioned_fixture::with_registered_gateway_fixture(
        false,
        |provider, gateway, _, _, _, _| {
            let mut a = admission(provider, gateway);
            let before = gateway.owner.clone();
            assert_eq!(
                a.admit(
                    provider,
                    gateway,
                    &unhex(&fixture()["wrong_name_route_open"])
                )
                .unwrap_err(),
                "signed application service mapping"
            );
            assert_eq!(a.candidates(), 0);
            assert_eq!(gateway.owner, before);
            a.admit(provider, gateway, &unhex(&fixture()["route_open"]))
                .unwrap();
            assert_eq!(a.candidates(), 1);
        },
    );
}
#[test]
fn gateway_pending_request_rejected_during_cleanup() {
    commissioned_fixture::with_registered_gateway_fixture(
        false,
        |provider, gateway, _, _, _, _| {
            let mut a = admission(provider, gateway);
            let ticket = gateway.begin_cleanup(1).unwrap();
            assert!(
                a.admit(provider, gateway, &unhex(&fixture()["route_open"]))
                    .is_err()
            );
            assert_eq!(a.candidates(), 0);
            assert!(gateway.finish_cleanup(&ticket).is_err());
            assert!(gateway.owner.is_some());
        },
    );
}
#[test]
fn gateway_clock_loss_withdraws_new_admission_without_releasing_owner() {
    commissioned_fixture::with_registered_gateway_fixture(
        false,
        |provider, gateway, _, _, mono, _| {
            let mut a = admission(provider, gateway);
            mono.set(10_000_010);
            assert!(
                a.admit(provider, gateway, &unhex(&fixture()["route_open"]))
                    .is_err()
            );
            assert_eq!(a.candidates(), 0);
            assert!(!gateway.owner.as_ref().unwrap().eligible);
        },
    );
}

pub(super) fn policy() -> (
    nbsr_transport::AdmissionPolicy,
    Vec<nbsr_transport::RouteGrantIssuer>,
) {
    let f = fixture();
    let policy = nbsr_transport::AdmissionPolicy {
        source_operator_id: "source.operator".into(),
        source_edge_id: "source.edge".into(),
        destination_operator_id: "destination.operator".into(),
        destination_edge_id: "destination.edge".into(),
        authorized_services: std::collections::BTreeMap::from([(
            f["service"].as_str().unwrap().into(),
            nbsr_transport::AuthorizedServicePolicy {
                accepted_record_sequence: f["record_sequence"].as_u64().unwrap(),
                policy_hash: unhex(&f["policy_hash"]).try_into().unwrap(),
            },
        )]),
        now: f["now"].as_u64().unwrap(),
        client_session_public_key: unhex(&f["session_key"]).try_into().unwrap(),
        edge_nonce: unhex(&f["edge_nonce"]).try_into().unwrap(),
    };
    (
        policy,
        vec![nbsr_transport::RouteGrantIssuer {
            kid: unhex(&f["issuer_kid"]),
            public_key: unhex(&f["issuer_key"]).try_into().unwrap(),
        }],
    )
}
