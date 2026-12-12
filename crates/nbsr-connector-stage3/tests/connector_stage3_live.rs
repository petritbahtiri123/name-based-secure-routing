// Reuse the native fixture setup and modules; opt-in live target is separate.
include!("connector_storage.rs");
#[path = "../../nbsr-transport/tests/support/connector_stage3_live.rs"]
mod composed;
#[path = "../../nbsr-transport/tests/support/connector_stage4_live.rs"]
mod stage4;
#[path = "../../nbsr-transport/tests/support/connector_loopback.rs"]
mod wire;
#[test]
#[ignore = "requires explicit local or two-VM socket/fixture authorization and prebuilt Go worker"]
fn native_go_rust_commissioned_control() {
    if std::env::var("NBSR_STAGE3_CASE").as_deref() == Ok("reconnect-after-expiry") {
        stage4::run();
        return;
    }
    composed::run();
}

#[path = "../../nbsr-transport/tests/support/connector_stage4_quic.rs"]
mod stage4_quic;

#[path = "../../nbsr-transport/tests/support/connector_p2d.rs"]
mod connector_p2d;
#[path = "../../nbsr-transport/tests/support/connector_gateway_admission.rs"]
mod gateway_admission;
#[path = "../../nbsr-transport/src/connector_gateway_admission.rs"]
mod gateway_route;
#[path = "../../nbsr-transport/tests/support/mod.rs"]
mod transport_support;

#[test]
#[ignore = "requires local sockets, temporary test PKI and prebuilt Go worker"]
fn native_go_rust_registered_p2d_reconnect() {
    assert!(std::env::var_os("NBSR_STAGE5_CASE").is_none());
    stage4::run_composed(true);
}

#[test]
#[ignore = "Stage 5 local origin, temporary PKI and prebuilt Go workers"]
fn native_go_rust_private_origin() {
    assert!(std::env::var_os("NBSR_STAGE6_PAIR").is_none());
    assert!(std::env::var("NBSR_STAGE5_CASE").is_ok());
    stage4::run_composed(true);
}

#[cfg(feature = "connector-conformance")]
fn stage6_destination_config(bytes: &[u8]) -> bool {
    let approved = include_bytes!(
        "../../nbsr-transport/tests/fixtures/connector_gateway_route_development.json"
    );
    // gateway_admission::policy consumes this very same fixture.
    bytes == approved && gateway_admission::fixture()["service"] == "service.example"
}

#[cfg(feature = "connector-conformance")]
#[test]
fn stage6_requires_exact_destination_trust() {
    let mut bytes = include_bytes!(
        "../../nbsr-transport/tests/fixtures/connector_gateway_route_development.json"
    )
    .to_vec();
    assert!(stage6_destination_config(&bytes));
    assert!(!stage6_destination_config(&[]));
    let mut config = gateway_admission::fixture();
    for key in ["issuer_key", "session_key", "policy_hash", "service", "now"] {
        config[key] = serde_json::Value::Null;
        assert!(!stage6_destination_config(
            &serde_json::to_vec(&config).unwrap()
        ));
        config = gateway_admission::fixture();
    }
    bytes.push(b' ');
    assert!(!stage6_destination_config(&bytes));
}

#[cfg(feature = "connector-conformance")]
#[test]
#[ignore = "explicit Stage 6 development pair only"]
fn stage6_development_destination() {
    let mode = std::env::var("NBSR_STAGE6_PAIR").unwrap();
    assert!(matches!(mode.as_str(), "local" | "vm"));
    assert_eq!(std::env::var("NBSR_STAGE5_PAIR").unwrap(), mode);
    assert_eq!(std::env::var("NBSR_STAGE5_CASE").unwrap(), "allow");
    assert!(std::env::var_os("NBSR_STAGE4_SPLIT").is_none());
    // One explicitly provisioned development trust record. No path or
    // issuer substitution, fallback, or acceptance of unreviewed JSON.
    let path = "connector_gateway_route_development.json";
    let meta = std::fs::symlink_metadata(path).unwrap();
    assert!(meta.is_file() && meta.len() <= 8192);
    assert!(stage6_destination_config(&std::fs::read(path).unwrap()));
    if let Some(pin) = std::env::var_os("NBSR_STAGE6_CURRENT_SHA256") {
        if std::env::var_os("NBSR_STAGE6_MATRIX").is_none() {
            assert_eq!(mode, "local");
        }
        install_current(pin);
    } else {
        assert!(std::env::var_os("NBSR_STAGE6_MATRIX").is_none());
    }
    stage4::run_composed(true);
}

#[cfg(feature = "connector-conformance")]
fn install_current(pin: std::ffi::OsString) {
    use sha2::{Digest, Sha256};
    let matrix = std::env::var_os("NBSR_STAGE6_MATRIX").is_some();
    let file = if matrix {
        std::path::PathBuf::from(std::env::var_os("NBSR_STAGE6_DIR").unwrap()).join("epoch.json")
    } else {
        "/current/epoch.json".into()
    };
    let path = &file;
    let meta = std::fs::symlink_metadata(path).unwrap();
    assert!(meta.is_file() && meta.len() <= 262144);
    let bytes = std::fs::read(path).unwrap();
    assert!(
        unhex(&serde_json::Value::String(pin.into_string().unwrap()))
            == Sha256::digest(&bytes).as_slice()
    );
    let local: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(
        local["profile"]
            == if std::env::var_os("NBSR_STAGE6_LIVE_TEST").is_some() {
                assert!(matrix && local.get("grants").is_none());
                let rows = local["revocations"].as_array().unwrap();
                assert!(rows.len() == 3 && rows.iter().all(|r| r.get("wire").is_none()));
                "stage6-live-development-v1"
            } else if matrix {
                "stage6-signed-matrix-v1"
            } else {
                "stage6-local-current-v1"
            }
    );
    let base = gateway_admission::fixture();
    let route = &local["route"];
    for k in [
        "profile",
        "issuer_key",
        "issuer_kid",
        "session_key",
        "channel",
        "edge_nonce",
        "policy_hash",
        "service",
        "record_sequence",
    ] {
        assert!(route[k] == base[k]);
    }
    let legacy: serde_json::Value = serde_json::from_str(include_str!(
        "../../nbsr-transport/tests/fixtures/connector_bootstrap_native_epoch.json"
    ))
    .unwrap();
    let auth = &local["bootstrap"];
    assert!(auth["commissioner"] == legacy["commissioner"] && auth["peer"] == legacy["peer"]);
    let epoch = route["now"].as_u64().unwrap();
    let wall = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(auth["pair"]["lower"] == epoch && auth["pair"]["upper"] == epoch + 1);
    assert!(epoch <= wall && wall - epoch < 24);
    assert!(commissioned_fixture::CURRENT.set(local).is_ok());
}

#[cfg(feature = "connector-conformance")]
#[test]
#[ignore = "explicit local-only clock and signed R2 controls"]
fn stage6_current_controls() {
    assert!(std::env::var_os("NBSR_STAGE6_PAIR").is_none());
    assert!(std::env::var_os("NBSR_STAGE4_SPLIT").is_none());
    install_current(std::env::var_os("NBSR_STAGE6_CURRENT_SHA256").unwrap());
    connector_p2d::native_hello_p2d_expiry_and_reconnect();
    gateway_admission::gateway_pending_request_rejected_after_all_signed_revocation_modes();
    connector_p2d::native_hello_p2d_verified_revocation();
}

#[test]
#[ignore = "requires local sockets, temporary test PKI and prebuilt Go worker"]
fn native_go_rust_registered_p2d_negatives() {
    for case in [
        "r2-controller",
        "r2-normal",
        "r2-emergency",
        "renew-clock-loss",
    ] {
        composed::run_case(case, true);
    }
}

#[cfg(feature = "connector-conformance")]
#[test]
#[ignore = "explicit supervised socket fixture"]
fn stage4_split_application_worker() {
    connector_p2d::split::source_worker();
}
#[cfg(feature = "connector-conformance")]
#[test]
#[ignore = "explicit supervised socket fixture"]
fn stage4_split_gateway_worker() {
    connector_p2d::split::mode();
    let case = std::env::var("NBSR_STAGE3_CASE").unwrap();
    if case == "reconnect-after-expiry" {
        stage4::run_composed(true);
    } else {
        assert!(
            [
                "r2-controller",
                "r2-normal",
                "r2-emergency",
                "renew-clock-loss"
            ]
            .contains(&case.as_str())
        );
        composed::run_case(&case, true);
    }
}

#[test]
#[ignore = "explicit local sockets, Go worker and signed fixture R2 events"]
fn registered_active_stream_r2_cleanup() {
    for case in ["r2-controller", "r2-normal", "r2-emergency"] {
        composed::run_active_r2(case);
    }
}

#[test]
#[ignore = "explicit Stage 4 pair"]
fn stage4_pair_quic_server() {
    use std::io::Write;
    let case = std::env::var("NBSR_PAIR_CASE").unwrap();
    assert!(matches!(
        case.as_str(),
        "disconnect" | "r2-controller" | "r2-normal" | "r2-emergency" | "saturation" | "outage"
    ));
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        let sessions = if matches!(case.as_str(), "saturation" | "outage") {
            2
        } else {
            1
        };
        for _ in 0..sessions {
            let pki = wire::pki_with_client_key(None);
            let trial = stage4_quic::Trial::bind(&pki, Some(&case));
            println!("PAIR_PRIVATE {}", trial.input(&pki));
            std::io::stdout().flush().unwrap();
            trial.finish().await;
        }
    });
}

#[test]
#[ignore = "explicit Stage 4 pair"]
fn stage4_pair_quic_owner() {
    let case = std::env::var("NBSR_PAIR_CASE").unwrap();
    if matches!(case.as_str(), "saturation" | "outage") {
        stage4::run();
    } else if case == "disconnect" {
        composed::run_case("allow", false);
    } else {
        composed::run_active_r2(&case);
    }
}
