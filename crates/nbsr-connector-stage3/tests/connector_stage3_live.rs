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
    assert!(std::env::var("NBSR_STAGE5_CASE").is_ok());
    stage4::run_composed(true);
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
