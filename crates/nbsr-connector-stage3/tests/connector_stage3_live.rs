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

#[test]
#[ignore = "explicit local sockets, Go worker and signed fixture R2 events"]
fn registered_active_stream_r2_cleanup() {
    for case in ["r2-controller", "r2-normal", "r2-emergency"] {
        composed::run_active_r2(case);
    }
}
