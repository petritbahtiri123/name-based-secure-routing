// Reuse the native fixture setup and modules; opt-in live target is separate.
include!("connector_storage.rs");
#[path = "../../nbsr-transport/tests/support/connector_stage3_live.rs"]
mod composed;
#[path = "../../nbsr-transport/tests/support/connector_loopback.rs"]
mod wire;
#[test]
#[ignore = "requires explicit local or two-VM socket/fixture authorization and prebuilt Go worker"]
fn native_go_rust_commissioned_control() {
    composed::run();
}
