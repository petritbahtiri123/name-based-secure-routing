// Isolated conformance: native registration + existing Core RouteGrant/PoP.
include!("connector_storage.rs");
#[path = "../../nbsr-transport/tests/support/connector_gateway_admission.rs"]
mod gateway_admission;
#[path = "../../nbsr-transport/src/connector_gateway_admission.rs"]
mod gateway_route;

#[path = "../../nbsr-transport/tests/support/connector_p2d.rs"]
mod connector_p2d;
#[path = "../../nbsr-transport/tests/support/mod.rs"]
mod transport_support;
