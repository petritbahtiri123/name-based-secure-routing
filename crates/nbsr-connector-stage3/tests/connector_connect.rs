//! Opt-in socket placement; no registration or production-readiness claim.
use nbsr_transport::*;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;
#[path = "../../nbsr-transport/tests/support/mod.rs"]
mod support;

fn policy(local: EdgeRole, peer: EdgeRole, name: &str) -> PeerPolicy {
    PeerPolicy::new(
        local,
        peer,
        EdgeIdentity::from_dns_name(name).unwrap(),
        Duration::from_secs(1),
        Duration::from_secs(3),
    )
    .unwrap()
}
fn client(pki: &support::TestPki, name: &str) -> ClientEndpointConfig {
    build_client_config(
        policy(EdgeRole::Source, EdgeRole::Destination, name),
        pki.source_material(),
    )
    .unwrap()
}

#[tokio::test]
async fn rejects_non_unicast_local_addresses_before_connecting() {
    let pki = support::TestPki::generate();
    for ip in [
        "0.0.0.0",
        "0.1.2.3",
        "224.0.0.1",
        "239.255.255.255",
        "240.0.0.1",
        "255.255.255.255",
    ] {
        let result = connector_connect_from(
            client(&pki, "destination-edge.test"),
            "127.0.0.1:9".parse().unwrap(),
            SocketAddrV4::new(ip.parse().unwrap(), 0),
        )
        .await;
        assert!(matches!(result, Err(TransportError::BindFailed)), "{ip}");
    }
}

async fn trial(wrong_identity: bool, wrong_trust: bool) {
    let pki = support::TestPki::generate();
    let other = support::TestPki::generate();
    let listener = TransportListener::bind(
        build_server_config(
            policy(EdgeRole::Destination, EdgeRole::Source, "source-edge.test"),
            pki.destination_material(),
        )
        .unwrap(),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let remote = listener.local_addr().unwrap();
    let probe = std::net::UdpSocket::bind("127.0.0.2:0").unwrap();
    let local = SocketAddrV4::new(
        Ipv4Addr::new(127, 0, 0, 2),
        probe.local_addr().unwrap().port(),
    );
    drop(probe);
    let config = client(
        if wrong_trust { &other } else { &pki },
        if wrong_identity {
            "wrong-edge.test"
        } else {
            "destination-edge.test"
        },
    );
    let (destination, source) = tokio::join!(
        listener.accept_one(),
        connector_connect_from(config, remote, local)
    );
    if wrong_identity || wrong_trust {
        assert!(source.is_err());
        assert!(destination.is_err());
    } else {
        let source = source.unwrap();
        let destination = destination.unwrap();
        assert_eq!(
            source.authenticated_peer().as_str(),
            "destination-edge.test"
        );
        assert_eq!(
            destination.authenticated_peer().as_str(),
            "source-edge.test"
        );
        assert_eq!(source.negotiated_alpn(), ALPN);
        assert!(
            std::net::UdpSocket::bind(local).is_err(),
            "selected local socket must be owned"
        );
        let (a, b) = tokio::join!(source.close(), destination.close());
        a.unwrap();
        b.unwrap();
    }
    listener.close().await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let (Ok(a), Ok(b)) = (
                std::net::UdpSocket::bind(local),
                std::net::UdpSocket::bind(remote),
            ) {
                drop((a, b));
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("both test sockets released");
}
#[tokio::test]
async fn explicit_local_bind_preserves_mutual_auth_and_cleanup() {
    trial(false, false).await;
}
#[tokio::test]
async fn explicit_local_bind_rejects_wrong_peer_identity() {
    trial(true, false).await;
}
#[tokio::test]
async fn explicit_local_bind_rejects_untrusted_certificate() {
    trial(false, true).await;
}

#[tokio::test]
async fn occupied_local_socket_fails_without_fallback() {
    let pki = support::TestPki::generate();
    let held = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let local = SocketAddrV4::new(Ipv4Addr::LOCALHOST, held.local_addr().unwrap().port());
    let result = connector_connect_from(
        client(&pki, "destination-edge.test"),
        "127.0.0.1:9".parse().unwrap(),
        local,
    )
    .await;
    assert!(matches!(result, Err(TransportError::BindFailed)));
    assert!(std::net::UdpSocket::bind(local).is_err());
    drop(held);
    assert!(std::net::UdpSocket::bind(local).is_ok());
}
