//! Opt-in local TLS + HELLO/RouteGrant/PoP + guarded P2D composition.
use super::*;
use nbsr_transport::*;
use sha2::{Digest, Sha256};
use std::future::Future;
use std::{cell::RefCell, time::Duration};
fn envelope(name: &str) -> CoreV02Envelope {
    decode_control_envelope(
        &unhex(&gateway_admission::fixture()[name]),
        CoreV02Limits::default(),
    )
    .unwrap()
}
fn session(c: &AuthenticatedConnection) -> ControlSession {
    let (policy, issuers) = gateway_admission::policy();
    ControlSession::new(
        c,
        DestinationAdmission::new(policy).unwrap(),
        issuers,
        TrustProfileId::new("stage4-native-test").unwrap(),
    )
}
async fn pair() -> (
    TransportListener,
    AuthenticatedConnection,
    AuthenticatedConnection,
    std::net::SocketAddr,
) {
    let pki = transport_support::TestPki::generate_for("source.edge", "destination.edge");
    let policy = |local, peer, name| {
        PeerPolicy::new(
            local,
            peer,
            EdgeIdentity::from_dns_name(name).unwrap(),
            Duration::from_secs(2),
            Duration::from_secs(5),
        )
        .unwrap()
    };
    let listener = TransportListener::bind(
        build_server_config(
            policy(EdgeRole::Destination, EdgeRole::Source, "source.edge"),
            pki.destination_material(),
        )
        .unwrap(),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let addr = listener.local_addr().unwrap();
    let (d, s) = tokio::join!(
        listener.accept_one(),
        connect(
            build_client_config(
                policy(EdgeRole::Source, EdgeRole::Destination, "destination.edge"),
                pki.source_material()
            )
            .unwrap(),
            addr
        )
    );
    (listener, s.unwrap(), d.unwrap(), addr)
}
pub(crate) async fn run_wire(
    provider: &mut genesis_provider::GenesisAuthority<'_>,
    gateway: &mut owner::Gateway,
    change: impl FnOnce(&mut genesis_provider::GenesisAuthority<'_>, &mut owner::Gateway),
    allow: bool,
) {
    run_wire_inner(
        provider,
        gateway,
        |p, g| {
            change(p, g);
            false
        },
        allow,
        true,
        false,
        None,
    )
    .await;
}
// Used by the separate Go/Rust composition target.
#[allow(dead_code)]
pub(crate) async fn run_unregistered_wire(
    provider: &mut genesis_provider::GenesisAuthority<'_>,
    gateway: &mut owner::Gateway,
) {
    assert!(gateway.owner.is_none());
    run_wire_inner(provider, gateway, |_, _| false, false, false, false, None).await;
}
#[allow(dead_code)]
pub(crate) async fn active_response(
    provider: &mut genesis_provider::GenesisAuthority<'_>,
    gateway: &mut owner::Gateway,
    terminate: impl FnOnce(&mut genesis_provider::GenesisAuthority<'_>, &mut owner::Gateway) -> bool,
) {
    run_wire_inner(provider, gateway, terminate, true, true, true, None).await;
}
#[allow(dead_code)]
pub(crate) async fn relay_wire(
    provider: &mut genesis_provider::GenesisAuthority<'_>,
    gateway: &mut owner::Gateway,
    connection: &quinn::Connection,
    case: &str,
    change: impl FnOnce(&mut genesis_provider::GenesisAuthority<'_>, &mut owner::Gateway),
) {
    assert_eq!(provider.verified_service_name().name(), "service.example");
    run_wire_inner(
        provider,
        gateway,
        |p, g| {
            change(p, g);
            false
        },
        case != "stale",
        true,
        false,
        Some((connection, case)),
    )
    .await;
}

async fn run_wire_inner(
    provider: &mut genesis_provider::GenesisAuthority<'_>,
    gateway: &mut owner::Gateway,
    change: impl FnOnce(&mut genesis_provider::GenesisAuthority<'_>, &mut owner::Gateway) -> bool,
    allow: bool,
    registered: bool,
    active: bool,
    relay: Option<(&quinn::Connection, &str)>,
) {
    #[cfg(feature = "connector-conformance")]
    if std::env::var_os("NBSR_STAGE4_SPLIT").is_some()
        || (relay.is_some() && std::env::var_os("NBSR_STAGE6_PAIR").is_some())
    {
        let direct = std::env::var_os("NBSR_STAGE6_PAIR").map(|value| {
            assert!(value == "vm" || value == "local");
            assert!(
                std::env::var_os("NBSR_STAGE4_SPLIT").is_none()
                    && std::env::var_os("NBSR_STAGE5_PAIR").as_ref() == Some(&value)
            );
            let (connection, case) = relay.expect("Stage 6 requires an origin");
            assert_eq!(case, "allow");
            connection
        });
        assert!(!active, "active response fixture is local");
        return split::destination(
            provider,
            gateway,
            |p, g| {
                change(p, g);
            },
            allow,
            registered,
            direct,
        )
        .await;
    }
    let (listener, source, destination, addr) = pair().await;
    let mut s = session(&source);
    let mut d = session(&destination);
    let mut sc = source.open_control_stream().await.unwrap();
    sc.send_envelope(&envelope("client_hello")).await.unwrap();
    let mut dc = destination.accept_control_stream().await.unwrap();
    let hello = dc.receive_envelope(CoreV02Limits::default()).await.unwrap();
    d.accept_client_hello(&hello).unwrap();
    s.accept_client_hello(&envelope("client_hello")).unwrap();
    dc.send_envelope(&envelope("edge_hello")).await.unwrap();
    let hello = sc.receive_envelope(CoreV02Limits::default()).await.unwrap();
    s.confirm_edge_hello(&hello).unwrap();
    d.confirm_edge_hello(&envelope("edge_hello")).unwrap();
    let wrong_grant = matches!(relay, Some((_, "wrong-grant")));
    let opening = envelope(if wrong_grant {
        "wrong_name_route_open"
    } else {
        "route_open"
    });
    sc.send_envelope(&opening).await.unwrap();
    let route = dc.receive_envelope(CoreV02Limits::default()).await.unwrap();
    // Exact native service mapping is checked by the same adapter as the component suite.
    let (policy, issuers) = gateway_admission::policy();
    if !registered {
        assert!(
            gateway_route::GatewayRouteAdmission::new(
                provider,
                gateway,
                policy,
                issuers,
                "unregistered-fixture"
            )
            .is_err()
        );
        assert!(gateway.owner.is_none());
        // No ROUTE_ACCEPT or stream credit is issued after the received ROUTE_OPEN.
        drop(sc);
        drop(dc);
        drop(s);
        drop(d);
        close_pair(listener, source, destination, addr).await;
        println!("STAGE4_NATIVE_P2D unregistered=true delivered=0 socket_released=true");
        return;
    }
    let mut mapping = gateway_route::GatewayRouteAdmission::new(
        provider,
        gateway,
        policy,
        issuers,
        &gateway.owner.as_ref().unwrap().binding.gateway,
    )
    .unwrap();
    if wrong_grant {
        assert_eq!(
            mapping
                .admit_session(provider, gateway, &route.encode(), &mut d)
                .err(),
            Some("signed application service mapping")
        );
        assert_eq!(mapping.candidates(), 0);
        drop((sc, dc, s, d));
        close_pair(listener, source, destination, addr).await;
        println!("STAGE5_GRANT_REJECTED dispatch=0");
        return;
    }
    let channel = mapping
        .admit_session(provider, gateway, &route.encode(), &mut d)
        .unwrap();
    let expected = gateway.owner.clone().unwrap();
    s.accept_route_open(&envelope("route_open")).unwrap();
    for session in [&mut s, &mut d] {
        session
            .select_stream_credit_profile(
                channel.channel_id,
                true,
                Some(STREAM_CREDIT_PROFILE_ID),
                false,
            )
            .unwrap();
    }
    dc.send_envelope(&envelope("route_accept")).await.unwrap();
    let accepted = sc.receive_envelope(CoreV02Limits::default()).await.unwrap();
    s.confirm_route_accept(&accepted).unwrap();
    d.confirm_route_accept(&envelope("route_accept")).unwrap();
    source.bind_channel(&mut s, channel.channel_id).unwrap();
    destination
        .bind_channel(&mut d, channel.channel_id)
        .unwrap();
    let s = SharedControlSession::new(s);
    let d = SharedControlSession::new(d);
    let before = d.inspect(|s| s.stream_credit_snapshot(channel.channel_id).unwrap());
    let native = RefCell::new((provider, gateway));
    let called = std::cell::Cell::new(false);
    let mut accepting = Box::pin(destination.accept_credited_session_stream_guarded(
        &d,
        channel.channel_id,
        || {
            called.set(true);
            let mut held = native.borrow_mut();
            let (provider, gateway) = &mut *held;
            provider
                .application_admission(gateway, Some(&expected), |_| Ok(()))
                .map_err(|_| SessionReject::ControlRejected)?;
            Ok(held)
        },
    ));
    // Poll the real receiver before the sender opens P2D; a ready notification is
    // deterministic and does not wait for expiry or substitute a mocked receive.
    std::future::poll_fn(|cx| {
        assert!(accepting.as_mut().poll(cx).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    assert!(!called.get());
    let mut change = Some(change);
    if !active {
        let mut held = native.borrow_mut();
        let (provider, gateway) = &mut *held;
        change.take().unwrap()(provider, gateway);
    }
    let (recv, send) = tokio::join!(
        &mut accepting,
        source.open_credited_session_stream(&s, channel.channel_id)
    );
    assert!(called.get());
    assert!(
        native.try_borrow_mut().is_ok(),
        "native guard released before transport I/O"
    );
    let mut delivered = 0;
    if allow {
        let mut recv = recv.unwrap();
        let mut send = send.unwrap();
        let bytes: &[u8] = match relay {
            None => b"stage4-native-hello-p2d",
            Some((_, "wrong-host")) => b"GET / HTTP/1.1\r\nHost: other.example:8080\r\n\r\n",
            Some((_, "wrong-port")) => b"GET / HTTP/1.1\r\nHost: service.example:8081\r\n\r\n",
            Some((_, "wrong-method")) => b"POST / HTTP/1.1\r\nHost: service.example:8080\r\n\r\n",
            Some((_, "wrong-path")) => b"GET /other HTTP/1.1\r\nHost: service.example:8080\r\n\r\n",
            Some(_) => b"GET / HTTP/1.1\r\nHost: service.example:8080\r\n\r\n",
        };
        let (sent, received) = tokio::join!(send.send_payload(bytes), recv.receive_payload());
        sent.unwrap();
        let request = received.unwrap();
        assert_eq!(request, bytes);
        delivered += 1;
        send.wait_for_send_ack().await.unwrap();
        if let Some((connection, case)) = relay {
            let (mut outbound, mut inbound) = connection.open_bi().await.unwrap();
            // Recheck the owner after waiting for QUIC capacity, before dispatch.
            {
                let mut held = native.borrow_mut();
                let (provider, gateway) = &mut *held;
                provider
                    .application_admission(gateway, Some(&expected), |_| Ok(()))
                    .unwrap();
            }
            outbound.write_all(&request).await.unwrap();
            outbound.finish().unwrap();
            if case == "disconnect" {
                // Only the sink signals after reading the complete request.
                if std::env::var_os("NBSR_STAGE5_PAIR").is_some() {
                    use std::io::{BufRead, Read, Write};
                    println!("S5_ORIGIN_READ");
                    std::io::stdout().flush().unwrap();
                    let mut receipt = String::new();
                    std::io::stdin()
                        .lock()
                        .take(64)
                        .read_line(&mut receipt)
                        .unwrap();
                    assert_eq!(receipt, "S5_ORIGIN_RECEIVED\n");
                } else {
                    tokio::time::timeout(Duration::from_secs(2), async {
                        while !std::path::Path::new("origin-received").exists() {
                            tokio::time::sleep(Duration::from_millis(5)).await;
                        }
                    })
                    .await
                    .unwrap();
                }
                connection.close(0u32.into(), b"");
                assert!(inbound.read_to_end(4096).await.is_err());
            } else {
                let reply = inbound.read_to_end(4096).await.unwrap();
                if case == "allow" {
                    let (sent, read) =
                        tokio::join!(recv.send_payload(&reply), send.receive_payload());
                    sent.unwrap();
                    assert_eq!(
                        read.unwrap(),
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"
                    );
                    recv.wait_for_send_ack().await.unwrap();
                } else {
                    assert!(reply.is_empty());
                }
            }
        }
        if active {
            let reply = b"stage4-active-response";
            let mut response = recv.begin_owned_send(reply.to_vec()).unwrap();
            let terminate = {
                let mut held = native.borrow_mut();
                let (provider, gateway) = &mut *held;
                assert_eq!(gateway.owner.as_ref(), Some(&expected));
                let terminate = change.take().unwrap()(provider, gateway);
                assert!(
                    provider
                        .application_admission(gateway, Some(&expected), |_| Ok(()))
                        .is_err()
                );
                terminate
            };
            if terminate {
                response.abort();
                assert!(
                    send.receive_payload().await.is_err(),
                    "terminated response must reset at peer"
                );
            } else {
                let (wrote, read) = tokio::join!(response.drive(), send.receive_payload());
                wrote.unwrap();
                assert_eq!(read.unwrap(), reply);
            }
        }
        let stream_id = send.id();
        assert_eq!(stream_id, recv.id());
        drop(send);
        drop(recv);
        for session in [&s, &d] {
            session
                .update(|s| s.release_stream(channel.channel_id, stream_id))
                .unwrap();
            assert!(!session.inspect(|s| {
                s.application_stream_permit(channel.channel_id, stream_id)
                    .is_ok()
            }));
        }
        if relay.is_some() {
            let after = d.inspect(|s| s.stream_credit_snapshot(channel.channel_id).unwrap());
            assert_eq!(after.remaining_credits + 1, before.remaining_credits);
            assert_eq!(after.current_epoch, before.current_epoch);
            assert_eq!(after.pending_refill, None);
            assert_eq!(after.draining_epoch, None);
        }
    } else {
        assert!(recv.is_err());
        assert!(send.is_err());
        assert!(!d.inspect(|s| s.application_stream_permit(channel.channel_id, 4).is_ok()));
        assert_eq!(
            d.inspect(|s| s.stream_credit_snapshot(channel.channel_id).unwrap()),
            before
        );
    }
    assert_eq!(delivered, usize::from(allow));
    drop(accepting);
    drop(sc);
    drop(dc);
    drop(s);
    drop(d);
    close_pair(listener, source, destination, addr).await;
    if let Some((connection, case)) = relay {
        if case == "stale" {
            assert!(connection.close_reason().is_none());
            println!("STAGE5_EXPIRED connected=true dispatch=0");
        } else {
            println!("STAGE5_RELAY case={case} stream_released=true");
        }
    }
    println!("STAGE4_NATIVE_P2D allow={allow} delivered={delivered} socket_released=true");
}
async fn close_pair(
    listener: TransportListener,
    source: AuthenticatedConnection,
    destination: AuthenticatedConnection,
    addr: std::net::SocketAddr,
) {
    let (a, b) = tokio::join!(source.close(), destination.close());
    a.unwrap();
    b.unwrap();
    listener.close().await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Ok(probe) = std::net::UdpSocket::bind(addr) {
                drop(probe);
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}
fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}
#[test]
#[ignore = "explicit local sockets and temporary test PKI"]
pub(super) fn native_hello_p2d_expiry_and_reconnect() {
    commissioned_fixture::with_registered_gateway_fixture(
        false,
        |provider, gateway, body, now, mono, trust| {
            let rt = runtime();
            rt.block_on(async {
                tokio::time::timeout(Duration::from_secs(12), async {
                    run_wire(provider, gateway, |_, _| {}, true).await;
                    run_wire(
                        provider,
                        gateway,
                        |p, _| {
                            mono.set(500_010);
                            p.install_initial_time(commissioned_fixture::reconnect_time(
                                trust,
                                now * 1_000_000 + 500_000,
                                500_010,
                                1,
                            ))
                            .unwrap();
                            mono.set(1_000_010);
                            p.install_initial_time(commissioned_fixture::reconnect_time(
                                trust,
                                (now + 1) * 1_000_000,
                                1_000_010,
                                2,
                            ))
                            .unwrap();
                        },
                        false,
                    )
                    .await;
                    commissioned_fixture::reconnect_registered_gateway(
                        provider,
                        gateway,
                        body,
                        now + 1,
                    );
                    run_wire(provider, gateway, |_, _| {}, true).await;
                })
                .await
                .unwrap();
            });
        },
    );
}
#[test]
#[ignore = "explicit local sockets and temporary test PKI"]
pub(super) fn native_hello_p2d_verified_revocation() {
    for (index, mode) in [
        (0, authority::R2Mode::Controller),
        (1, authority::R2Mode::Normal),
        (2, authority::R2Mode::Emergency),
    ] {
        commissioned_fixture::with_registered_gateway_fixture(
            true,
            |provider, gateway, body, now, _, _| {
                runtime().block_on(async {tokio::time::timeout(Duration::from_secs(8),run_wire(provider,gateway,|p,g|{
 let row=gateway_admission::r2_row(index);let trust=serde_json::to_vec(&row["trust"]).unwrap();let window=clock::TimeWindow{earliest:now,latest:now};
 let mut negative=authority::LocalAuthorityProvider::from_registered_r2_supplied_test_trust(&trust,Sha256::digest(&trust).into(),g.owner.as_ref().unwrap().binding.clone(),window,mode,&codec::encode(body)).unwrap();
 let event=negative.verify_r2_event(&unhex(&row["wire"]),g.owner.as_ref().unwrap(),window).unwrap();p.retain_verified_revocation(&event,g.owner.as_ref().unwrap()).unwrap();negative.apply_verified_event(g,event,window).unwrap();
 },false)).await.unwrap();});
            },
        );
    }
}

#[cfg(feature = "connector-conformance")]
#[path = "connector_p2d_split.rs"]
pub(crate) mod split;
