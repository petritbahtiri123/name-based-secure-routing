//! Supervised source/destination processes. IPC orders trials; native state authorizes.
use super::*;
use std::io::{BufRead, Read, Write};
use std::sync::atomic::{AtomicU64, Ordering};
static SEQUENCE: AtomicU64 = AtomicU64::new(0);
pub(crate) fn mode() -> bool {
    match std::env::var("NBSR_STAGE4_SPLIT").as_deref() {
        Ok("local") => false,
        Ok("vm") => true,
        _ => panic!("explicit split profile required"),
    }
}
pub(crate) fn line() -> String {
    let mut s = String::new();
    let n = std::io::stdin()
        .lock()
        .take(131073)
        .read_line(&mut s)
        .unwrap();
    assert!(
        n > 0 && n <= 131072 && s.ends_with('\n'),
        "bounded supervisor input"
    );
    s.trim_end().to_owned()
}
fn emit(s: &str) {
    println!("{s}");
    std::io::stdout().flush().unwrap();
}
fn policy(local: EdgeRole, peer: EdgeRole, name: &str) -> PeerPolicy {
    PeerPolicy::new(
        local,
        peer,
        EdgeIdentity::from_dns_name(name).unwrap(),
        Duration::from_secs(3),
        Duration::from_secs(5),
    )
    .unwrap()
}
fn bytes(v: &serde_json::Value) -> Vec<u8> {
    let a = v.as_array().unwrap();
    assert!(!a.is_empty() && a.len() <= 16384);
    a.iter()
        .map(|n| u8::try_from(n.as_u64().unwrap()).unwrap())
        .collect()
}
pub(crate) fn source_worker() {
    let vm = mode();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut expected = 1;
    loop {
        let mut raw = String::new();
        let n = std::io::stdin()
            .lock()
            .take(131073)
            .read_line(&mut raw)
            .unwrap();
        if n == 0 {
            break;
        }
        assert!(n <= 131072 && raw.ends_with('\n'));
        let cfg: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(cfg.as_object().unwrap().len(), 7);
        assert_eq!(cfg["seq"].as_u64(), Some(expected));
        let addr: std::net::SocketAddr = cfg["endpoint"].as_str().unwrap().parse().unwrap();
        assert_eq!(
            addr.ip(),
            if vm { "10.77.0.1" } else { "127.0.0.1" }
                .parse::<std::net::IpAddr>()
                .unwrap()
        );
        assert!(addr.port() >= 1024);
        let registered = cfg["registered"].as_bool().unwrap();
        let allow = cfg["allow"].as_bool().unwrap();
        let material = &cfg["material"];
        assert_eq!(material.as_array().unwrap().len(), 3);
        assert_eq!(cfg["profile"], "connector-stage4-split-v1");
        let ca = rustls::pki_types::CertificateDer::from(bytes(&material[0]));
        let cert = rustls::pki_types::CertificateDer::from(bytes(&material[1]));
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(bytes(&material[2])),
        );
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca).unwrap();
        rt.block_on(async {
            let probe = std::net::UdpSocket::bind(format!(
                "{}:0",
                if vm { "10.77.0.2" } else { "127.0.0.1" }
            ))
            .unwrap();
            let local = match probe.local_addr().unwrap() {
                std::net::SocketAddr::V4(a) => a,
                _ => unreachable!(),
            };
            drop(probe);
            let source = connector_connect_from(
                build_client_config(
                    policy(EdgeRole::Source, EdgeRole::Destination, "destination.edge"),
                    TlsMaterial::new(vec![cert], key, roots).unwrap(),
                )
                .unwrap(),
                addr,
                local,
            )
            .await
            .unwrap();
            let mut s = session(&source);
            let mut sc = source.open_control_stream().await.unwrap();
            sc.send_envelope(&envelope("client_hello")).await.unwrap();
            s.accept_client_hello(&envelope("client_hello")).unwrap();
            s.confirm_edge_hello(&sc.receive_envelope(CoreV02Limits::default()).await.unwrap())
                .unwrap();
            sc.send_envelope(&envelope("route_open")).await.unwrap();
            let accepted = sc.receive_envelope(CoreV02Limits::default()).await;
            if !registered {
                assert!(accepted.is_err());
            } else {
                let channel = s.accept_route_open(&envelope("route_open")).unwrap();
                s.select_stream_credit_profile(
                    channel.channel_id,
                    true,
                    Some(STREAM_CREDIT_PROFILE_ID),
                    false,
                )
                .unwrap();
                s.confirm_route_accept(&accepted.unwrap()).unwrap();
                source.bind_channel(&mut s, channel.channel_id).unwrap();
                let s = SharedControlSession::new(s);
                assert_eq!(line(), format!("S4_APP_GO {expected}"));
                let opened = source
                    .open_credited_session_stream(&s, channel.channel_id)
                    .await;
                if allow {
                    let mut stream = opened.unwrap();
                    let id = stream.id();
                    stream
                        .send_payload(b"stage4-native-hello-p2d")
                        .await
                        .unwrap();
                    stream.wait_for_send_ack().await.unwrap();
                    drop(stream);
                    s.update(|s| s.release_stream(channel.channel_id, id))
                        .unwrap();
                    assert!(
                        !s.inspect(|s| s.application_stream_permit(channel.channel_id, id).is_ok())
                    );
                } else {
                    assert!(opened.is_err());
                }
            }
            drop(sc);
            source.close().await.unwrap();
            tokio::time::timeout(Duration::from_secs(3), async {
                loop {
                    if let Ok(probe) = std::net::UdpSocket::bind(local) {
                        drop(probe);
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("source socket released");
        });
        emit(&format!("S4_APP_DONE {expected}"));
        expected += 1;
    }
    emit(&format!("S4_APP_EXIT trials={}", expected - 1));
}
pub(crate) async fn destination(
    provider: &mut genesis_provider::GenesisAuthority<'_>,
    gateway: &mut owner::Gateway,
    change: impl FnOnce(&mut genesis_provider::GenesisAuthority<'_>, &mut owner::Gateway),
    allow: bool,
    registered: bool,
) {
    let vm = mode();
    let seq = SEQUENCE.fetch_add(1, Ordering::SeqCst) + 1;
    let pki = transport_support::TestPki::generate_for("source.edge", "destination.edge");
    let listener = TransportListener::bind(
        build_server_config(
            policy(EdgeRole::Destination, EdgeRole::Source, "source.edge"),
            pki.destination_material(),
        )
        .unwrap(),
        format!("{}:0", if vm { "10.77.0.1" } else { "127.0.0.1" })
            .parse()
            .unwrap(),
    )
    .unwrap();
    let addr = listener.local_addr().unwrap();
    let material = pki.source_fixture_bytes();
    emit(&format!(
        "S4_APP_CONFIG {}",
        serde_json::json!({"seq":seq,"endpoint":addr.to_string(),"registered":registered,"allow":allow,"material":[material.0,material.1,material.2],"profile":"connector-stage4-split-v1","fixture":true})
    ));
    let destination = listener.accept_one().await.unwrap();
    let mut d = session(&destination);
    let mut dc = destination.accept_control_stream().await.unwrap();
    d.accept_client_hello(&dc.receive_envelope(CoreV02Limits::default()).await.unwrap())
        .unwrap();
    dc.send_envelope(&envelope("edge_hello")).await.unwrap();
    d.confirm_edge_hello(&envelope("edge_hello")).unwrap();
    let route = dc.receive_envelope(CoreV02Limits::default()).await.unwrap();
    let (policy, issuers) = gateway_admission::policy();
    if !registered {
        assert!(gateway.owner.is_none());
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
    } else {
        let mut mapping = gateway_route::GatewayRouteAdmission::new(
            provider,
            gateway,
            policy,
            issuers,
            &gateway.owner.as_ref().unwrap().binding.gateway,
        )
        .unwrap();
        let channel = mapping
            .admit_session(provider, gateway, &route.encode(), &mut d)
            .unwrap();
        let expected = gateway.owner.clone().unwrap();
        d.select_stream_credit_profile(
            channel.channel_id,
            true,
            Some(STREAM_CREDIT_PROFILE_ID),
            false,
        )
        .unwrap();
        dc.send_envelope(&envelope("route_accept")).await.unwrap();
        d.confirm_route_accept(&envelope("route_accept")).unwrap();
        destination
            .bind_channel(&mut d, channel.channel_id)
            .unwrap();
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
                let (p, g) = &mut *held;
                p.application_admission(g, Some(&expected), |_| Ok(()))
                    .map_err(|_| SessionReject::ControlRejected)?;
                Ok(held)
            },
        ));
        std::future::poll_fn(|cx| {
            assert!(accepting.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        {
            let mut held = native.borrow_mut();
            let (p, g) = &mut *held;
            change(p, g);
        }
        emit(&format!("S4_APP_GO {seq}"));
        let recv = (&mut accepting).await;
        assert!(
            called.get(),
            "native final admission must decide the result"
        );
        assert!(
            native.try_borrow_mut().is_ok(),
            "guard released before payload I/O"
        );
        if allow {
            let mut stream = recv.unwrap();
            let id = stream.id();
            assert_eq!(
                stream.receive_payload().await.unwrap(),
                b"stage4-native-hello-p2d"
            );
            drop(stream);
            d.update(|s| s.release_stream(channel.channel_id, id))
                .unwrap();
            assert!(!d.inspect(|s| s.application_stream_permit(channel.channel_id, id).is_ok()));
        } else {
            assert!(recv.is_err());
            assert!(!d.inspect(|s| s.application_stream_permit(channel.channel_id, 4).is_ok()));
            assert_eq!(
                d.inspect(|s| s.stream_credit_snapshot(channel.channel_id).unwrap()),
                before
            );
        }
    }
    drop(dc);
    destination.close().await.unwrap();
    listener.close().await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Ok(p) = std::net::UdpSocket::bind(addr) {
                drop(p);
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    emit(&format!("S4_APP_READ {seq}"));
    assert_eq!(line(), format!("S4_APP_DONE {seq}"));
    emit(&format!(
        "S4_APP_RESULT seq={seq} registered={registered} delivered={} socket_released=true",
        usize::from(allow)
    ));
}
