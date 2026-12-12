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
// Adapt only the correlation fields of the approved fixture replies.
// Core still validates the session, grant, PoP and channel before use.
fn fixture_reply(name: &str, request: &CoreV02Envelope, nonce: &[u8; 32]) -> CoreV02Envelope {
    use crate::codec::{self, Value as V};
    let input = codec::decode_value(&request.encode()).unwrap();
    let input = codec::map(&input).unwrap();
    let body = codec::map(&input[&5]).unwrap();
    let V::Map(mut reply) = codec::decode_value(&envelope(name).encode()).unwrap() else {
        unreachable!()
    };
    reply.insert(2, input[&2].clone());
    reply.insert(3, input[&3].clone());
    let V::Map(fields) = reply.get_mut(&5).unwrap() else {
        unreachable!()
    };
    match name {
        "edge_hello" => {
            fields.insert(3, body[&5].clone());
            fields.insert(4, V::Bytes(nonce.to_vec()));
        }
        "route_accept" => {
            fields.insert(1, body[&1].clone());
            if commissioned_fixture::CURRENT.get().is_some() {
                let V::Bytes(grant) = &body[&2] else {
                    unreachable!()
                };
                fields.insert(3, V::Bytes(Sha256::digest(grant).to_vec()));
            }
        }
        _ => unreachable!(),
    }
    decode_control_envelope(&codec::encode(&V::Map(reply)), CoreV02Limits::default()).unwrap()
}

// Only per-session fields and the signature may differ from the public fixture.
fn direct_route(route: &CoreV02Envelope, nonce: &[u8; 32]) -> bool {
    use crate::codec::{self, Value as V};
    let V::Map(mut supplied) = codec::decode_value(&route.encode()).unwrap() else {
        return false;
    };
    let V::Map(expected) = codec::decode_value(&envelope("route_open").encode()).unwrap() else {
        return false;
    };
    for key in [2, 3] {
        if supplied.get(&key) == expected.get(&key) {
            return false;
        }
        supplied.insert(key, expected[&key].clone());
    }
    let approved = codec::map(&expected[&5]).unwrap();
    let Some(V::Map(fields)) = supplied.get_mut(&5) else {
        return false;
    };
    if fields.get(&3) != Some(&V::Bytes(nonce.to_vec())) {
        return false;
    }
    if commissioned_fixture::CURRENT.get().is_some() {
        let Some(V::Bytes(wire)) = fields.get(&2) else {
            return false;
        };
        let (start, end) = verify_current_grant(wire);
        let epoch = gateway_admission::fixture()["now"].as_u64().unwrap();
        if start != epoch || end != epoch + 60 {
            return false;
        }
        fields.insert(2, approved[&2].clone());
    }
    for key in [1, 3, 7] {
        if fields.get(&key) == approved.get(&key) {
            return false;
        }
        fields.insert(key, approved[&key].clone());
    }
    supplied == expected
}

// Exercise the unmodified Core verifier with the current challenge but
// the old signature. This shadow admission cannot reserve a live channel.
fn reject_stale_proof(policy: &AdmissionPolicy, issuers: &[RouteGrantIssuer]) {
    use crate::codec::{self, Value as V};
    let V::Map(mut fields) = codec::decode_value(&envelope("route_open").encode()).unwrap() else {
        unreachable!()
    };
    let V::Map(body) = fields.get_mut(&5).unwrap() else {
        unreachable!()
    };
    body.insert(3, V::Bytes(policy.edge_nonce.to_vec()));
    let replay =
        decode_control_envelope(&codec::encode(&V::Map(fields)), CoreV02Limits::default()).unwrap();
    let mut check = DestinationAdmission::new(policy.clone()).unwrap();
    assert_eq!(
        check
            .admit_route_open(&replay, issuers, policy.now)
            .unwrap_err(),
        AdmissionReject::GrantInvalid
    );
    assert_eq!(check.candidate_channels(), 0);
}

fn verify_current_grant(wire: &[u8]) -> (u64, u64) {
    use crate::codec::{self, Value as V};
    let (_, issuers) = gateway_admission::policy();
    let signed = validate_route_grant_sign1(wire, &issuers).expect("current grant signature");
    let V::Map(mut current) = codec::decode_value(&signed.payload).unwrap() else {
        panic!("grant payload")
    };
    let open = codec::decode_value(&envelope("route_open").encode()).unwrap();
    let body = codec::map(&codec::map(&open).unwrap()[&5]).unwrap();
    let V::Bytes(original) = &body[&2] else {
        panic!("template")
    };
    let reference = validate_route_grant_sign1(original, &issuers).unwrap();
    let V::Map(expected) = codec::decode_value(&reference.payload).unwrap() else {
        panic!("template grant")
    };
    let start = codec::uint(&current[&11]).unwrap();
    let end = codec::uint(&current[&12]).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(start <= now && now < end && end - start <= 60);
    assert!(codec::bytes(&current[&16], 16, true).is_ok() && current[&16] != expected[&16]);
    for key in [11, 12, 16] {
        current.insert(key, expected[&key].clone());
    }
    assert!(current == expected, "grant binding changed");
    (start, end)
}

// Independent signature and payload check, never registration or admission.
// The Go parent passes only the signed grant on a private pipe.
#[test]
#[ignore = "local Go development operator and system clock required"]
fn stage6_current_grant_from_go() {
    use crate::codec::{self, Value as V};
    let mut wire = Vec::new();
    std::io::stdin()
        .lock()
        .take(16385)
        .read_to_end(&mut wire)
        .unwrap();
    assert!(!wire.is_empty() && wire.len() <= 16384);
    let (start, _) = verify_current_grant(&wire);
    let (_, issuers) = gateway_admission::policy();
    let open = codec::decode_value(&envelope("route_open").encode()).unwrap();
    // Negative control only: the historical registration clock cannot
    // authorize the new grant. Require the exact pre-PoP rejection, not
    // a generic failure from reusing the old envelope's proof.
    crate::commissioned_fixture::with_registered_gateway_fixture(
        false,
        |provider, gateway, _, epoch, _, _| {
            assert!(epoch < start);
            let (policy, issuers) = gateway_admission::policy();
            let owner = gateway.owner.clone().unwrap();
            let mut gate = gateway_route::GatewayRouteAdmission::new(
                provider,
                gateway,
                policy,
                issuers,
                &owner.binding.gateway,
            )
            .unwrap();
            let V::Map(mut request) = open else {
                unreachable!()
            };
            let V::Map(fields) = request.get_mut(&5).unwrap() else {
                unreachable!()
            };
            fields.insert(2, V::Bytes(wire.clone()));
            let raw = codec::encode(&V::Map(request));
            assert_eq!(
                gate.admit(provider, gateway, &raw).unwrap_err(),
                "application authority window"
            );
            assert_eq!(gate.candidates(), 0);
            assert!(gateway.owner.as_ref() == Some(&owner));
        },
    );
    *wire.last_mut().unwrap() ^= 1;
    assert!(validate_route_grant_sign1(&wire, &issuers).is_err());
}

#[test]
#[ignore = "explicit wall-clock check of the historical development grant"]
fn stage6_wall_clock_rejects_historical_grant() {
    let (policy, issuers) = gateway_admission::policy();
    let request = envelope("route_open");
    DestinationAdmission::new(policy.clone())
        .unwrap()
        .admit_route_open(&request, &issuers, policy.now)
        .unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut current = DestinationAdmission::new(policy).unwrap();
    assert_eq!(
        current
            .admit_route_open(&request, &issuers, now)
            .unwrap_err(),
        AdmissionReject::GrantExpired
    );
    assert_eq!(
        (current.active_channels(), current.candidate_channels()),
        (0, 0)
    );
}

#[test]
fn fresh_challenge_rejects_prior_signature() {
    let (mut policy, issuers) = gateway_admission::policy();
    DestinationAdmission::new(policy.clone())
        .unwrap()
        .admit_route_open(&envelope("route_open"), &issuers, policy.now)
        .unwrap();
    policy.edge_nonce[0] ^= 1;
    reject_stale_proof(&policy, &issuers);
}

pub(crate) async fn destination(
    provider: &mut genesis_provider::GenesisAuthority<'_>,
    gateway: &mut owner::Gateway,
    change: impl FnOnce(&mut genesis_provider::GenesisAuthority<'_>, &mut owner::Gateway),
    allow: bool,
    registered: bool,
    direct: Option<&quinn::Connection>,
) {
    let vm = if direct.is_some() {
        std::env::var("NBSR_STAGE6_PAIR").unwrap() == "vm"
    } else {
        mode()
    };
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
    // Private supervisor handoff, same ephemeral PKI as the split fixture.
    let profile = if direct.is_some() {
        "connector-stage6-split-v2"
    } else {
        "connector-stage4-split-v1"
    };
    emit(&format!(
        "S4_APP_CONFIG {}",
        serde_json::json!({"seq":seq,"endpoint":addr.to_string(),"registered":registered,"allow":allow,"material":[material.0,material.1,material.2],"profile":profile,"fixture":true})
    ));
    let destination = listener.accept_one().await.unwrap();
    let (mut policy, issuers) = gateway_admission::policy();
    if direct.is_some() {
        let previous = policy.edge_nonce;
        rustls::crypto::ring::default_provider()
            .secure_random
            .fill(&mut policy.edge_nonce)
            .unwrap();
        assert!(policy.edge_nonce != [0; 32] && policy.edge_nonce != previous);
        reject_stale_proof(&policy, &issuers);
    }
    let edge_nonce = policy.edge_nonce;
    let mut d = ControlSession::new(
        &destination,
        DestinationAdmission::new(policy.clone()).unwrap(),
        issuers.clone(),
        TrustProfileId::new("stage4-native-test").unwrap(),
    );
    // Only the local replacement trial supplies this private, temporary
    // witness directory. No key, grant, nonce or authorization is restored.
    let trial = std::env::var_os("NBSR_STAGE6_RESTART_DIR").map(|root| {
        assert!(direct.is_some() && !vm);
        std::path::PathBuf::from(root)
    });
    let previous = trial.as_ref().and_then(|root| {
        match std::env::var("NBSR_STAGE6_PHASE").unwrap().as_str() {
            "initial" => None,
            "replacement" => {
                let bytes: [u8; 48] = std::fs::read(root.join("prior"))
                    .unwrap()
                    .try_into()
                    .unwrap();
                let old: [u8; 16] = bytes[..16].try_into().unwrap();
                assert_eq!((d.active_channels(), d.candidate_channels()), (0, 0));
                assert!(d.channel_state(old).is_none());
                assert!(d.stream_credit_snapshot(old).is_err());
                assert!(d.application_stream_permit(old, 4).is_err());
                Some((old, bytes))
            }
            _ => panic!("invalid restart phase"),
        }
    });
    let mut dc = destination.accept_control_stream().await.unwrap();
    let hello = dc.receive_envelope(CoreV02Limits::default()).await.unwrap();
    d.accept_client_hello(&hello).unwrap();
    let edge = if direct.is_some() {
        fixture_reply("edge_hello", &hello, &edge_nonce)
    } else {
        envelope("edge_hello")
    };
    d.confirm_edge_hello(&edge).unwrap();
    dc.send_envelope(&edge).await.unwrap();
    let route = dc.receive_envelope(CoreV02Limits::default()).await.unwrap();
    if direct.is_some() {
        assert!(
            direct_route(&route, &edge_nonce),
            "unexpected development route"
        );
    }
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
        let accepted = if direct.is_some() {
            fixture_reply("route_accept", &route, &edge_nonce)
        } else {
            envelope("route_accept")
        };
        d.confirm_route_accept(&accepted).unwrap();
        dc.send_envelope(&accepted).await.unwrap();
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
        // Only the Stage 4 source waits for S4_APP_GO. A direct QUIC
        // client may send its preface immediately after ROUTE_ACCEPT.
        // Apply any authority transition before the first direct poll.
        if direct.is_none() {
            std::future::poll_fn(|cx| {
                assert!(accepting.as_mut().poll(cx).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
        }
        {
            let mut held = native.borrow_mut();
            let (p, g) = &mut *held;
            change(p, g);
        }
        if direct.is_none() {
            emit(&format!("S4_APP_GO {seq}"));
        }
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
            if let Some(connection) = direct {
                if let Some(root) = trial {
                    use crate::codec;
                    let decoded = codec::decode_value(&route.encode()).unwrap();
                    let session = &codec::map(&decoded).unwrap()[&3];
                    let digest = Sha256::digest(codec::encode(session));
                    assert!(id == 4 && before.remaining_credits > 0);
                    assert!(
                        d.inspect(|s| s.application_stream_permit(channel.channel_id, id).is_ok())
                    );
                    let (name, bytes) = if let Some((old, prior)) = previous {
                        assert!(old != channel.channel_id && prior[16..] != digest[..]);
                        d.inspect(|s| {
                            assert!(s.channel_state(old).is_none());
                            assert!(s.stream_credit_snapshot(old).is_err());
                            assert!(s.application_stream_permit(old, id).is_err());
                        });
                        ("verified", b"replaced".to_vec())
                    } else {
                        (
                            "prior",
                            [channel.channel_id.as_slice(), digest.as_slice()].concat(),
                        )
                    };
                    std::fs::File::create_new(root.join(name))
                        .unwrap()
                        .write_all(&bytes)
                        .unwrap();
                }
                if commissioned_fixture::CURRENT.get().is_some() {
                    emit("S6_CURRENT_GRANT verified=true");
                }
                emit("S6_STREAM_ADMITTED fresh_pop=true stale_proof_rejected=true");
                let request = stream.receive_payload().await.unwrap();
                assert!(
                    request == b"GET / HTTP/1.1\r\nHost: service.example:8443\r\n\r\n",
                    "unexpected request"
                );
                let revoked = {
                    use crate::codec::Value as V;
                    let mut held = native.borrow_mut();
                    let (p, g) = &mut *held;
                    p.application_admission(g, Some(&expected), |_| Ok(()))
                        .unwrap();
                    let scenario = std::env::var_os("NBSR_STAGE6_MATRIX");
                    let label = scenario.as_ref().map(|v| v.to_str().unwrap());
                    let revocation = match label {
                        None | Some("allow") => None,
                        Some("controller") => Some((0, authority::R2Mode::Controller)),
                        Some("normal") => Some((1, authority::R2Mode::Normal)),
                        Some("emergency") => Some((2, authority::R2Mode::Emergency)),
                        _ => panic!("unknown matrix case"),
                    };
                    if let Some((index, mode)) = revocation {
                        let current = commissioned_fixture::CURRENT.get().unwrap();
                        let now = current["route"]["now"].as_u64().unwrap() + 1;
                        // Reproduce the short lease and second registration in stage4_live.
                        let raw = unhex(&current["bootstrap"]["registration"]);
                        let mut fields = codec::map(&codec::decode_value(&raw).unwrap())
                            .unwrap()
                            .clone();
                        fields.insert(13, V::Uint(1));
                        fields.insert(14, V::Uint(now));
                        let row = gateway_admission::r2_row(index);
                        let trust = serde_json::to_vec(&row["trust"]).unwrap();
                        let window = clock::TimeWindow {
                            earliest: now,
                            latest: now,
                        };
                        let owner = g.owner.as_ref().unwrap();
                        let mut negative=authority::LocalAuthorityProvider::from_registered_r2_supplied_test_trust(
                            &trust,Sha256::digest(&trust).into(),owner.binding.clone(),window,mode,&codec::encode(&V::Map(fields))).unwrap();
                        let wire = if current["profile"] == "stage6-live-development-v1" {
                            emit(&format!("S6_R2_REQUEST {}", label.unwrap()));
                            let msg = line();
                            let wire = msg.strip_prefix("S6_R2 ").unwrap();
                            assert!(!wire.is_empty() && wire.len() <= 120000);
                            unhex(&serde_json::Value::String(wire.into()))
                        } else {
                            unhex(&row["wire"])
                        };
                        let event = negative.verify_r2_event(&wire, owner, window).unwrap();
                        p.retain_verified_revocation(&event, owner).unwrap();
                        negative.apply_verified_event(g, event, window).unwrap();
                        assert!(
                            p.application_admission(g, Some(&expected), |_| Ok(()))
                                .is_err()
                        );
                        emit(&format!("S7_REVOKED mode={} dispatch=0", label.unwrap()));
                        true
                    } else {
                        false
                    }
                };
                if revoked {
                    stream
                        .send_payload(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                        .await
                        .unwrap();
                } else {
                    let (mut outbound, mut inbound) = connection.open_bi().await.unwrap();
                    // Opening the connector stream can yield. Recheck before writing.
                    {
                        let mut held = native.borrow_mut();
                        let (p, g) = &mut *held;
                        p.application_admission(g, Some(&expected), |_| Ok(()))
                            .unwrap();
                    }
                    outbound.write_all(&request).await.unwrap();
                    outbound.finish().unwrap();
                    let response = inbound.read_to_end(4096).await.unwrap();
                    assert!(
                        response == b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK",
                        "unexpected response"
                    );
                    stream.send_payload(&response).await.unwrap();
                }
                stream.wait_for_send_ack().await.unwrap();
            } else {
                assert_eq!(
                    stream.receive_payload().await.unwrap(),
                    b"stage4-native-hello-p2d"
                );
            }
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
    if direct.is_some() {
        emit("S6_QUIC_RELEASED");
        return;
    }
    emit(&format!("S4_APP_READ {seq}"));
    assert_eq!(line(), format!("S4_APP_DONE {seq}"));
    emit(&format!(
        "S4_APP_RESULT seq={seq} registered={registered} delivered={} socket_released=true",
        usize::from(allow)
    ));
}
