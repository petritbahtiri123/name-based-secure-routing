//! Composed development control-plane trial; not application admission.
use super::*;
use crate::commissioned_fixture::with_fixture;
use codec::Value as V;
use sha2::{Digest, Sha256};
pub fn run() {
    run_case(
        &std::env::var("NBSR_STAGE3_CASE").expect("explicit case"),
        false,
    );
}
pub(crate) fn run_case(case: &str, p2d: bool) {
    run_case_inner(case, p2d, false);
}
pub fn run_active_r2(case: &str) {
    assert!(matches!(
        case,
        "r2-controller" | "r2-normal" | "r2-emergency"
    ));
    run_case_inner(case, true, true);
}
fn run_case_inner(case: &str, p2d: bool, active: bool) {
    let case = case.to_owned();
    assert!(
        [
            "allow",
            "proof-clock-loss",
            "renew-clock-loss",
            "bad_exporter",
            "r2-controller",
            "r2-normal",
            "r2-emergency"
        ]
        .contains(&case.as_str())
    );
    let split = std::env::var_os("NBSR_STAGE4_SPLIT").is_some();
    if split {
        assert!(
            p2d && matches!(
                std::env::var("NBSR_STAGE4_SPLIT").as_deref(),
                Ok("local") | Ok("vm")
            )
        );
    }
    let remote = std::env::var("NBSR_STAGE3_TWO_VM").as_deref() == Ok("1") || split;
    let vm = remote && std::env::var("NBSR_STAGE4_SPLIT").as_deref() != Ok("local");
    if std::env::var_os("NBSR_STAGE4_WORK_TEST").is_some() {
        assert!(!remote, "work fixture is local only");
    }
    assert!(!p2d || !remote || split, "explicit split profile required");
    let work_state = std::env::var("NBSR_STAGE4_WORK_STATE").unwrap_or("active".into());
    assert!(
        [
            "idle",
            "connecting",
            "credit-blocked",
            "active",
            "active-close-failure"
        ]
        .contains(&work_state.as_str())
    );
    with_fixture(|provider, body, now, monotonic| {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            use std::{io::{Read,Write},time::Duration,process::{Command,Stdio}};
            use tokio::time::timeout;
            use quinn::VarInt;
            let limit = Duration::from_secs(8);
            let pki = wire::pki_with_client_key(Some(std::array::from_fn(|i| i as u8)));
            let peer: [u8;32] = Sha256::digest(&pki.client_public).into();
            assert_eq!(codec::get(codec::map(body).unwrap(),8).unwrap(), &V::Bytes(peer.to_vec()));
            let address = if vm { "10.77.0.1:0" } else { "127.0.0.1:0" };
            let endpoint = wire::endpoint_at(&pki, address.parse().unwrap());
            let socket = endpoint.local_addr().unwrap();
            let mut gateway = owner::Gateway::new(body.clone(), [42;16], 0).unwrap();
            let input = serde_json::json!({"Endpoint":socket.to_string(),"Case":case,"Now":now,
                "CA":pki.ca.as_ref(),"Cert":pki.client.as_ref(),"Key":pki.client_key,
                "ServerKey":pki.server_public,"Request":registration_envelope(body.clone(),24576,1)});
            let mut child = if remote {
                println!("\nSTAGE3_HANDOFF {}", serde_json::to_string(&input).unwrap());
                std::io::stdout().flush().unwrap();
                None
            } else {
                let binary = std::env::var("NBSR_CONNECTOR_GO_TEST").expect("prebuilt Go worker");
                let mut command = Command::new(binary);
                command.args(["-test.run=^TestStage3ComposedProcess$","-test.count=1","-test.timeout=20s"])
                    .env("NBSR_CONNECTOR_STAGE3","1").stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
                let mut child = wire::ChildGuard(command.spawn().unwrap());
                child.0.stdin.take().unwrap().write_all(serde_json::to_vec(&input).unwrap().as_slice()).unwrap();
                Some(child)
            };
            let incoming = timeout(Duration::from_secs(20),endpoint.accept()).await.unwrap().unwrap();
            if vm { assert_eq!(incoming.remote_address().ip(), "10.77.0.2".parse::<std::net::IpAddr>().unwrap()); }
            let connection = timeout(limit,incoming).await.unwrap().unwrap();
            let certs = connection.peer_identity().unwrap().downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>().unwrap();
            assert_eq!(certs[0],pki.client);
            let (_,parsed) = x509_parser::parse_x509_certificate(certs[0].as_ref()).unwrap();
            assert_eq!(parsed.public_key().subject_public_key.data.as_ref(),pki.client_public);
            let handshake = connection.handshake_data().unwrap().downcast::<quinn::crypto::rustls::HandshakeData>().unwrap();
            assert_eq!(handshake.protocol.as_deref(),Some(codec::ALPN.as_bytes()));
            gateway.attach(1,[b's';16],peer,now).unwrap();
            let mut transport = wire::LiveTransport(connection.clone());
            let (mut send,mut recv) = timeout(limit,connection.accept_bi()).await.unwrap().unwrap();
            assert_eq!(u64::from(send.id()),0);
            let count = if case=="allow" {4} else if case=="proof-clock-loss" || case=="bad_exporter" {2} else {3};
            let mut cleanup = None;
            let mut work:Option<crate::stage4::WorkFixture>=None;
            let mut work_owner=None;
            let pair_case = std::env::var("NBSR_PAIR_CASE").ok();
            let disconnect = pair_case.as_deref() == Some("disconnect");
            let quic_worker = std::env::var("NBSR_STAGE4_QUIC_WORK_TEST").ok().filter(|_| active || disconnect);
            if quic_worker.is_some() {
                assert!(!remote && std::env::var_os("NBSR_STAGE4_WORK_TEST").is_none());
            }
            let mut application = None;
            for index in 0..count {
                let raw = timeout(limit,wire::read_frame(&mut recv)).await.unwrap().unwrap();
                if p2d && case=="renew-clock-loss" && index==2 {
                    crate::connector_p2d::run_wire(provider, &mut gateway, |_, _| monotonic.set(1_000_011), false).await;
                }
                if (case=="proof-clock-loss" && index==1) || (case=="renew-clock-loss" && index==2) {monotonic.set(1_000_011);}
                if case.starts_with("r2-") && index==2 {
                    let mut effect = "";
                    let mut apply = |provider: &mut genesis_provider::GenesisAuthority<'_>, gateway: &mut owner::Gateway| {
                    let fixture:serde_json::Value=serde_json::from_str(include_str!("../fixtures/connector_registered_r2_native.json")).unwrap();
                    let (idx,mode)=match case.as_str(){"r2-controller"=>(0,authority::R2Mode::Controller),"r2-normal"=>(1,authority::R2Mode::Normal),_=>(2,authority::R2Mode::Emergency)};
                    let row=&fixture["rows"][idx];let trust=serde_json::to_vec(&row["trust"]).unwrap();
                    let window=clock::TimeWindow{earliest:now,latest:now};
                    let mut negative=authority::LocalAuthorityProvider::from_registered_r2_supplied_test_trust(&trust,Sha256::digest(&trust).into(),gateway.owner.as_ref().unwrap().binding.clone(),window,mode,&codec::encode(body)).unwrap();
                    let mut tampered=unhex(&row["wire"]);*tampered.last_mut().unwrap()^=1;
                    let unchanged=gateway.owner.clone();
                    assert!(negative.verify_r2_event(&tampered,gateway.owner.as_ref().unwrap(),window).is_err());
                    assert_eq!(gateway.owner,unchanged,"forged event changed owner");
                    let event=negative.verify_r2_event(&unhex(&row["wire"]),gateway.owner.as_ref().unwrap(),window).unwrap();
                    provider.retain_verified_revocation(&event,gateway.owner.as_ref().unwrap()).unwrap();
                    effect=match negative.apply_verified_event(gateway,event,window).unwrap() {
                        authority::Applied::Denied=>"deny-new-use",
                        authority::Applied::Cleanup(ticket)=>{cleanup=Some(*ticket);"terminate-active-use"},
                        authority::Applied::Idempotent=>panic!("first native event was already applied"),
                    };
                    effect=="terminate-active-use"
                    };
                    if active {
                        crate::connector_p2d::active_response(provider,&mut gateway,|p,g|{
                            apply(p,g)
                        }).await;
                        // Expected semantics of these signed fixtures, independent of the applied result.
                        let expected_effect=if case=="r2-emergency" {"deny-new-use"} else {"terminate-active-use"};
                        assert_eq!(effect,expected_effect);
                        println!("STAGE4_ACTIVE_EFFECT case={case} effect={effect}");
                    } else if p2d {
                        crate::connector_p2d::run_wire(provider, &mut gateway, |p,g| {apply(p,g);}, false).await;
                    } else { apply(provider, &mut gateway); }
                    if let Some(work)=work.as_mut() {
                        work.send(serde_json::json!({"At":now,"Registration":work_owner.as_ref().unwrap(),"Effect":effect}));
                        if quic_worker.is_some() {
                            let receipt = if effect == "terminate-active-use" {
                                "STAGE4_R2_QUIC_TERMINATED retained=1 explicit_retry=1 streams=0"
                            } else {
                                "STAGE4_R2_QUIC_DENIED active_response_completed=true"
                            };
                            work.expect(receipt);
                            if std::env::var("NBSR_STAGE4_TEMPORARY_OUTAGE_FIXTURE").as_deref()==Ok("1") {
                                let outage_receipt="STAGE4_OUTAGE_R2_PASS successor_rejected=true";
                                work.expect(outage_receipt);
                                println!("{outage_receipt}");
                            }
                            work.expect("STAGE4_WORK_CLEANED session=1 streams=0 pending=0");
                            work.expect("STAGE4_WORK_PASS sessions=1 application_wire=quic authority_handoff=private_fixture_ipc owned=0");
                            work.finish().await;
                            if let Some(trial) = application.take() {
                                crate::stage4_quic::Trial::finish(trial).await;
                                println!("{receipt} case={case} application_socket_released=true");
                            } else { println!("{receipt} case={case}"); }
                        } else {
                        work.expect(&format!("STAGE4_R2_WORK_PASS effect={effect} state={work_state} owned=0 application_wire=fixture"));
                        work.finish().await;
                        println!("STAGE4_R2_NATIVE_WORK_PASS mode={case} state={work_state} effect={effect} native_verified_event=true fixture_ipc=true application_wire=fixture owned=0");
                        }
                    }
                    assert!(!gateway.owner.as_ref().unwrap().eligible);
                }
                let result=gateway.handle(1,&raw,now,Some(provider),&mut transport);
                if case!="allow" && index+1==count {assert!(result.is_err(),"negative accepted");break;}
                wire::send_frame(&mut send,&result.unwrap().unwrap()).await;
                if p2d && index==1 {
                    crate::connector_p2d::run_wire(provider, &mut gateway, |_, _| {}, true).await;
                }
                if index==1 && (case.starts_with("r2-") || disconnect) {
                    if let Some(path)=quic_worker.clone().or_else(||std::env::var("NBSR_STAGE4_WORK_TEST").ok()) {
                        let owner=gateway.owner.as_ref().unwrap();
                        let observation=serde_json::json!({"Session":owner.binding.session,"Generation":owner.generation,"Service":owner.binding.service,"Expires":owner.expires,"Eligible":owner.eligible});
                        let mut input = serde_json::json!({"Now":now,"Mapping":{"Name":provider.verified_service_name().name(),"Service":provider.verified_service_name().service(),"Digest":provider.verified_service_name().digest()},"Registration":observation});
                        let mut worker = if quic_worker.is_some() {
                            if pair_case.is_some() {
                                let mut line = String::new();
                                std::io::stdin().read_line(&mut line).unwrap();
                                let remote: serde_json::Value = serde_json::from_str(&line).expect("private pair fixture input");
                                let addr: std::net::SocketAddr = remote["Endpoint"].as_str().unwrap().parse().unwrap();
                                assert_eq!(addr.ip().to_string(), crate::stage4_quic::pair_hosts().0);
                                assert!(addr.port() >= 1024);
                                input["Quic"] = remote;
                            } else {
                                let trial = crate::stage4_quic::Trial::start(&pki);
                                input["Quic"] = trial.input(&pki);
                                application = Some(trial);
                            }
                            input["Disconnect"] = disconnect.into();
                            input["R2"] = (!disconnect).into();
                            crate::stage4::WorkFixture::start(path)
                        } else {
                            input["State"] = work_state.clone().into();
                            crate::stage4::WorkFixture::start_revocation(path)
                        };
                        worker.send(input);
                        if quic_worker.is_some() {
                            worker.expect("STAGE4_WORK_REGISTERED session=1 streams=1");
                        } else {
                            worker.expect(&format!("STAGE4_R2_WORK_READY state={work_state}"));
                        }
                        if disconnect {
                            worker.expect("PAIR_LOSS remote=true code=21316 stream=4 owned_before_cleanup=1");
                            worker.expect("STAGE4_WORK_CLEANED session=1 streams=0 pending=0");
                            worker.expect("STAGE4_WORK_PASS sessions=1 application_wire=quic authority_handoff=private_fixture_ipc owned=0");
                            worker.finish().await;
                            println!("PAIR_LOSS remote=true code=21316 stream=4 owned_before_cleanup=1");
                        } else {work_owner=Some(observation);work=Some(worker);}
                    }
                }
            }
            if case=="allow" {
                assert!(gateway.owner.as_ref().unwrap().eligible);
                assert_eq!(gateway.owner.as_ref().unwrap().generation,1);
                provider.poll_owner(&mut gateway).unwrap();
                let mut byte=[0];assert_eq!(timeout(limit,recv.read(&mut byte)).await.unwrap().unwrap(),None);
            }
            let ticket=cleanup.unwrap_or_else(||gateway.begin_cleanup(1).unwrap());
            assert!(gateway.finish_cleanup(&ticket).is_err());
            recv.stop(VarInt::from_u32(0)).ok();send.reset(VarInt::from_u32(0)).ok();
            drop(recv);drop(send);connection.close(VarInt::from_u32(0),b"");drop(transport);drop(connection);
            endpoint.close(VarInt::from_u32(0),b"");timeout(limit,endpoint.wait_idle()).await.unwrap();drop(endpoint);
            if let Some(child)=child.as_mut(){
                let status=timeout(limit,async {loop{if let Some(status)=child.0.try_wait().unwrap(){break status;}tokio::time::sleep(Duration::from_millis(10)).await;}}).await.unwrap();
                let mut output=String::new();child.0.stdout.take().unwrap().read_to_string(&mut output).unwrap();
                assert!(status.success(),"Go worker failed; private output suppressed");
                assert!(output.lines().any(|line|line=="STAGE3_CONNECTOR_PASS owner_count=0 socket_released=true gateway_policy=supplied_fixture"));
            } else {
                if split {println!("S4_NEGATIVE_GO_EXIT");std::io::stdout().flush().unwrap();}
                let mut receipt=String::new();std::io::stdin().read_line(&mut receipt).unwrap();
                assert_eq!(receipt.trim(),"STAGE3_CONNECTOR_EXIT_0_SOCKET_RELEASED");
            }
            timeout(limit, async {
                loop {
                    match std::net::UdpSocket::bind(socket) {
                        Ok(probe) => { drop(probe); break; }
                        Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
                    }
                }
            }).await.expect("gateway UDP socket release");
            let ticket=if active {
                let owner=gateway.owner.clone().unwrap();
                ticket.complete(Err("named active-stream cleanup failure"));
                assert!(gateway.finish_cleanup(&ticket).is_err());
                assert_eq!(gateway.owner.as_ref(),Some(&owner));
                let retry=gateway.retry_cleanup(&ticket).unwrap();
                assert!(gateway.finish_cleanup(&ticket).is_err());
                assert!(gateway.finish_cleanup(&retry).is_err());
                retry
            }else{ticket};
            ticket.complete(Ok(()));gateway.finish_cleanup(&ticket).unwrap();assert!(gateway.owner.is_none());
            if active {println!("STAGE4_ACTIVE_PASS case={case} failed_cleanup_retained=true retry_released=true");} else if p2d { println!("STAGE4_NEGATIVE_P2D_PASS case={case} delivered=1 denied_payloads=0 owned=0 socket_released=true"); }
            println!("STAGE3_CONTROL_PASS case={case} native_authority=true fixture_sources=true real_tls_exporter=true owner_count=0 socket_released=true");
        })
    });
}
