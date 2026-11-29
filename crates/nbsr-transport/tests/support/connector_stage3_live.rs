//! Composed development control-plane trial; not application admission.
use super::*;
use crate::commissioned_fixture::with_fixture;
use codec::Value as V;
use sha2::{Digest, Sha256};
pub fn run() {
    let case = std::env::var("NBSR_STAGE3_CASE").expect("explicit case");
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
    let remote = std::env::var("NBSR_STAGE3_TWO_VM").as_deref() == Ok("1");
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
            let address = if remote { "10.77.0.1:0" } else { "127.0.0.1:0" };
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
            if remote { assert_eq!(incoming.remote_address().ip(), "10.77.0.2".parse::<std::net::IpAddr>().unwrap()); }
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
            for index in 0..count {
                let raw = timeout(limit,wire::read_frame(&mut recv)).await.unwrap().unwrap();
                if (case=="proof-clock-loss" && index==1) || (case=="renew-clock-loss" && index==2) {monotonic.set(1_000_011);}
                if case.starts_with("r2-") && index==2 {
                    let fixture:serde_json::Value=serde_json::from_str(include_str!("../fixtures/connector_registered_r2_native.json")).unwrap();
                    let (idx,mode)=match case.as_str(){"r2-controller"=>(0,authority::R2Mode::Controller),"r2-normal"=>(1,authority::R2Mode::Normal),_=>(2,authority::R2Mode::Emergency)};
                    let row=&fixture["rows"][idx];let trust=serde_json::to_vec(&row["trust"]).unwrap();
                    let window=clock::TimeWindow{earliest:now,latest:now};
                    let mut negative=authority::LocalAuthorityProvider::from_registered_r2_supplied_test_trust(&trust,Sha256::digest(&trust).into(),gateway.owner.as_ref().unwrap().binding.clone(),window,mode,&codec::encode(body)).unwrap();
                    let event=negative.verify_r2_event(&unhex(&row["wire"]),gateway.owner.as_ref().unwrap(),window).unwrap();
                    provider.retain_verified_revocation(&event,gateway.owner.as_ref().unwrap()).unwrap();
                    if let authority::Applied::Cleanup(ticket)=negative.apply_verified_event(&mut gateway,event,window).unwrap(){cleanup=Some(*ticket);}
                    assert!(!gateway.owner.as_ref().unwrap().eligible);
                }
                let result=gateway.handle(1,&raw,now,Some(provider),&mut transport);
                if case!="allow" && index+1==count {assert!(result.is_err(),"negative accepted");break;}
                wire::send_frame(&mut send,&result.unwrap().unwrap()).await;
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
            ticket.complete(Ok(()));gateway.finish_cleanup(&ticket).unwrap();assert!(gateway.owner.is_none());
            println!("STAGE3_CONTROL_PASS case={case} native_authority=true fixture_sources=true real_tls_exporter=true owner_count=0 socket_released=true");
        })
    });
}
