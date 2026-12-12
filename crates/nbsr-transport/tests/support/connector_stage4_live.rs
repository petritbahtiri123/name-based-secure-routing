//! Local two-session control trial, reusing the native Stage 3 authority fixture.
use super::*;
use codec::Value as V;
use sha2::Digest;
use std::{
    io::{BufRead, BufReader, Write},
    process::{Command, Stdio},
    time::Duration,
};

fn phase(name: &str) {
    if std::env::var("NBSR_STAGE4_OUTPUT").as_deref() == Ok("json") {
        println!(
            "{}",
            serde_json::json!({"profile":"connector-stage4-local-fixture-v1","phase":name,"pass":true})
        );
    } else {
        println!("PASS {name}");
    }
}
pub fn run() {
    run_composed(false);
}
pub(crate) fn run_composed(p2d: bool) {
    if p2d {
        assert!(std::env::var_os("NBSR_STAGE4_WORK_TEST").is_none());
        assert!(std::env::var_os("NBSR_STAGE4_QUIC_WORK_TEST").is_none());
    }
    assert!(matches!(
        std::env::var("NBSR_STAGE4_OUTPUT").as_deref(),
        Err(_) | Ok("text") | Ok("json")
    ));
    let relay = std::env::var("NBSR_STAGE5_CASE").ok();
    if let Some(case) = relay.as_deref() {
        assert!(matches!(
            case,
            "stale"
                | "wrong-grant"
                | "allow"
                | "wrong-host"
                | "wrong-port"
                | "wrong-method"
                | "wrong-path"
                | "oversized"
                | "incomplete"
                | "non-200"
                | "disconnect"
                | "stall"
        ));
        assert!(p2d && std::env::var_os("NBSR_STAGE4_SPLIT").is_none());
    }
    let relay_pair = std::env::var_os("NBSR_STAGE5_PAIR");
    if let Some(mode) = &relay_pair {
        assert!(relay.is_some() && (mode == "vm" || mode == "local"));
        assert!(std::env::var_os("NBSR_CONNECTOR_GO_TEST").is_none());
    }
    let pair_bounds = matches!(
        std::env::var("NBSR_PAIR_CASE").as_deref(),
        Ok("saturation" | "outage")
    );
    if pair_bounds {
        assert!(!p2d && std::env::var_os("NBSR_STAGE4_SPLIT").is_none());
        assert!(std::env::var_os("NBSR_STAGE4_QUIC_WORK_TEST").is_some());
    }
    let split = std::env::var_os("NBSR_STAGE4_SPLIT").is_some() || relay_pair.is_some();
    let split_vm = std::env::var("NBSR_STAGE4_SPLIT").as_deref() == Ok("vm")
        || relay_pair.as_ref().is_some_and(|mode| mode == "vm");
    assert!(
        std::env::var_os("NBSR_STAGE3_TWO_VM").is_none(),
        "legacy remote profile forbidden"
    );
    if split && relay_pair.is_none() {
        assert!(
            p2d && matches!(
                std::env::var("NBSR_STAGE4_SPLIT").as_deref(),
                Ok("local") | Ok("vm")
            )
        );
    }
    commissioned_fixture::with_reconnect_fixture(|provider, body, now, monotonic, time_trust| {
        tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap().block_on(async {
            let limit=Duration::from_secs(8);
            let pki=wire::pki_with_client_key(Some(std::array::from_fn(|i|i as u8)));
            let endpoint=wire::endpoint_at(&pki,if split_vm {"10.77.0.1:0"} else {"127.0.0.1:0"}.parse().unwrap());
            let socket=endpoint.local_addr().unwrap();
            let peer=sha2::Sha256::digest(&pki.client_public).into();
            let mut gateway=owner::Gateway::new(body.clone(),[42;16],0).unwrap();
            let mut child=if split {None} else {Some(wire::ChildGuard(Command::new(std::env::var("NBSR_CONNECTOR_GO_TEST").unwrap())
                .args(["-test.run=^TestStage3ComposedProcess$","-test.count=1","-test.timeout=20s"])
                .env("NBSR_CONNECTOR_STAGE3","1").stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap()))};
            let mut input:Box<dyn Write>=if let Some(child)=child.as_mut(){Box::new(child.0.stdin.take().unwrap())}else{Box::new(supervised::Input::new())};
            let mut output:Box<dyn BufRead>=if let Some(child)=child.as_mut(){Box::new(BufReader::new(child.0.stdout.take().unwrap()))}else{Box::new(supervised::Output::new())};
            let quic_work=std::env::var("NBSR_STAGE4_QUIC_WORK_TEST").ok();
            assert!(quic_work.is_none() || std::env::var_os("NBSR_STAGE4_WORK_TEST").is_none());
            let application_wire=if quic_work.is_some(){"quic"}else{"fixture"};
            let mut work=quic_work.or_else(||std::env::var("NBSR_STAGE4_WORK_TEST").ok()).map(WorkFixture::start);
            for attempt in 1..=2u64 {
                let current=now+attempt-1;
                let session=if attempt==1 {b's'} else {b'n'};
                let mut request=codec::map(body).unwrap().clone();request.insert(14,V::Uint(current));
                let mut rid=vec![session;8];rid.extend(1u64.to_be_bytes());
                let envelope=fixture_object(vec![V::Uint(1),V::Uint(24576),V::Bytes(rid),V::Bytes(vec![session;16]),V::Uint(1),V::Map(request)]);
                let cfg=serde_json::json!({"Endpoint":socket.to_string(),"Case":"reconnect-after-expiry","Now":current,
                    "CA":pki.ca.as_ref(),"Cert":pki.client.as_ref(),"Key":pki.client_key,"ServerKey":pki.server_public,
                    "Request":codec::encode(&envelope),"PreviousCleanupSession":vec![b's';16]});
                writeln!(input,"{}",serde_json::to_string(&cfg).unwrap()).unwrap();input.flush().unwrap();
                let incoming=tokio::time::timeout(limit,endpoint.accept()).await.unwrap().unwrap();
                assert_eq!(incoming.remote_address().ip(),if split_vm {"10.77.0.2"} else {"127.0.0.1"}.parse::<std::net::IpAddr>().unwrap());
                let connection=tokio::time::timeout(limit,incoming).await.unwrap().unwrap();
                let certs=connection.peer_identity().unwrap().downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>().unwrap();
                assert_eq!(certs[0],pki.client);
                let handshake=connection.handshake_data().unwrap().downcast::<quinn::crypto::rustls::HandshakeData>().unwrap();
                assert_eq!(handshake.protocol.as_deref(),Some(codec::ALPN.as_bytes()));
                gateway.attach(attempt,[session;16],peer,current).unwrap();
                assert!(gateway.owner.is_none(),"handshake cannot restore registration");
                if attempt==2 {phase("RECONNECTED_UNREGISTERED");}
                if p2d { crate::connector_p2d::run_unregistered_wire(provider, &mut gateway).await; }
                let (mut send,mut recv)=tokio::time::timeout(limit,connection.accept_bi()).await.unwrap().unwrap();
                assert_eq!(u64::from(send.id()),0);
                let mut transport=wire::LiveTransport(connection.clone());
                for step in 0..2 {
                    let raw=tokio::time::timeout(limit,wire::read_frame(&mut recv)).await.unwrap().unwrap();
                    let response=gateway.handle(attempt,&raw,current,Some(provider),&mut transport).unwrap().unwrap();
                    if step==0 {assert!(gateway.owner.is_none());}
                    wire::send_frame(&mut send,&response).await;
                }
                assert_eq!(gateway.owner.as_ref().unwrap().generation,attempt);
                assert!(gateway.owner.as_ref().unwrap().eligible);
                // The child's marker confirms ACCEPT was consumed before loss.
                let mut line=String::new();output.read_line(&mut line).unwrap();
                assert_eq!(line.trim(),format!("STAGE4_REGISTERED session={attempt}"));
                phase(if attempt==1 {"REGISTERED"} else {"FRESH_REGISTRATION_VERIFIED"});
                let application=if application_wire=="quic" && !pair_bounds {Some(crate::stage4_quic::Trial::start(&pki))}else{None};
                if let Some(work)=work.as_mut() {
                    let owned=gateway.owner.as_ref().unwrap();
                    let mut observation=serde_json::json!({"Now":current,"Mapping":{"Name":provider.verified_service_name().name(),"Service":provider.verified_service_name().service(),"Digest":provider.verified_service_name().digest()},"Registration":{"Session":owned.binding.session,"Generation":owned.generation,"Service":owned.binding.service,"Expires":owned.expires,"Eligible":owned.eligible}});
                    if let Some(application)=application.as_ref(){observation["Quic"]=application.input(&pki);}
                    if pair_bounds {
                        let mut handoff=String::new();
                        std::io::stdin().read_line(&mut handoff).unwrap();
                        let remote: serde_json::Value=serde_json::from_str(&handoff).expect("private peer handoff");
                        let addr: std::net::SocketAddr=remote["Endpoint"].as_str().unwrap().parse().unwrap();
                        assert_eq!(addr.ip().to_string(),crate::stage4_quic::pair_hosts().0);
                        assert!(addr.port()>=1024);
                        observation["Quic"]=remote;
                    }
                    work.send(observation);
                    work.expect(&format!("STAGE4_WORK_REGISTERED session={attempt} streams=1"));
                }
                if p2d {
                    if let Some(case)=relay.as_deref() {
                        if case!="stale" && attempt == (if case=="disconnect" {1} else {2}) {
                            crate::connector_p2d::relay_wire(provider,&mut gateway,&connection,case,|_,_|{}).await;
                        }
                    } else {
                        crate::connector_p2d::run_wire(provider, &mut gateway, |_, _| {}, true).await;
                    }
                    if attempt==1 {
                        let expire = |p: &mut genesis_provider::GenesisAuthority<'_>, _: &mut owner::Gateway| {
                            if relay.as_deref()!=Some("stale") {
                                connection.close(quinn::VarInt::from_u32(0),b"");
                                phase("DISCONNECTED");
                            }
                            monotonic.set(500_010);
                            p.install_initial_time(commissioned_fixture::reconnect_time(time_trust,now*1_000_000+500_000,500_010,1)).unwrap();
                            monotonic.set(1_000_010);
                            p.install_initial_time(commissioned_fixture::reconnect_time(time_trust,(now+1)*1_000_000,1_000_010,2)).unwrap();
                        };
                        if relay.as_deref()==Some("stale") {
                            crate::connector_p2d::relay_wire(provider,&mut gateway,&connection,"stale",expire).await;
                        } else {
                            crate::connector_p2d::run_wire(provider,&mut gateway,expire,false).await;
                        }
                        assert!(!gateway.owner.as_ref().unwrap().eligible);
                    }
                }
                let ticket=gateway.begin_cleanup(attempt).unwrap();
                assert!(provider.finish_cleanup_for_reconnect(&mut gateway,&ticket).is_err());
                recv.stop(quinn::VarInt::from_u32(0)).ok();send.reset(quinn::VarInt::from_u32(0)).ok();
                connection.close(quinn::VarInt::from_u32(0),b"");drop(recv);drop(send);drop(transport);drop(connection);
                if attempt==1 {
                    if !p2d {
                    monotonic.set(500_010);
                    provider.install_initial_time(commissioned_fixture::reconnect_time(time_trust,now*1_000_000+500_000,500_010,1)).unwrap();
                    monotonic.set(1_000_010);
                    provider.install_initial_time(commissioned_fixture::reconnect_time(time_trust,(now+1)*1_000_000,1_000_010,2)).unwrap();
                    }
                    assert!(provider.poll_owner(&mut gateway).is_err());
                    assert!(!gateway.owner.as_ref().unwrap().eligible);
                }
                if attempt==1 {
                    line.clear();output.read_line(&mut line).unwrap();
                    assert_eq!(line.trim(),"STAGE4_EXPIRED old_registration_rejected=true");
                    if !p2d {phase("DISCONNECTED");}phase("EXPIRED");phase("OLD_REGISTRATION_REJECTED");
                }
                line.clear();output.read_line(&mut line).unwrap();
                let released: std::net::SocketAddr=line.trim().strip_prefix("loopback_socket_released=").expect("socket receipt").parse().unwrap();
                assert_eq!(released.ip(),if split_vm {"10.77.0.2"} else {"127.0.0.1"}.parse::<std::net::IpAddr>().unwrap());assert!(released.port()!=0);
                line.clear();output.read_line(&mut line).unwrap();
                assert_eq!(line.trim(),format!("STAGE4_CLEANED session={attempt} owner_count=0 socket_released=true"));
                tokio::time::timeout(limit,endpoint.wait_idle()).await.unwrap();
                if let Some(work)=work.as_mut() {
                    work.send(serde_json::json!({"Now":now+1,"Expired":attempt==1}));
                    if attempt == 2 && application.is_some() && std::env::var("NBSR_STAGE4_CLOSE_RETRY_FIXTURE").as_deref() == Ok("1") {
                        let receipt = "STAGE4_CLOSE_RETRY_PASS injected=true retained=1 retry=1 streams=0";
                        work.expect(receipt);
                        println!("{receipt}");
                    }
                    work.expect(&format!("STAGE4_WORK_CLEANED session={attempt} streams=0 pending=0"));
                }
                if let Some(application)=application {application.finish().await;}
                ticket.complete(Ok(()));provider.finish_cleanup_for_reconnect(&mut gateway,&ticket).unwrap();
                assert!(gateway.owner.is_none());
            }
            if let Some(mut work)=work {
                for (flag, receipt) in [
                    ("NBSR_STAGE4_SATURATION_FIXTURE", "STAGE4_BOUND_PASS pending=4 streams=8 credits=64"),
                    ("NBSR_STAGE4_TEMPORARY_OUTAGE_FIXTURE", "STAGE4_OUTAGE_PASS fresh=1 stale_rejected=1 blocked_read_deadline=exact"),
                ] {
                    if std::env::var(flag).as_deref()==Ok("1") {
                        work.expect(receipt);
                        println!("{receipt}");
                    }
                }
                work.expect(&format!("STAGE4_WORK_PASS sessions=2 application_wire={application_wire} authority_handoff=private_fixture_ipc owned=0"));
                work.finish().await;
                if pair_bounds {
                    println!("PAIR_BOUND_OWNER sessions=2 owned=0 case={}", std::env::var("NBSR_PAIR_CASE").unwrap());
                }
                println!("STAGE4_NATIVE_WORK_PASS sessions=2 native_registration=true application_wire={application_wire} authority_handoff=private_fixture_ipc owned=0");
            }
            drop(input);
            let mut line=String::new();output.read_line(&mut line).unwrap();
            assert_eq!(line.trim(),"STAGE4_CONNECTOR_PASS sessions=2 owner_count=0 socket_released=true");
            if let Some(child)=child.as_mut(){
            tokio::time::timeout(limit,async {loop {if let Some(status)=child.0.try_wait().unwrap(){assert!(status.success());break;}tokio::time::sleep(Duration::from_millis(10)).await;}}).await.unwrap();
            } else {supervised::finish();}
            endpoint.close(quinn::VarInt::from_u32(0),b"");tokio::time::timeout(limit,endpoint.wait_idle()).await.unwrap();drop(endpoint);
            tokio::time::timeout(limit,async {loop {
                match std::net::UdpSocket::bind(socket) {
                    Ok(probe)=>{drop(probe);break;},
                    Err(e) if e.kind()==std::io::ErrorKind::AddrInUse=>tokio::time::sleep(Duration::from_millis(10)).await,
                    Err(e)=>panic!("gateway socket release probe: {e}"),
                }
            }}).await.expect("gateway socket released");
            phase("CLEANED");
            if let Some(case)=relay {println!("STAGE5_FINISHED case={case} owned=0 socket_released=true");}
            else if p2d { println!("STAGE4_COMPOSED_P2D_PASS registration_wire=go-rust application_wire=rust-quinn fixture_sources=true sessions=2 delivered=2 denied_p2d=1 denied_unregistered_route=2 owned=0 socket_released=true"); }
            println!("STAGE4_CONTROL_PASS sessions=2 expired_registration_rejected=true fresh_native_authority=true fixture_sources=true real_tls_exporter=true owner_count=0 socket_released=true");
        });
    });
}

// IPC correlates a verified native owner with the separate Go ownership fixture.
// It is not exported authentication evidence or private-origin application traffic.
pub(crate) struct WorkFixture {
    child: wire::ChildGuard,
    input: Option<std::process::ChildStdin>,
    output: BufReader<std::process::ChildStdout>,
}
impl WorkFixture {
    pub(crate) fn start(path: String) -> Self {
        Self::start_named(path, "TestDevelopmentRegistrationNativeProcess")
    }
    pub(crate) fn start_revocation(path: String) -> Self {
        Self::start_named(path, "TestDevelopmentRegistrationRevocationProcess")
    }
    fn start_named(path: String, test: &str) -> Self {
        let mut child = wire::ChildGuard(
            Command::new(path)
                .args([
                    &format!("-test.run=^{test}$"),
                    "-test.count=1",
                    "-test.timeout=20s",
                ])
                .env("NBSR_STAGE4_WORK_FIXTURE", "1")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("work fixture worker"),
        );
        let input = child.0.stdin.take();
        let output = BufReader::new(child.0.stdout.take().unwrap());
        Self {
            child,
            input,
            output,
        }
    }
    pub(crate) fn send(&mut self, value: serde_json::Value) {
        let input = self.input.as_mut().unwrap();
        writeln!(input, "{value}").unwrap();
        input.flush().unwrap();
    }
    pub(crate) fn expect(&mut self, expected: &str) {
        let mut line = String::new();
        self.output.read_line(&mut line).unwrap();
        assert_eq!(line.trim(), expected, "work fixture receipt");
    }
    pub(crate) async fn finish(&mut self) {
        self.input.take();
        tokio::time::timeout(Duration::from_secs(8), async {
            loop {
                if let Some(status) = self.child.0.try_wait().unwrap() {
                    assert!(status.success());
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    }
}

#[path = "connector_supervised.rs"]
mod supervised;
