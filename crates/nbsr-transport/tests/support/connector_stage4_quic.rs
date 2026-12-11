//! Loopback application-wire fixture. Uses the original P2D decoder;
//! supplied application/channel authority is not a production admission proof.
use crate::wire;
use std::{sync::Arc, time::Duration};
#[path = "../../src/stream_credit.rs"]
#[allow(dead_code)]
mod credit;
pub struct Trial {
    endpoint: quinn::Endpoint,
    socket: std::net::SocketAddr,
    task: tokio::task::JoinHandle<()>,
}
impl Trial {
    pub fn start(p: &wire::Pki) -> Self {
        Self::bind(p, None)
    }

    pub fn bind(p: &wire::Pki, vm_case: Option<&str>) -> Self {
        let vm_case = vm_case.map(str::to_owned);
        let crypto = Arc::new(rustls::crypto::ring::default_provider());
        let mut roots = rustls::RootCertStore::empty();
        roots.add(p.ca.clone()).unwrap();
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            crypto.clone(),
        )
        .build()
        .unwrap();
        let mut tls = rustls::ServerConfig::builder_with_provider(crypto)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                vec![p.cert.clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(
                    rustls::pki_types::PrivatePkcs8KeyDer::from(p.key.clone()),
                ),
            )
            .unwrap();
        tls.alpn_protocols = vec![b"nbsr-quic-1".to_vec()];
        tls.max_early_data_size = 0;
        let mut config = quinn::ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap(),
        ));
        let mut transport = quinn::TransportConfig::default();
        transport.max_concurrent_bidi_streams(2u32.into());
        transport.max_concurrent_uni_streams(0u32.into());
        transport.max_idle_timeout(Some(Duration::from_secs(5).try_into().unwrap()));
        config.transport_config(Arc::new(transport));
        let bind = if vm_case.is_some() {
            "10.77.0.1:0"
        } else {
            "127.0.0.1:0"
        };
        let endpoint = quinn::Endpoint::server(config, bind.parse().unwrap()).unwrap();
        let socket = endpoint.local_addr().unwrap();
        let acceptor = endpoint.clone();
        let cert = p.client.clone();
        let task = tokio::spawn(async move {
            let conn = tokio::time::timeout(Duration::from_secs(8), async {
                acceptor.accept().await.unwrap().await.unwrap()
            })
            .await
            .unwrap();
            if vm_case.is_some() {
                assert_eq!(conn.remote_address().ip().to_string(), "10.77.0.2");
            }
            let peer = conn
                .peer_identity()
                .unwrap()
                .downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>()
                .unwrap();
            assert_eq!(peer[0], cert);
            // wirepeer reserves stream zero for Core control. Its independent
            // application authority is supplied by this explicitly named fixture.
            let (control_send, control_recv) = conn.accept_bi().await.unwrap();
            assert_eq!(u64::from(control_send.id()), 0);
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            assert_eq!(u64::from(send.id()), 4);
            let body = wire::read_frame(&mut recv).await.unwrap();
            assert!(body.len() < 64);
            let mut frame = vec![body.len() as u8];
            frame.extend(body);
            let context = credit::StreamCreditContext {
                session_id: [1; 16],
                authenticated_session_id: [1; 16],
                channel_id: {
                    let mut id = [0; 16];
                    id[0] = 41;
                    id
                },
                channel_generation: 1,
                quic_stream_id: 4,
            };
            let preface = credit::decode_stream_credit_preface(&frame, context).unwrap();
            assert_eq!(preface.credit_epoch, 1);
            assert_eq!(preface.credit_slot, 0);
            send.write_all(&[0]).await.unwrap();
            let payload = b"stage4-loopback-payload";
            let mut received = vec![0; payload.len()];
            recv.read_exact(&mut received).await.unwrap();
            if let Some(case) = vm_case {
                assert_eq!(&received, payload);
                send.write_all(&received[..1]).await.unwrap();
                if case == "disconnect" {
                    let mut ack = [0];
                    recv.read_exact(&mut ack).await.unwrap();
                    assert_eq!(ack, [1]);
                    conn.close(0x5344u32.into(), b"stage4-link-loss");
                } else if case == "r2-emergency" {
                    send.write_all(&received[1..]).await.unwrap();
                    send.finish().unwrap();
                }
                println!(
                    "PAIR_STREAM case={case} peer={} stream=4 credit_slot=0",
                    conn.remote_address()
                );
            } else if received == b"stage4-stalled-response" {
                // Leave the final byte and FIN outstanding until the client closes.
                send.write_all(&received[..received.len() - 1])
                    .await
                    .unwrap();
            } else {
                assert_eq!(&received, payload);
                send.write_all(&received).await.unwrap();
                send.finish().unwrap();
            }
            // No second stream is accepted in this one-request fixture. A denied local
            // attempt must never reach the peer; race the close against any extra stream.
            tokio::select! {
             _=conn.closed()=>{},
             extra=conn.accept_bi()=>{assert!(extra.is_err(),"unexpected application stream");}
            }
            drop(control_send);
            drop(control_recv);
        });
        Self {
            endpoint,
            socket,
            task,
        }
    }
    pub fn input(&self, p: &wire::Pki) -> serde_json::Value {
        serde_json::json!({"Endpoint":self.socket.to_string(),"CA":p.ca.as_ref(),"Cert":p.client.as_ref(),"Key":p.client_key})
    }
    pub async fn finish(self) {
        tokio::time::timeout(Duration::from_secs(8), self.task)
            .await
            .unwrap()
            .unwrap();
        self.endpoint.close(0u32.into(), b"");
        tokio::time::timeout(Duration::from_secs(8), self.endpoint.wait_idle())
            .await
            .unwrap();
        drop(self.endpoint);
        // Quinn releases its UDP driver asynchronously after the final handle drops.
        // Use the existing bounded loopback cleanup probe; never infer release.
        tokio::time::timeout(Duration::from_secs(8), async {
            loop {
                match std::net::UdpSocket::bind(self.socket) {
                    Ok(probe) => {
                        drop(probe);
                        break;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                        tokio::time::sleep(Duration::from_millis(10)).await
                    }
                    Err(e) => panic!("application socket probe: {e}"),
                }
            }
        })
        .await
        .expect("application socket released");
        println!(
            "STAGE4_QUIC_APPLICATION_PASS requests=1 payload_match=true socket_released=true fixture_authority=true"
        );
    }
}
