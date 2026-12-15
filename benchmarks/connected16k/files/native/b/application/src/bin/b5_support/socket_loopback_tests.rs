//! Isolated Quinn loopback fixture; retains timing and metadata only.
use std::{cell::RefCell,collections::HashMap,fmt,sync::{Arc,Mutex,atomic::{AtomicU64,AtomicBool,Ordering}},time::Instant};
use tracing::{Event,Metadata,Subscriber,field::{Field,Visit},span::{Attributes,Id,Record}};
use tracing_core::span::Current;
thread_local! { static STACK:RefCell<Vec<u64>>=const {RefCell::new(Vec::new())}; }
#[derive(Default)] struct Fields {token:Option<u64>,age:Option<u64>,id:Option<String>,offset:Option<u64>,len:Option<u64>}
impl Visit for Fields {
 fn record_u64(&mut self,f:&Field,v:u64) {match f.name(){"token"=>self.token=Some(v),"age_ns"=>self.age=Some(v),"offset"=>self.offset=Some(v),"len"=>self.len=Some(v),_=>()}}
 fn record_debug(&mut self,f:&Field,v:&dyn fmt::Debug) {if f.name()=="id" {self.id=Some(format!("{v:?}"));}}
}
#[derive(Clone)] struct Span {meta:&'static Metadata<'static>,rx:Option<(u64,u64)>,refs:u32}
#[derive(Debug)] struct Row {id:String,offset:u64,len:u64,rx:Option<(u64,u64)>,decode:u64}
struct Probe {epoch:Instant,next:AtomicU64,invalid:AtomicBool,spans:Mutex<HashMap<u64,Span>>,rows:Mutex<Vec<Row>>}
impl Probe {fn new()->Self{Self{epoch:Instant::now(),next:AtomicU64::new(1),invalid:AtomicBool::new(false),spans:Mutex::new(HashMap::new()),rows:Mutex::new(Vec::new())}} fn now(&self)->u64{u64::try_from(self.epoch.elapsed().as_nanos()).unwrap()}}
impl Subscriber for Probe {
 fn enabled(&self,m:&Metadata<'_>)->bool{if m.is_span(){m.name()=="nbsr_recv"||m.name()=="recv"}else{m.is_event()&&m.target().starts_with("quinn_proto::connection")&&["id","offset","len"].iter().all(|x|m.fields().field(x).is_some())}}
 fn new_span(&self,a:&Attributes<'_>)->Id{let observed=self.now();let mut f=Fields::default();a.record(&mut f);let rx=if a.metadata().name()=="nbsr_recv" {match (f.token,f.age.and_then(|v|observed.checked_sub(v))){(Some(t @ 1..),Some(v))=>Some((t,v)),_=>{self.invalid.store(true,Ordering::Relaxed);None}}}else{None};let id=self.next.fetch_add(1,Ordering::Relaxed);let mut spans=self.spans.lock().unwrap();if spans.len()>=128{self.invalid.store(true,Ordering::Relaxed);}spans.insert(id,Span{meta:a.metadata(),rx,refs:1});Id::from_u64(id)}
 fn record(&self,_:&Id,_:&Record<'_>){} fn record_follows_from(&self,_:&Id,_:&Id){}
 fn enter(&self,id:&Id){STACK.with(|s|s.borrow_mut().push(id.into_u64()));}
 fn exit(&self,id:&Id){STACK.with(|s|{if s.borrow_mut().pop()!=Some(id.into_u64()){self.invalid.store(true,Ordering::Relaxed);}});}
 fn current_span(&self)->Current{STACK.with(|s| match s.borrow().last(){Some(id)=>{let spans=self.spans.lock().unwrap();match spans.get(id){Some(v)=>Current::new(Id::from_u64(*id),v.meta),None=>Current::none()}},None=>Current::none()})}
 fn clone_span(&self,id:&Id)->Id{if let Some(s)=self.spans.lock().unwrap().get_mut(&id.into_u64()){s.refs+=1;}else{self.invalid.store(true,Ordering::Relaxed);}id.clone()}
 fn try_close(&self,id:Id)->bool{let mut spans=self.spans.lock().unwrap();if let Some(s)=spans.get_mut(&id.into_u64()){if s.refs>1{s.refs-=1;return false;}spans.remove(&id.into_u64());true}else{self.invalid.store(true,Ordering::Relaxed);true}}
 fn event(&self,event:&Event<'_>){let decode=self.now();let mut f=Fields::default();event.record(&mut f);let Some((id,offset,len))=f.id.zip(f.offset).zip(f.len).map(|((a,b),c)|(a,b,c)) else {self.invalid.store(true,Ordering::Relaxed);return};let spans=self.spans.lock().unwrap();let rx=STACK.with(|s|{let mut rx=None;for id in s.borrow().iter(){if let Some(v)=spans.get(id).and_then(|s|s.rx){if rx.is_some(){self.invalid.store(true,Ordering::Relaxed);}rx=Some(v);}}rx});let mut rows=self.rows.lock().unwrap();if rows.len()>=256{self.invalid.store(true,Ordering::Relaxed);return}rows.push(Row{id,offset,len,rx,decode});}
}
async fn exchange(){
 let cert=rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
 let der=rustls::pki_types::CertificateDer::from(cert.cert);let key=rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
 let server=quinn::Endpoint::server(quinn::ServerConfig::with_single_cert(vec![der.clone()],key.into()).unwrap(),"127.0.0.1:0".parse().unwrap()).unwrap();
 let mut roots=rustls::RootCertStore::empty();roots.add(der).unwrap();
 let mut client=quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();client.set_default_client_config(quinn::ClientConfig::with_root_certificates(Arc::new(roots)).unwrap());
 let address=server.local_addr().unwrap();let accept=server.clone();let (done_tx,done_rx)=tokio::sync::oneshot::channel::<()>();
 let task=tokio::spawn(async move{let conn=accept.accept().await.unwrap().await.unwrap();let (mut tx,mut rx)=conn.accept_bi().await.unwrap();let _=rx.read_to_end(16).await.unwrap();tx.write_all(&[1,2,3,4,5]).await.unwrap();tx.finish().unwrap();done_rx.await.unwrap();conn.close(0_u32.into(),b"done");});
 let conn=client.connect(address,"localhost").unwrap().await.unwrap();let (mut tx,mut rx)=conn.open_bi().await.unwrap();tx.write_all(&[1]).await.unwrap();tx.finish().unwrap();assert_eq!(rx.read_to_end(16).await.unwrap().len(),5);done_tx.send(()).unwrap();task.await.unwrap();conn.close(0_u32.into(),b"done");client.wait_idle().await;server.wait_idle().await;
}
#[test] fn real_quinn_loopback_propagates_receive_context_and_disabled_mode(){
 let capture=Arc::new(Probe::new());let rt=tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
 tracing::subscriber::with_default(Arc::clone(&capture),||{rt.block_on(async{
  quinn::nbsr_set_receive_trace(false);tokio::time::timeout(std::time::Duration::from_secs(10),exchange()).await.unwrap();
  let before=capture.rows.lock().unwrap().len();assert!(before>0);assert!(capture.rows.lock().unwrap().iter().all(|r|r.rx.is_none()));
  quinn::nbsr_set_receive_trace(true);tokio::time::timeout(std::time::Duration::from_secs(10),exchange()).await.unwrap();quinn::nbsr_set_receive_trace(false);
  let rows=capture.rows.lock().unwrap();let response:Vec<_>=rows[before..].iter().filter(|r|r.id=="client bidirectional stream 0"&&r.offset==0&&r.len==5).collect();assert!(!response.is_empty(),"no matching response fragment in actual Quinn trace");
  for row in response {let (token,upper)=row.rx.expect("missing matching datagram context");assert!(token>0&&upper<=row.decode);}
 });});assert!(!capture.invalid.load(Ordering::Relaxed));
}

// Isolate the server's tracing from the client capture while keeping real Quinn I/O.
#[derive(Debug)] struct SilentServerRuntime;
impl quinn::Runtime for SilentServerRuntime {
 fn new_timer(&self,t:std::time::Instant)->std::pin::Pin<Box<dyn quinn::AsyncTimer>> {quinn::Runtime::new_timer(&quinn::TokioRuntime,t)}
 fn spawn(&self,f:std::pin::Pin<Box<dyn std::future::Future<Output=()>+Send>>) {use tracing::instrument::WithSubscriber;tokio::spawn(f.with_subscriber(tracing_core::subscriber::NoSubscriber::default()));}
 fn wrap_udp_socket(&self,s:std::net::UdpSocket)->std::io::Result<Arc<dyn quinn::AsyncUdpSocket>> {quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime,s)}
 fn now(&self)->std::time::Instant {quinn::Runtime::now(&quinn::TokioRuntime)}
}
#[test] fn socket_real_quinn_with_actual_nbsr_capture() {
 use tracing::Instrument;
 let epoch=Instant::now();let capture=super::Capture::new(Arc::new(move || u64::try_from(epoch.elapsed().as_nanos()).unwrap()),32).unwrap();capture.enable_socket_diagnostic();
 let rt=tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
 tracing::subscriber::with_default(Arc::clone(&capture),||rt.block_on(async {tokio::time::timeout(std::time::Duration::from_secs(10),async {
  quinn::nbsr_set_receive_trace(true);
  let cert=rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();let der=rustls::pki_types::CertificateDer::from(cert.cert);let key=rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
  let config=quinn::ServerConfig::with_single_cert(vec![der.clone()],key.into()).unwrap();let sock=std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
  let server=quinn::Endpoint::new(Default::default(),Some(config),sock,Arc::new(SilentServerRuntime)).unwrap();
  let mut roots=rustls::RootCertStore::empty();roots.add(der).unwrap();let mut client=quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();client.set_default_client_config(quinn::ClientConfig::with_root_certificates(Arc::new(roots)).unwrap());
  let address=server.local_addr().unwrap();let accept=server.clone();let (done_tx,done_rx)=tokio::sync::oneshot::channel::<()>();
  let server_task=tokio::spawn(async move {let conn=accept.accept().await.unwrap().await.unwrap();for size in [1_usize,4] {let (mut tx,mut rx)=conn.accept_bi().await.unwrap();let _=rx.read_to_end(16).await.unwrap();tx.write_all(&[1,2,3,4][..size]).await.unwrap();tx.finish().unwrap();}done_rx.await.unwrap();conn.close(0_u32.into(),b"done");});
  let connecting=async {client.connect(address,"localhost").unwrap().await.unwrap()};let conn=connecting.instrument(capture.span()).await;
  let (mut control_tx,mut control_rx)=conn.open_bi().await.unwrap();control_tx.write_all(&[0]).await.unwrap();control_tx.finish().unwrap();assert_eq!(control_rx.read_to_end(16).await.unwrap().len(),1);capture.confirm(1);
  let (mut tx,mut rx)=conn.open_bi().await.unwrap();tx.write_all(&[0]).await.unwrap();tx.finish().unwrap();assert_eq!(rx.read_to_end(16).await.unwrap().len(),4);done_tx.send(()).unwrap();server_task.await.unwrap();
  conn.close(0_u32.into(),b"done");client.wait_idle().await;server.wait_idle().await;quinn::nbsr_set_receive_trace(false);
  let state=capture.state.lock().unwrap();assert!(!capture.invalid.load(Ordering::Relaxed),"client subscriber rejected real capture");assert!(!state.rows.is_empty(),"no client frame rows");
 assert!(state.rows.iter().any(|r|r.stream==4&&r.offset==0&&r.len>=4&&r.receive.is_some_and(|(token,upper,age)|token>0&&upper.checked_add(age).is_some_and(|v|v<=r.ns))),"no exact client response/receive association");
 }).await.expect("bounded real Quinn/NBSR capture timeout");}));
}
