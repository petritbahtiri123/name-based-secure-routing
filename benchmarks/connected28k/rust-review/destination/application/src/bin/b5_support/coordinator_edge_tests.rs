use super::*;
use std::sync::atomic::{AtomicU64,Ordering};
use std::future::Future;
use std::task::{Wake,Waker,Context};
use nbsr_transport::benchmark_read_observer::{ReadObserver,Phase as ReadPhase,Edges};
struct Fake(AtomicU64);
impl Clock for Fake {fn now_ns(&self)->u64{self.0.load(Ordering::Relaxed)}}
struct Parent;
impl Wake for Parent {fn wake(self:Arc<Self>) {}}
fn observe(c:Arc<Fake>,origin:u64,on:bool)->([ReadPhase;3],Option<[Edges;3]>) {
 let mut o=ReadObserver::new(Arc::new(move||c.now_ns()),origin,10_000_000,20_000_000_000);
 if on{o.enable_edges()}
 let w=Waker::from(Arc::new(Parent));
 for p in 0..3 {
  let mut f=std::pin::pin!(o.observe(p,std::future::ready(())));
  assert!(f.as_mut().poll(&mut Context::from_waker(&w)).is_ready());
 }
 (o.take(),o.take_edges())
}
fn campaign(on:bool)->(String,Option<String>) {
 let c=Arc::new(Fake(AtomicU64::new(1000)));
 let r=PacedRun::new(Config{groups:1,streams_per_group:8,max_outstanding:1,
  rate_numerator:16000,rate_denominator:1,window_ns:10_000_000,duration_ns:20_000_000_000,
  sample_stride:1,sample_capacity:64},c.clone()).unwrap();
 r.enable_diagnostics().unwrap();r.enable_correlation().unwrap();if on{r.enable_edges().unwrap()}
 r.ready(0).unwrap();let origin=r.status().origin_ns.unwrap();
 for seq in 0..20 {
  c.0.store(origin+seq*100,Ordering::Relaxed);assert_eq!(r.next(0).unwrap(),Action::Permit);
  r.issued_key(0,Some(nbsr_transport::benchmark_correlation::Key{stream:4,sequence:seq})).unwrap();
  c.0.store(origin+seq*100+1,Ordering::Relaxed);
  let (p,e)=observe(c.clone(),origin,on);let now=c.now_ns();
  r.completed_read_edges(0,1,Some((now,now)),Some((p,0)),e).unwrap();
 }
 c.0.store(origin+10_000_000,Ordering::Relaxed);assert_eq!(r.next(0).unwrap(),Action::Permit);
 r.issued_key(0,Some(nbsr_transport::benchmark_correlation::Key{stream:4,sequence:20})).unwrap();
 c.0.store(origin+20_000_001,Ordering::Relaxed);
 let (p,e)=observe(c.clone(),origin,on);let now=c.now_ns();
 r.completed_read_edges(0,10_000_001,Some((now,now)),Some((p,0)),e).unwrap();
 (r.correlation_json(&"a".repeat(32)).unwrap(),on.then(||r.edges_json(&"a".repeat(32)).unwrap()))
}
#[test]
fn actual_observer_coordinator_export_key_clock_control_and_disabled_equivalence() {
 let (baseline,none)=campaign(false);let (enabled,sidecar)=campaign(true);
 assert!(none.is_none());assert_eq!(baseline,enabled);
 let j:serde_json::Value=serde_json::from_str(&sidecar.unwrap()).unwrap();
 assert_eq!(j["pairs"].as_array().unwrap().len(),1);
 assert_eq!(j["pairs"][0]["affected"]["key"],serde_json::json!([4,20]));
 assert_eq!(j["pairs"][0]["control"]["request"]["key"],serde_json::json!([4,19]));
 assert_eq!(j["pairs"][0]["affected"]["phases"][0]["valid"],true);
 assert_eq!(j["pairs"][0]["control"]["request"]["phases"][0]["valid"],true);
 assert_eq!(j["overflow"],0);
}
