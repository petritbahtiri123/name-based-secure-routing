use super::*;
#[test]
fn all_512_dense_boundaries_are_retained() {
 let t=Trace::new(2000,8).unwrap();let origin=u64::MAX-20_000_000_001;t.set_origin(origin);t.enable_cpu().unwrap();
 let selected:Vec<_>=(0..512).map(|i|i*WINDOW).collect();
 for &b in &selected {
  let n=origin+b;let cpu=t.cpu_cell(n).unwrap();cpu.timer.put([u64::MAX;4]);cpu.cost.store(u64::MAX,Ordering::Relaxed);for w in &cpu.workers {w.put([u64::MAX;4]);}t.timer(n,[n+1,n+2,n+5]);
  for p in 0..8 {t.worker(n,p,n+3,1);t.status(n,p,n+4,n+5);t.wake_lock(n,p,n+6,n+7);t.permit_at(n+9,p,n+8,n+9,n+10);}
 }
 let data=t.json(&selected).unwrap();assert!(data.contains("\"retained_windows\":512,\"truncated_windows\":0"));assert!(data.len()<2*1024*1024);
 println!("DENSE_512_BOUNDARY_BYTES={}",data.len());
}
