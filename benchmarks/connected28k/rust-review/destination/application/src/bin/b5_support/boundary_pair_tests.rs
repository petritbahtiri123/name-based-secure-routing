use super::*;
#[test]
fn worker_can_record_before_timer_without_losing_pair() {
 let t=Trace::new(2,1).unwrap();t.set_origin(100);
 t.worker(10_000_100,0,10_000_130,1);
 t.permit(10_000_160,0,10_000_140,10_000_150);
 t.timer(10_000_100,[10_000_110,10_000_120,10_000_145]);
 let s=t.json(&[10_000_000]).unwrap();
 assert!(s.contains("[10000110,10000120,10000145]"));
 assert!(s.contains("[10000130,1]"));
 assert!(s.contains("[10000140,10000150,10000160,10000160]"));
}
#[test]
fn missing_and_partial_records_are_not_zero_latency() {
 let t=Trace::new(2,1).unwrap();t.set_origin(0);
 t.worker(10_000_000,0,10_000_030,1);
 let s=t.json(&[10_000_000]).unwrap();assert!(s.contains("\"timer\":null"));
 assert!(s.contains("\"timer_complete\":0"));
}
#[test]
fn skipped_boundary_does_not_take_latest_timer() {
 let t=Trace::new(3,1).unwrap();t.set_origin(0);
 t.timer(20_000_000,[20_000_010,20_000_020,20_000_030]);
 let s=t.json(&[10_000_000]).unwrap();assert!(s.contains("\"timer\":null"));
}
#[test]
fn first_permit_and_first_worker_are_preserved() {
 let t=Trace::new(2,1).unwrap();t.set_origin(0);
 t.worker(10_000_000,0,10_000_010,2);t.worker(10_000_000,0,10_000_020,1);
 t.permit(10_000_050,0,10_000_030,10_000_040);t.permit(10_000_100,0,10_000_090,10_000_095);
 let s=t.json(&[10_000_000]).unwrap();assert!(s.contains("[10000010,2]"));assert!(s.contains("[10000030,10000040,10000050,10000050]"));
}
#[test]
fn out_of_range_and_duplicate_timer_are_visible() {
 let t=Trace::new(2,1).unwrap();t.set_origin(0);
 t.timer(10_000_000,[10_000_010,10_000_020,10_000_030]);
 t.timer(10_000_000,[10_000_011,10_000_021,10_000_031]);
 t.worker(30_000_000,0,30_000_010,1);
 let s=t.json(&[]).unwrap();assert!(s.contains("\"overflow\":1"));assert!(s.contains("\"duplicate_timer\":1"));
}
#[test]
fn bounds_and_output_cap() {
 assert!(Trace::new(2001,8).is_err());assert!(Trace::new(2000,9).is_err());
 let t=Trace::new(2000,8).unwrap();t.set_origin(0);
 assert!(t.json(&vec![0;513]).is_err());
 assert!(t.json(&(0..512).map(|i|i*10_000_000).collect::<Vec<_>>()).unwrap().len()<2*1024*1024);
 assert!(std::mem::size_of::<Cell>()*2001<4*1024*1024);
}

#[test]
fn dense_selected_rows_fit_expanded_bounded_export(){
 let t=Trace::new(2000,8).unwrap();t.set_origin(9_000_000_000_000);
 let selected:Vec<_>=(0..512).map(|i|i*WINDOW).collect();
 for &b in &selected{let n=9_000_000_000_000+b;t.timer(n,[n+1,n+2,n+5]);for p in 0..8{t.worker(n,p,n+3,1);t.status(n,p,n+4,n+5);t.wake_lock(n,p,n+6,n+7);t.permit_at(n+9,p,n+8,n+9,n+10);}}
 let s=t.json(&selected).unwrap();assert!(s.len()<=2*1024*1024);assert!(s.contains("\"retained_windows\":512,\"truncated_windows\":0"));assert!(s.ends_with('}'));
}
#[test]
fn early_entry_crossing_status_lock_is_retained_distinctly(){
 let t=Trace::new(2,1).unwrap();t.set_origin(0);t.worker(WINDOW,0,WINDOW-1,3);t.status(WINDOW,0,WINDOW-1,WINDOW+30);
 let s=t.json(&[WINDOW]).unwrap();assert!(s.contains("[9999999,3]"));assert!(s.contains("[9999999,10000030]"));
}

#[test] fn disabled_cpu_allocates_no_records_or_samples(){let t=Trace::new(2,1).unwrap();t.set_origin(0);assert!(t.cpu.get().is_none());t.worker_observed(10_000_000,0,10_000_001,1,||panic!("disabled sample"));assert!(!t.json(&[10_000_000]).unwrap().contains("runtime_cpu"));}
#[test] fn cpu_unknown_and_first_resume_are_explicit(){let t=Trace::new(2,1).unwrap();t.set_origin(0);t.enable_cpu().unwrap();t.worker_observed(10_000_000,0,10_000_001,2,||10);t.worker_observed(10_000_000,0,10_000_002,1,||panic!("duplicate sample"));t.timer_cpu(10_000_000,||10);let s=t.json(&[10_000_000]).unwrap();assert!(s.contains("[0,0,0,5]"));assert!(s.contains("[0,0,0,1]"));assert!(s.contains("\"runtime_cpu_identity\":null"));}

#[test] fn cpu_overhead_gates_fail_closed(){let t=Trace::new(2,1).unwrap();t.set_origin(0);t.enable_cpu().unwrap();assert!(t.cpu_preflight().is_err());t.runtime_calibration.store(15_000_001,Ordering::Release);t.timer_calibration.store(15_000_001,Ordering::Release);assert!(t.cpu_preflight().is_ok());t.timer_calibration.store(15_000_002,Ordering::Release);assert!(t.cpu_preflight().is_err());let c=t.cpu_cell(10_000_000).unwrap();assert!(Trace::charge(c,0,500_000).is_ok());assert!(Trace::charge(c,0,1).is_err());}
