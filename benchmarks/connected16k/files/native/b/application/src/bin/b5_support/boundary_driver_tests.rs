use super::*;
fn config()->DriverConfig{DriverConfig{groups:1,streams:8,depth:1,payload:1024,numerator:16000,denominator:1,duration_ns:20_000_000_000,progress_ns:1_000_000_000,sample_capacity:1000}}
#[test]
fn ready_idle_entry_is_not_claimed_as_notification_resume(){
 let d=Driver::from_config(config()).unwrap();d.run.enable_diagnostics().unwrap();d.diagnostic.store(true,Ordering::Relaxed);d.run.enable_pairs().unwrap();d.run.ready(0).unwrap();
 let origin=d.run.status().origin_ns.unwrap();
 tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(d.idle_until_partition(origin,0)).unwrap();
 assert!(matches!(d.run.next(0).unwrap(),Action::Permit));
 let v:serde_json::Value=serde_json::from_str(&d.run.pairs().unwrap().json(&[0]).unwrap()).unwrap();
 let w=&v["rows"][0]["workers"][0];assert_eq!(w[1][1],2);assert!(v["rows"][0]["timer"].is_null());
 let resume=w[1][0].as_u64().unwrap();let entry=w[2][0].as_u64().unwrap();let acq=w[2][1].as_u64().unwrap();
 assert!(origin<=resume && resume<=entry && entry<=acq);
 let permit=w[4].as_array().unwrap();assert!(permit.windows(2).all(|a|a[0].as_u64()<=a[1].as_u64()));
}
#[test]
fn dense_output_respects_existing_512_window_contract(){
 let t=coordinator::boundary_pairs::Trace::new(2000,8).unwrap();let origin=9_000_000_000_000;t.set_origin(origin);
 let windows:Vec<_>=(0..128).map(|i|i*WINDOW).collect();
 for &b in &windows{let n=origin+b;t.timer(n,[n+1,n+2,n+5]);for p in 0..8{t.worker(n,p,n+3,1);t.status(n,p,n+4,n+5);t.wake_lock(n,p,n+6,n+7);t.permit_at(n+9,p,n+8,n+9,n+10);}}
 let text=t.json(&windows).unwrap();let v:serde_json::Value=serde_json::from_str(&text).unwrap();
 assert!(text.len()<=2*1024*1024);assert_eq!(v["selected_windows"],128);
 assert_eq!(v["rows"].as_array().unwrap().len() as u64,v["retained_windows"].as_u64().unwrap());
 assert_eq!(v["retained_windows"].as_u64().unwrap()+v["truncated_windows"].as_u64().unwrap(),128);
 assert_eq!(v["retained_windows"],128);assert_eq!(v["truncated_windows"],0);
}
#[test]
fn activation_is_explicit_and_rejects_wrong_envelope(){
 let d=Driver::from_config(config()).unwrap();assert!(d.run.pairs().is_none());
 let mut c=config();c.duration_ns=30_000_000_000;assert!(Driver::from_config(c).unwrap().run.enable_pairs().is_err());
 let mut c=config();c.streams=4;assert!(Driver::from_config(c).unwrap().run.enable_pairs().is_err());
}
