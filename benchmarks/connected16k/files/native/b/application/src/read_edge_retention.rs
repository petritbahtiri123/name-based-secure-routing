//! Bounded observations only. Times issued/read/window are coordinator-relative;
//! edge ticks are absolute in that SAME client monotonic clock (origin exported).
use crate::benchmark_read_observer::Edges;
pub const OUTPUT_CAP:usize=8*1024*1024;
const PAIRS:usize=768;
#[derive(Clone,Copy,Debug)]
pub struct Request {pub key:[u64;2],pub issued:u64,pub read:u64,pub edges:[Edges;3]}
#[derive(Clone,Copy,Debug)]
pub struct Control {pub start:u64,pub end:u64,pub request:Request}
#[derive(Clone,Copy,Debug)]
pub struct Pair {pub partition:usize,pub affected_start:u64,pub request:Request,pub control:Option<Control>}
pub struct Retention {
 last:[Option<Request>;8],clean:[Option<Control>;8],
 pub pairs:Vec<Pair>,pub overflow:u64,pub selected:u64,
}
impl Retention {
 pub fn new()->Self {Self{last:[None;8],clean:[None;8],pairs:Vec::with_capacity(PAIRS),overflow:0,selected:0}}
 pub fn select(&mut self) {self.selected=self.selected.checked_add(1).expect("edge selection overflow")}
 pub fn completed(&mut self,p:usize,r:Request,start:Option<u64>) {
  assert!(p<8 && r.issued<=r.read);
  if let Some(start)=start {
   if self.pairs.len()==PAIRS {self.overflow=self.overflow.saturating_add(1)}
   else {self.pairs.push(Pair{partition:p,affected_start:start,request:r,control:self.clean[p].filter(|c|c.end<=start)})}
  }
  self.last[p]=Some(r);
 }
 pub fn closed_window(&mut self,p:usize,start:u64,end:u64,omissions:u64,complete:bool) {
  assert!(p<8 && start<end);
  if omissions==0 && complete {
   if let Some(r)=self.last[p].filter(|r|start<=r.issued && r.read<end) {
    self.clean[p]=Some(Control{start,end,request:r});
   }
  }
 }
 pub fn json(&self,run:&str,origin:u64)->Result<String,&'static str> {
  use std::fmt::Write;
  if !super::valid_run(run) {return Err("invalid edge run")}
  let mut s=Bounded(String::new());
  write!(&mut s,"{{\"schema\":\"nbsr-read-edges-v1\",\"run\":\"{run}\",\"clock\":\"client-driver-monotonic-ns\",\"edge_ticks\":\"absolute\",\"request_times\":\"relative-to-origin\",\"affected_start_semantics\":\"first-expiry-interval-lower-bound\",\"origin\":{origin},\"selected\":{},\"retained\":{},\"overflow\":{},\"pairs\":[",self.selected,self.pairs.len(),self.overflow).map_err(|_|"edge cap")?;
  for (i,p) in self.pairs.iter().enumerate() {
   if i>0 {s.write_char(',').map_err(|_|"edge cap")?}
   write!(&mut s,"{{\"partition\":{},\"affected_start\":{},\"affected\":",p.partition,p.affected_start).map_err(|_|"edge cap")?;
   request(&mut s,p.request,origin)?;
   s.write_str(",\"control\":").map_err(|_|"edge cap")?;
   if let Some(c)=p.control {
    write!(&mut s,"{{\"start\":{},\"end\":{},\"request\":",c.start,c.end).map_err(|_|"edge cap")?;
    request(&mut s,c.request,origin)?;s.write_char('}').map_err(|_|"edge cap")?;
   } else {s.write_str("null").map_err(|_|"edge cap")?;}
   s.write_char('}').map_err(|_|"edge cap")?;
  }
  s.write_str("]}").map_err(|_|"edge cap")?;Ok(s.0)
 }
}
struct Bounded(String);
impl std::fmt::Write for Bounded {
 fn write_str(&mut self,s:&str)->std::fmt::Result {
  if s.len()>OUTPUT_CAP-self.0.len(){return Err(std::fmt::Error)}self.0.push_str(s);Ok(())
 }
}
fn request(s:&mut Bounded,r:Request,origin:u64)->Result<(),&'static str> {
 use std::fmt::Write;
 write!(s,"{{\"key\":[{},{}],\"issued\":{},\"read\":{},\"phases\":[",r.key[0],r.key[1],r.issued,r.read).map_err(|_|"edge cap")?;
 for (i,e) in r.edges.iter().enumerate() {
  if i>0 {s.write_char(',').map_err(|_|"edge cap")?}
  // Only covered records claim a shared clock ordering. Unknown records stay visible.
  if e.len>16 {return Err("invalid edge count")}
  let clock_ok=e.start.checked_sub(origin).is_some_and(|v|v>=r.issued)
      && e.end.checked_sub(origin).is_some_and(|v|v<=r.read) && e.start<=e.end
      && e.events[..e.len as usize].iter().all(|x|e.start<=x[2] && x[2]<=x[3] && x[3]<=e.end);
  let events=&e.events[..e.len as usize];
  let ready_count=events.iter().filter(|x|x[0]==2).count();
  let kinds_ok=events.iter().all(|x|(1..=3).contains(&x[0]) && x[1]>0);
  let polls:Vec<_>=events.iter().filter(|x|x[0]!=3).collect(); // export only, after measurement
  let polls_ok=polls.iter().enumerate().all(|(i,x)|x[1]==i as u64+1)
      && polls.windows(2).all(|x|x[0][3]<=x[1][2])
      && polls.last().is_some_and(|x|x[0]==2);
  let valid=e.covered==1 && e.overflow==0 && e.invalid==0 && clock_ok && ready_count==1 && kinds_ok && polls_ok;
  write!(s,"{{\"valid\":{valid},\"covered\":{},\"start\":{},\"end\":{},\"overflow\":{},\"invalid\":{},\"events\":[",e.covered,e.start,e.end,e.overflow,e.invalid).map_err(|_|"edge cap")?;
  for (j,x) in e.events[..e.len as usize].iter().enumerate() {
   if j>0 {s.write_char(',').map_err(|_|"edge cap")?}
   write!(s,"[{},{},{},{}]",x[0],x[1],x[2],x[3]).map_err(|_|"edge cap")?;
  }
  s.write_str("]}").map_err(|_|"edge cap")?;
 }
 s.write_str("]}").map_err(|_|"edge cap")?;Ok(())
}
#[cfg(test)] mod tests {
 use super::*;
 fn r(n:u64,t:u64)->Request{Request{key:[4,n],issued:t,read:t+1,edges:[Edges::default();3]}}
 #[test] fn control_is_closed_clean_same_partition_and_frozen(){
  let mut s=Retention::new();s.completed(0,r(1,1),None);s.closed_window(0,0,10,0,true);
  s.completed(0,r(2,11),None);s.closed_window(0,10,20,1,true);
  s.completed(0,r(3,21),Some(20));assert_eq!(s.pairs[0].control.unwrap().request.key,[4,1]);
  s.completed(1,r(4,21),Some(20));assert!(s.pairs[1].control.is_none());
 }
 #[test] fn capacity_preserves_prior_records(){
  let mut s=Retention::new();for n in 0..PAIRS as u64+1{s.completed(0,r(n,n*10),Some(n*10));}
  assert_eq!(s.pairs.len(),PAIRS);assert_eq!(s.overflow,1);assert_eq!(s.pairs[0].request.key,[4,0]);
 }
 #[test] fn boundary_crossing_and_incomplete_window_not_controls(){
  let mut s=Retention::new();s.completed(0,r(1,9),None);s.closed_window(0,0,10,0,true);
  s.closed_window(0,10,20,0,false);s.completed(0,r(2,21),Some(20));assert!(s.pairs[0].control.is_none());
 }
 #[test] fn maximum_width_export_and_memory_bounds(){
  let mut e=Edges::default();e.len=16;e.events=[[u64::MAX;4];16];e.start=u64::MAX;e.end=u64::MAX;e.overflow=u64::MAX;e.invalid=u64::MAX;
  let r=Request{key:[u64::MAX;2],issued:u64::MAX,read:u64::MAX,edges:[e;3]};
  let mut s=Retention::new();for _ in 0..PAIRS{s.pairs.push(Pair{partition:7,affected_start:u64::MAX,request:r,control:Some(Control{start:u64::MAX,end:u64::MAX,request:r})});}
  assert!(s.json(&"f".repeat(32),0).unwrap().len()<OUTPUT_CAP);
  assert!(std::mem::size_of::<Retention>()+PAIRS*std::mem::size_of::<Pair>()<3*1024*1024);
 }
 #[test] fn cap_fails_before_append(){use std::fmt::Write;let mut s=Bounded("x".repeat(OUTPUT_CAP));assert!(s.write_str("x").is_err());assert_eq!(s.0.len(),OUTPUT_CAP);}
 #[test] fn checked_clock_mapping_marks_unknown(){
  let mut s=Retention::new();let mut r=r(1,1);r.edges[0].covered=1;r.edges[0].start=1;r.edges[0].end=2;
  s.completed(0,r,Some(0));let j=s.json(&"f".repeat(32),100).unwrap();assert!(j.contains("\"valid\":false"));
 }
}

#[cfg(test)] mod retention768_bounds {
 use super::*;
 #[test] fn selection_accounting_at_observed_and_capacity_boundaries(){
  for count in [128usize,200,512,513,537,768,769] {
   let mut s=Retention::new();for n in 0..count {s.select();s.completed(0,Request{key:[4,n as u64],issued:0,read:1,edges:[Edges::default();3]},Some(0));}
   assert_eq!(s.selected,count as u64);assert_eq!(s.pairs.len(),count.min(PAIRS));assert_eq!(s.overflow,count.saturating_sub(PAIRS) as u64);
  }
 }
 #[test] fn maximum_export_heap_reservation(){
  let e=Edges{start:u64::MAX,end:u64::MAX,covered:u64::MAX,len:16,overflow:u64::MAX,invalid:u64::MAX,events:[[u64::MAX;4];16]};
  let r=Request{key:[u64::MAX;2],issued:u64::MAX,read:u64::MAX,edges:[e;3]};
  let mut s=Retention::new();s.selected=u64::MAX;s.overflow=u64::MAX;
  for _ in 0..PAIRS{s.pairs.push(Pair{partition:7,affected_start:u64::MAX,request:r,control:Some(Control{start:u64::MAX,end:u64::MAX,request:r})});}
  let json=s.json(&"f".repeat(32),u64::MAX).unwrap();
  let retention=std::mem::size_of::<Retention>()+s.pairs.capacity()*std::mem::size_of::<Pair>();
  // Export plus two retained serialized copies. Parsing is qualified separately.
  let reserved=retention+json.capacity()+2*OUTPUT_CAP+16*std::mem::size_of::<&[u64;4]>();
  assert!(json.len()<=OUTPUT_CAP);assert!(reserved<32*1024*1024);
  println!("RETENTION_BOUNDS={{\"json_bytes\":{},\"string_capacity\":{},\"edges_size\":{},\"pair_size\":{},\"retention_bytes\":{},\"serialized_reservation_bytes\":{}}}",json.len(),json.capacity(),std::mem::size_of::<Edges>(),std::mem::size_of::<Pair>(),retention,reserved);
 }
}

#[cfg(test)] mod retention768_regression {
 use super::*;
 #[test] fn observed_and_overflow_are_explicit(){
  let mut r=Retention::new();
  for n in 0..769 {r.select();r.completed(0,Request{key:[4,n],issued:0,read:1,edges:[Edges::default();3]},Some(0));}
  assert_eq!(r.selected,769);assert_eq!(r.pairs.len(),768);assert_eq!(r.overflow,1);
 }
 #[test] fn observed_selection_fits_without_loss(){
  let mut r=Retention::new();for n in 0..537 {r.select();r.completed(0,Request{key:[4,n],issued:0,read:1,edges:[Edges::default();3]},Some(0));}
  assert_eq!((r.selected,r.pairs.len(),r.overflow),(537,537,0));
 }
}
