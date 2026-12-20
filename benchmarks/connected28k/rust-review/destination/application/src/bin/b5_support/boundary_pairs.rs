//! Opt-in bounded observations. Never used for pacing decisions.
use std::fmt::Write;
#[path="cpu_clock.rs"] pub(crate) mod cpu_clock;
use std::sync::{OnceLock, atomic::{AtomicU8, AtomicU64, Ordering}};
pub(crate) const WINDOW: u64 = 10_000_000;
struct Record<const N: usize> { state: AtomicU8, values: [AtomicU64; N] }
impl<const N: usize> Record<N> {
 fn new() -> Self { Self { state: AtomicU8::new(0), values: std::array::from_fn(|_|AtomicU64::new(0)) } }
 fn put(&self, values: [u64;N]) -> bool {
  if self.state.compare_exchange(0,1,Ordering::Relaxed,Ordering::Relaxed).is_err(){return false}
  for (slot,value) in self.values.iter().zip(values) {slot.store(value,Ordering::Relaxed)}
  self.state.store(2,Ordering::Release);true
 }
 fn get(&self) -> Option<[u64;N]> {
  (self.state.load(Ordering::Acquire)==2).then(||std::array::from_fn(|i|self.values[i].load(Ordering::Relaxed)))
 }
 fn json(&self) -> String { match self.get(){Some(v)=>format!("[{}]",v.iter().map(u64::to_string).collect::<Vec<_>>().join(",")),None=>"null".into()} }
}
struct Worker { resume:Record<2>, status:Record<2>, wake:Record<2>, permit:Record<4> }
impl Worker {fn new()->Self{Self{resume:Record::new(),status:Record::new(),wake:Record::new(),permit:Record::new()}}}
struct Cell { timer:Record<3>, workers:[Worker;8] }
impl Cell {fn new()->Self{Self{timer:Record::new(),workers:std::array::from_fn(|_|Worker::new())}}}
struct CpuCell {cost:AtomicU64,timer:Record<4>,workers:[Record<4>;8]}
pub(crate) struct Trace {
 pub(crate) cpu_clock:cpu_clock::Clock, cpu:OnceLock<Box<[CpuCell]>>,runtime_calibration:AtomicU64,timer_calibration:AtomicU64,
 origin:OnceLock<u64>, cells:Box<[Cell]>, partitions:usize,
 overflow:AtomicU64, duplicate_timer:AtomicU64,
}
impl Trace {
 pub(crate) fn new(windows:usize,partitions:usize)->Result<Self,&'static str>{
  if !(1..=2000).contains(&windows)||!(1..=8).contains(&partitions){return Err("boundary trace bounds")}
  // Construct/touch every record before readiness, with checked allocation.
  let mut cells=Vec::new();cells.try_reserve_exact(windows+1).map_err(|_|"boundary trace allocation")?;
  for _ in 0..=windows{cells.push(Cell::new())}
  Ok(Self{cpu_clock:cpu_clock::Clock::new(),cpu:OnceLock::new(),runtime_calibration:AtomicU64::new(0),timer_calibration:AtomicU64::new(0),origin:OnceLock::new(),cells:cells.into_boxed_slice(),partitions,overflow:AtomicU64::new(0),duplicate_timer:AtomicU64::new(0)})
 }
 pub(crate) fn enable_cpu(&self)->Result<(),&'static str>{
  let mut cells=Vec::new();cells.try_reserve_exact(self.cells.len()).map_err(|_|"CPU record allocation")?;
  for _ in 0..self.cells.len(){cells.push(CpuCell{cost:AtomicU64::new(0),timer:Record::new(),workers:std::array::from_fn(|_|Record::new())})}
  self.cpu.set(cells.into_boxed_slice()).map_err(|_|"CPU records already enabled")
 }
 pub(crate) fn cpu_enabled(&self)->bool{self.cpu.get().is_some()}
 fn cpu_cell(&self,b:u64)->Option<&CpuCell>{let elapsed=b.checked_sub(*self.origin.get()?)?;if elapsed%WINDOW!=0{return None}self.cpu.get()?.get(usize::try_from(elapsed/WINDOW).ok()?)}
 pub(crate) fn calibrate_runtime(&self,mono:impl FnMut()->u64)->Result<(),&'static str>{self.runtime_calibration.store(self.cpu_clock.calibration(mono)?.checked_add(1).ok_or("calibration overflow")?,Ordering::Release);Ok(())}
 pub(crate) fn calibrate_timer(&self,mono:impl FnMut()->u64)->Result<(),&'static str>{if self.cpu_enabled()&&self.cpu_clock.live()&&self.timer_calibration.load(Ordering::Acquire)==0{self.timer_calibration.store(self.cpu_clock.calibration(mono)?.checked_add(1).ok_or("calibration overflow")?,Ordering::Release);}Ok(())}
 pub(crate) fn cpu_preflight(&self)->Result<(),&'static str>{let a=self.runtime_calibration.load(Ordering::Acquire);let b=self.timer_calibration.load(Ordering::Acquire);if self.cpu_enabled()&&(a==0||b==0||a.saturating_add(b)>30_000_002){return Err("CPU sampler 3 percent calibration gate")}Ok(())}
 fn charge(c:&CpuCell,before:u64,after:u64)->Result<(),&'static str>{let cost=after.checked_sub(before).ok_or("CPU sample cost clock")?;let prior=c.cost.fetch_add(cost,Ordering::Relaxed);if prior.saturating_add(cost)>500_000{return Err("CPU sampler 5 percent window wall-time budget")}Ok(())}
 pub(crate) fn timer_cpu(&self,b:u64,mut mono:impl FnMut()->u64)->Result<(),&'static str>{if let Some(c)=self.cpu_cell(b){let before=mono();c.timer.put(self.cpu_clock.sample(&mut mono));Self::charge(c,before,mono())?;}Ok(())}
 pub(crate) fn worker_observed(&self,b:u64,p:usize,now:u64,kind:u64,mut mono:impl FnMut()->u64)->Result<(),&'static str>{
  if let Some(w)=self.worker_cell(b,p){if w.resume.put([now,kind]){if let Some(c)=self.cpu_cell(b){let before=mono();
   c.workers[p].put(if kind==1{self.cpu_clock.sample(&mut mono)}else{[0,0,0,5]});Self::charge(c,before,mono())?;
  }}}Ok(())
 }
 pub(crate) fn set_origin(&self,origin:u64){if self.origin.set(origin).is_err(){self.overflow.fetch_add(1,Ordering::Relaxed);}}
 fn cell(&self,boundary:u64)->Option<&Cell>{
  let slot=self.origin.get().and_then(|o|boundary.checked_sub(*o)).filter(|v|v%WINDOW==0).and_then(|v|usize::try_from(v/WINDOW).ok()).and_then(|i|self.cells.get(i));
  if slot.is_none(){self.overflow.fetch_add(1,Ordering::Relaxed);}slot
 }
 fn worker_cell(&self,b:u64,p:usize)->Option<&Worker>{
  if p>=self.partitions{self.overflow.fetch_add(1,Ordering::Relaxed);return None}self.cell(b).map(|c|&c.workers[p])
 }
 pub(crate) fn timer(&self,b:u64,v:[u64;3]){if let Some(c)=self.cell(b){if !c.timer.put(v){self.duplicate_timer.fetch_add(1,Ordering::Relaxed);}}}
 pub(crate) fn worker(&self,b:u64,p:usize,now:u64,kind:u64){if let Some(w)=self.worker_cell(b,p){w.resume.put([now,kind]);}}
 pub(crate) fn status(&self,b:u64,p:usize,entry:u64,acquired:u64){if let Some(w)=self.worker_cell(b,p){w.status.put([entry,acquired]);}}
 pub(crate) fn wake_lock(&self,b:u64,p:usize,entry:u64,acquired:u64){if let Some(w)=self.worker_cell(b,p){w.wake.put([entry,acquired]);}}
 pub(crate) fn permit(&self,now:u64,p:usize,entry:u64,acquired:u64){self.permit_at(now,p,entry,acquired,now)}
 pub(crate) fn permit_at(&self,now:u64,p:usize,entry:u64,acquired:u64,actual:u64){
  if let Some(origin)=self.origin.get(){if let Some(elapsed)=now.checked_sub(*origin){let b=origin+elapsed/WINDOW*WINDOW;if let Some(w)=self.worker_cell(b,p){w.permit.put([entry,acquired,now,actual]);}return}}
  self.overflow.fetch_add(1,Ordering::Relaxed);
 }
 /// Call after timer/worker joins. Selection contains elapsed window STARTS,
 /// never expiry timestamps; incomplete observations are serialized as null.
 pub(crate) fn json(&self,selected:&[u64])->Result<String,&'static str>{
  if selected.len()>512{return Err("boundary trace selection cap")}
  let origin=*self.origin.get().ok_or("boundary trace not started")?;
  let timers=self.cells.iter().filter(|c|c.timer.get().is_some()).count();
  let permits=self.cells.iter().take(self.cells.len()-1).flat_map(|c|c.workers[..self.partitions].iter()).filter(|w|w.permit.get().is_some()).count();
  let resumes=self.cells.iter().flat_map(|c|c.workers[..self.partitions].iter()).filter(|w|w.resume.get().is_some()).count();
  let partial=self.cells.iter().map(|c|usize::from(c.timer.state.load(Ordering::Acquire)==1)+c.workers[..self.partitions].iter().map(|w|[&w.resume,&w.status,&w.wake].iter().filter(|r|r.state.load(Ordering::Acquire)==1).count()+usize::from(w.permit.state.load(Ordering::Acquire)==1)).sum::<usize>()).sum::<usize>();
  let mut out=format!("{{\"schema\":\"nbsr-boundary-pairs-v1\",\"origin_ns\":{origin},\"windows\":{},\"partitions\":{},\"timer_complete\":{timers},\"permit_complete\":{permits},\"resume_complete\":{resumes},\"partial_records\":{partial},\"overflow\":{},\"duplicate_timer\":{},\"rows\":[",self.cells.len()-1,self.partitions,self.overflow.load(Ordering::Relaxed),self.duplicate_timer.load(Ordering::Relaxed));
  // Identity is fixed once for the whole runtime lifetime. Exported after joins.
  if self.cpu_enabled(){
   let identity=self.cpu_clock.identity().map(|v|format!("[{},{},{}]",v[0],v[1],v[2])).unwrap_or("null".into());
   let partial_cpu=self.cpu.get().unwrap().iter().map(|c|usize::from(c.timer.state.load(Ordering::Acquire)==1)+c.workers[..self.partitions].iter().filter(|w|w.state.load(Ordering::Acquire)==1).count()).sum::<usize>();
   let pos=out.rfind("\"rows\":[").ok_or("CPU metadata anchor")?;
   out.insert_str(pos,&format!("\"runtime_cpu_identity\":{identity},\"runtime_cpu_schema\":1,\"runtime_cpu_partial\":{partial_cpu},\"cpu_runtime_calibration_wall_ns_plus_one\":{},\"cpu_timer_calibration_wall_ns_plus_one\":{},",self.runtime_calibration.load(Ordering::Acquire),self.timer_calibration.load(Ordering::Acquire)));
  }
  let mut retained=0;
  for &b in selected {
   if b%WINDOW!=0 || b/WINDOW >= (self.cells.len()-1) as u64{return Err("invalid selected boundary")}
   let c=&self.cells[(b/WINDOW)as usize];let mut row=String::new();
   write!(row,"{{\"boundary_ns\":{b},\"target_ns\":{},\"timer\":{},\"workers\":[",origin+b,c.timer.json()).unwrap();
   for (p,w) in c.workers[..self.partitions].iter().enumerate(){if p>0{row.push(',')}write!(row,"[{p},{},{},{},{}]",w.resume.json(),w.status.json(),w.wake.json(),w.permit.json()).unwrap();}
   row.push(']');
   if let Some(c)=self.cpu_cell(origin+b){
    write!(row,",\"cpu_sampling_wall_ns\":{},\"timer_cpu\":{},\"worker_cpu\":[",c.cost.load(Ordering::Relaxed),c.timer.json()).unwrap();
    for (p,w) in c.workers[..self.partitions].iter().enumerate(){if p>0{row.push(',')}write!(row,"[{p},{}]",w.json()).unwrap();}row.push(']');
   }
   row.push('}');
   if out.len()+row.len()+128>2*1024*1024{break}
   if retained>0{out.push(',')}out.push_str(&row);retained+=1;
  }
  write!(out,"],\"selected_windows\":{},\"retained_windows\":{},\"truncated_windows\":{}}}",selected.len(),retained,selected.len()-retained).unwrap();Ok(out)
 }
}
#[cfg(test)]
#[path="boundary_pair_tests.rs"] mod tests;

#[cfg(test)]
#[path="predecessor_boundary_tests.rs"] mod predecessor_boundary_tests;
