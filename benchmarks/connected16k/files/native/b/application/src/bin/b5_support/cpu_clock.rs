//! Optional same-runtime-thread CPU clock. Never drives pacing or accounting.
use std::sync::{OnceLock,atomic::{AtomicBool,AtomicI32,Ordering}};
use std::{marker::PhantomData,rc::Rc};
pub struct Clock{live:AtomicBool,id:AtomicI32,identity:OnceLock<[u64;3]>}
pub struct Lease<'a>{clock:&'a Clock,_thread:PhantomData<Rc<()>>}
impl Drop for Lease<'_>{fn drop(&mut self){self.clock.live.store(false,Ordering::Release);}}
impl Clock{
 pub fn new()->Self{Self{live:AtomicBool::new(false),id:AtomicI32::new(0),identity:OnceLock::new()}}
 pub fn live(&self)->bool{self.live.load(Ordering::Acquire)}
 pub fn calibration(&self,mut mono:impl FnMut()->u64)->Result<u64,&'static str>{
  let before=mono();for _ in 0..900{if self.sample(&mut mono)[3]!=0{return Err("CPU calibration unknown")}}
  mono().checked_sub(before).ok_or("CPU calibration clock regressed")
 }
 pub fn identity(&self)->Option<[u64;3]>{self.identity.get().copied()}
 #[cfg(target_os="linux")]
 pub fn bind(&self)->Result<Lease<'_>,&'static str>{
  // Called on the current-thread runtime itself, never from the timer/publisher.
  let tid=unsafe{libc::syscall(libc::SYS_gettid)} as u64;
  let stat=std::fs::read_to_string(format!("/proc/self/task/{tid}/stat")).map_err(|_|"runtime CPU identity")?;
  let start=stat.rsplit_once(')').ok_or("runtime CPU stat")?.1.split_whitespace().nth(19).ok_or("runtime CPU start")?.parse::<u64>().map_err(|_|"runtime CPU start")?;
  let mut id:libc::clockid_t=0;
  if unsafe{libc::pthread_getcpuclockid(libc::pthread_self(),&mut id)}!=0{return Err("runtime CPU clock binding")}
  read_cpu(id).map_err(|_|"runtime CPU clock unavailable")?;
  self.identity.set([std::process::id() as u64,tid,start]).map_err(|_|"runtime CPU clock already bound")?;
  self.id.store(id,Ordering::Relaxed);self.live.store(true,Ordering::Release);
  Ok(Lease{clock:self,_thread:PhantomData})
 }
 #[cfg(not(target_os="linux"))]
 pub fn bind(&self)->Result<Lease<'_>,&'static str>{Err("runtime CPU clock requires Linux")}
 pub fn sample(&self,mono:impl FnMut()->u64)->[u64;4]{self.sample_with(mono,read_cpu)}
 // [monotonic-before, runtime-CPU-ns, monotonic-after, status].
 // Status: 0 valid; 1 unbound/retired; 2 syscall error; 3 retired during read;
 // 4 invalid bracket. Nonzero status MUST NOT be interpreted as zero CPU use.
 fn sample_with(&self,mut mono:impl FnMut()->u64,mut read:impl FnMut(i32)->Result<u64,()>)->[u64;4]{
  if !self.live.load(Ordering::Acquire){return [0,0,0,1]}
  let id=self.id.load(Ordering::Relaxed);let before=mono();let cpu=read(id);let after=mono();
  let status=if !self.live.load(Ordering::Acquire){3}else if after<before{4}else if cpu.is_err(){2}else{0};
  [before,cpu.unwrap_or(0),after,status]
 }
}
#[cfg(target_os="linux")]
fn read_cpu(id:i32)->Result<u64,()>{
 let mut t:libc::timespec=unsafe{std::mem::zeroed()};
 if unsafe{libc::clock_gettime(id,&mut t)}!=0 || t.tv_sec<0 || !(0..1_000_000_000).contains(&t.tv_nsec){return Err(())}
 (t.tv_sec as u64).checked_mul(1_000_000_000).and_then(|n|n.checked_add(t.tv_nsec as u64)).ok_or(())
}
#[cfg(not(target_os="linux"))] fn read_cpu(_:i32)->Result<u64,()>{Err(())}
#[cfg(test)] mod tests {
use super::*;
#[test] fn same_registered_clock_is_bracketed(){let c=Clock::new();c.id.store(-123,Ordering::Relaxed);c.live.store(true,Ordering::Release);let mut t=10;assert_eq!(c.sample_with(||{t+=1;t},|id|{assert_eq!(id,-123);Ok(77)}),[11,77,12,0]);}
#[test] fn inactive_never_reads(){let c=Clock::new();assert_eq!(c.sample_with(||10,|_|panic!("inactive clock read"))[3],1);}
#[test] fn read_error_is_unknown(){let c=Clock::new();c.live.store(true,Ordering::Release);assert_eq!(c.sample_with(||10,|_|Err(()))[3],2);}
#[test] fn retirement_during_sample_is_unknown(){let c=Clock::new();c.live.store(true,Ordering::Release);assert_eq!(c.sample_with(||10,|_|{c.live.store(false,Ordering::Release);Ok(10)})[3],3);}
#[test] fn regressed_bracket_is_unknown(){let c=Clock::new();c.live.store(true,Ordering::Release);let mut t=10;assert_eq!(c.sample_with(||{t-=1;t},|_|Ok(10))[3],4);}
}
