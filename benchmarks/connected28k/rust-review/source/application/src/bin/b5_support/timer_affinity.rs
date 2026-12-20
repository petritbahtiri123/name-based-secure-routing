pub fn parse(s:Option<&str>)->Result<Option<usize>, &'static str>{match s{None=>Ok(None),Some("0")=>Ok(Some(0)),Some("1")=>Ok(Some(1)),_=>Err("timer cpu must be 0 or 1")}}

#[cfg(target_os="linux")]
fn pin(cpu:usize)->Result<u32,&'static str>{
 if cpu>1{return Err("timer CPU range")}
 unsafe{
  let mut set:libc::cpu_set_t=std::mem::zeroed();libc::CPU_ZERO(&mut set);libc::CPU_SET(cpu,&mut set);
  if libc::sched_setaffinity(0,std::mem::size_of_val(&set),&set)!=0{return Err("timer affinity set failed")}
  let mut actual:libc::cpu_set_t=std::mem::zeroed();
  if libc::sched_getaffinity(0,std::mem::size_of_val(&actual),&mut actual)!=0 || libc::CPU_COUNT(&actual)!=1 || !libc::CPU_ISSET(cpu,&actual){return Err("timer affinity readback failed")}
  Ok(libc::syscall(libc::SYS_gettid) as u32)
 }
}
#[cfg(not(target_os="linux"))]
pub fn apply(_:usize)->Result<u32,&'static str>{Err("timer affinity requires Linux")}

#[cfg(target_os="linux")]
pub fn verify(cpu:usize,tid:u32)->Result<(),&'static str>{
 if cpu>1 || tid==0{return Err("timer not configured")}
 let mut found=false;
 for entry in std::fs::read_dir("/proc/self/task").map_err(|_|"thread inventory")?{
  let p=entry.map_err(|_|"thread entry")?.path();
  let id=p.file_name().and_then(|s|s.to_str()).and_then(|s|s.parse::<u32>().ok()).ok_or("thread id")?;
  let status=std::fs::read_to_string(p.join("status")).map_err(|_|"thread status")?;
  let expected=if id==tid{found=true;cpu}else{0};
  let mask=status.lines().find_map(|l|l.strip_prefix("Cpus_allowed_list:")).ok_or("thread mask absent")?.trim();
  if mask!=expected.to_string(){return Err("thread affinity mismatch")}
 }
 if !found{return Err("timer missing")}
 let start=|p:&str|->Result<u64,&'static str>{let s=std::fs::read_to_string(p).map_err(|_|"thread stat")?;s.rsplit_once(')').ok_or("stat format")?.1.split_whitespace().nth(19).ok_or("start field")?.parse().map_err(|_|"start ticks")};
 let monotonic_ns=monotonic_ns()?;
 let pid=std::process::id();let process_start=start("/proc/self/stat")?;let timer_start=start(&format!("/proc/self/task/{tid}/stat"))?;
 println!("{{\"event\":\"diagnostic\",\"schema\":\"nbsr-timer-affinity-ready-v1\",\"monotonic_ns\":{monotonic_ns},\"pid\":{pid},\"start_ticks\":{process_start},\"timer_tid\":{tid},\"timer_start_ticks\":{timer_start},\"timer_cpu\":{cpu},\"other_cpu\":0}}");
 Ok(())
}
#[cfg(not(target_os="linux"))]
pub fn verify(_:usize,_:u32)->Result<(),&'static str>{Err("timer affinity requires Linux")}

#[cfg(target_os="linux")]
fn monotonic_ns()->Result<u64,&'static str>{unsafe{let mut t:libc::timespec=std::mem::zeroed();if libc::clock_gettime(libc::CLOCK_MONOTONIC,&mut t)!=0{return Err("monotonic clock")};Ok(t.tv_sec as u64*1_000_000_000+t.tv_nsec as u64)}}
#[cfg(target_os="linux")]
pub fn started()->Result<(),&'static str>{let ns=monotonic_ns()?;println!("{{\"event\":\"diagnostic\",\"schema\":\"nbsr-affinity-measurement-started-v1\",\"monotonic_ns\":{ns}}}");Ok(())}
#[cfg(not(target_os="linux"))]
pub fn started()->Result<(),&'static str>{Err("timer affinity requires Linux")}

// Two bounded acknowledgements: controller verifies identity while CPU0, then
// verifies the exact applied mask before releasing this timer into pacing.
#[cfg(target_os="linux")]
pub fn apply(cpu:usize)->Result<u32,&'static str>{
 if cpu>1{return Err("timer CPU range")}
 startup(cpu,emit_identity,ack,pin)
}
#[cfg(target_os="linux")]
fn ack(expected:u8)->Result<(),&'static str>{
 unsafe {
  let mut p=libc::pollfd{fd:0,events:libc::POLLIN,revents:0};
  if libc::poll(&mut p,1,2000)!=1 || p.revents & libc::POLLIN == 0 {return Err("timer handshake timeout/closed")}
  let mut byte=0u8;
  if libc::read(0,(&mut byte as *mut u8).cast(),1)!=1 || byte!=expected {return Err("timer handshake invalid acknowledgement")}
 }
 Ok(())
}
#[cfg(target_os="linux")]
fn emit_identity(schema:&str,cpu:usize)->Result<(),&'static str>{
 use std::io::Write;
 let start=|p:&str|->Result<u64,&'static str>{let s=std::fs::read_to_string(p).map_err(|_|"thread stat")?;s.rsplit_once(')').ok_or("stat format")?.1.split_whitespace().nth(19).ok_or("start field")?.parse().map_err(|_|"start ticks")};
 let pid=std::process::id();let tid=unsafe{libc::syscall(libc::SYS_gettid) as u32};
 let process_start=start("/proc/self/stat")?;let timer_start=start(&format!("/proc/self/task/{tid}/stat"))?;
 let ns=monotonic_ns()?;
 println!("{{\"event\":\"diagnostic\",\"schema\":\"{schema}\",\"monotonic_ns\":{ns},\"pid\":{pid},\"start_ticks\":{process_start},\"timer_tid\":{tid},\"timer_start_ticks\":{timer_start},\"timer_cpu\":{cpu},\"other_cpu\":0}}");
 std::io::stdout().flush().map_err(|_|"timer receipt flush")?;
 Ok(())
}
#[cfg(target_os="linux")]
pub fn finished(cpu:usize)->Result<(),&'static str>{emit_identity("nbsr-timer-finished-v1",cpu)}
#[cfg(not(target_os="linux"))]
pub fn finished(_:usize)->Result<(),&'static str>{Err("timer affinity requires Linux")}

fn startup(cpu:usize,mut emit:impl FnMut(&str,usize)->Result<(),&'static str>,mut wait:impl FnMut(u8)->Result<(),&'static str>,mut pin:impl FnMut(usize)->Result<u32,&'static str>)->Result<u32,&'static str>{
 emit("nbsr-timer-identity-v1",cpu)?;
 wait(b'A')?;
 let tid=pin(cpu)?;
 emit("nbsr-timer-applied-v1",cpu)?;
 wait(b'R')?;
 Ok(tid)
}
#[cfg(test)]
mod handshake_tests {
 use super::*;
 use std::cell::RefCell;
 #[test]
 fn verified_order_and_fail_closed(){
  for denied in [None,Some(b'A'),Some(b'R')]{
   let events=RefCell::new(Vec::new());
   let result=startup(1,|s,c|{assert_eq!(c,1);events.borrow_mut().push(s.to_owned());Ok(())},|b|{events.borrow_mut().push((b as char).to_string());if denied==Some(b){Err("denied")}else{Ok(())}},|c|{assert_eq!(c,1);events.borrow_mut().push("pin".into());Ok(42)});
   let expected=match denied{Some(b'A')=>vec!["nbsr-timer-identity-v1","A"],Some(b'R')=>vec!["nbsr-timer-identity-v1","A","pin","nbsr-timer-applied-v1","R"],_=>vec!["nbsr-timer-identity-v1","A","pin","nbsr-timer-applied-v1","R"]};
   assert_eq!(*events.borrow(),expected);
   assert_eq!(result.is_ok(),denied.is_none());
  }
 }
 #[test]
 fn failed_pin_never_releases(){
  let events=RefCell::new(Vec::new());
  assert!(startup(1,|s,_|{events.borrow_mut().push(s.to_owned());Ok(())},|b|{events.borrow_mut().push((b as char).to_string());Ok(())},|_|Err("pin failed")).is_err());
  assert_eq!(*events.borrow(),vec!["nbsr-timer-identity-v1","A"]);
 }
}
