//! Partition-local time conservation. No scheduling or wire changes.
#[derive(Clone, Copy, Default)]
pub struct State { pub start:u64, last:u64, mode:u8, gap:u64, pending:u64, response:u64, active:u64, permits:u64, issues:u64, completions:u64, first:Option<u64>, bad:bool }
#[derive(Clone, Copy, Debug)]
pub struct Row { pub partition:usize, pub start:u64, pub end:u64, pub gap:u64, pub pending:u64, pub response:u64, pub inflight:u64, pub unknown:u64, pub permits:u64, pub issues:u64, pub completions:u64, pub first:Option<u64>, pub complete:bool }
impl State {
 fn advance(&mut self,t:u64) { if t<self.last {self.bad=true;return} let d=t-self.last;match self.mode {0=>self.gap+=d,1=>self.pending+=d,2=>self.active+=d,_=>self.bad=true};self.last=t; }
 pub fn event(&mut self,t:u64,next:u8) { self.advance(t);let valid=matches!((self.mode,next),(0,1)|(1,2)|(2,0));if !valid {self.bad=true} match next {1=>{self.permits+=1;if self.first.is_none(){self.first=Some(t)}},2=>self.issues+=1,0=>{self.completions+=1;self.response+=self.active;self.active=0},_=>self.bad=true};self.mode=next; }
 pub fn close(&mut self,p:usize,end:u64)->Row { self.advance(end);let width=end.saturating_sub(self.start);let complete=!self.bad && self.gap+self.pending+self.response+self.active==width;let row=Row{partition:p,start:self.start,end,gap:if complete{self.gap}else{0},pending:if complete{self.pending}else{0},response:if complete{self.response}else{0},inflight:if complete{self.active}else{0},unknown:if complete{0}else{width},permits:self.permits,issues:self.issues,completions:self.completions,first:self.first,complete};let mode=self.mode;*self=Self{start:end,last:end,mode,bad:self.bad,..Self::default()};row }
}
#[cfg(test)] mod tests {
 use super::*;
 fn sum(r:Row)->u64{r.gap+r.pending+r.response+r.inflight+r.unknown}
 #[test] fn response_dominated(){let mut s=State::default();s.event(0,1);s.event(1,2);s.event(99,0);let r=s.close(0,100);assert_eq!((r.gap,r.pending,r.response,sum(r)),(1,1,98,100));}
 #[test] fn issuance_gap_and_mixed(){let mut s=State::default();s.event(70,1);s.event(80,2);s.event(90,0);let r=s.close(0,100);assert_eq!((r.gap,r.pending,r.response,r.first,sum(r)),(80,10,10,Some(70),100));}
 #[test] fn crossing_inflight_clips_without_overlap(){let mut s=State::default();s.event(10,1);s.event(20,2);let a=s.close(0,100);assert_eq!(a.inflight,80);s.event(130,0);let b=s.close(0,200);assert_eq!((b.response,b.gap,sum(a)+sum(b)),(30,70,200));}
 #[test] fn missing_coverage_is_unknown(){let mut s=State::default();s.event(20,2);let r=s.close(0,100);assert!(!r.complete);assert_eq!((r.unknown,sum(r)),(100,100));}
 #[test] fn exact_boundary_and_idle(){let mut s=State::default();let a=s.close(0,100);s.event(100,1);s.event(100,2);let b=s.close(0,200);assert_eq!((a.gap,b.inflight,sum(a),sum(b)),(100,100,100,100));}
}
