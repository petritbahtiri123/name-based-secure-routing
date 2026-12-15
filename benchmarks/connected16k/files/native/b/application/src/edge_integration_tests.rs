// Prepared integration tests: compiler execution requires separate approval.
use super::*;
use std::sync::atomic::{AtomicU64,Ordering};
struct Parent;
impl Wake for Parent {fn wake(self:Arc<Self>) {}}
#[test]
fn actual_observer_records_synchronous_wake_and_ready() {
 let time=Arc::new(AtomicU64::new(100));let c=time.clone();
 let mut o=ReadObserver::new(Arc::new(move||c.fetch_add(1,Ordering::Relaxed)),0,10000,20000);
 o.enable_edges();let parent=Waker::from(Arc::new(Parent));
 let mut calls=0;
 {let f=poll_fn(|cx|{calls+=1;if calls==1{cx.waker().wake_by_ref();Poll::Pending}else{Poll::Ready(7)}});
 let mut observed=pin!(o.observe(1,f));let mut cx=Context::from_waker(&parent);
 assert!(observed.as_mut().poll(&mut cx).is_pending());
 assert_eq!(observed.as_mut().poll(&mut cx),Poll::Ready(7));}
 let e=o.take_edges().unwrap()[1];assert_eq!(e.covered,1);assert_eq!(e.len,3);
 assert_eq!(e.events[0][0],3);assert_eq!(e.events[1][0],1);assert_eq!(e.events[2][0],2);
 assert!(e.start<=e.events[1][2]);assert!(e.events[1][2]<=e.events[0][2]);
 assert!(e.events[0][3]<=e.events[1][3]);assert!(e.events[2][3]<=e.end);
 assert_eq!(o.take_edges().unwrap()[1].covered,0);
}
#[test]
fn disabled_observer_has_no_edge_allocation_or_extra_clock_reads() {
 let count=Arc::new(AtomicU64::new(0));let c=count.clone();
 let mut o=ReadObserver::new(Arc::new(move||{c.fetch_add(1,Ordering::Relaxed);1}),0,10,20);
 let parent=Waker::from(Arc::new(Parent));
 {let f=poll_fn(|cx|{cx.waker().wake_by_ref();Poll::Ready(9)});
 let mut f=pin!(o.observe(0,f));assert_eq!(f.as_mut().poll(&mut Context::from_waker(&parent)),Poll::Ready(9));}
 assert_eq!(count.load(Ordering::Relaxed),5); // start, poll entry, active wake, poll exit, end
 assert!(o.take_edges().is_none());assert!(o.slot.state.lock().unwrap().edges.is_none());
}
#[test]
fn actual_observer_exposes_post_ready_gap() {
 let calls=Arc::new(AtomicU64::new(0));let c=calls.clone();
 let mut o=ReadObserver::new(Arc::new(move||match c.fetch_add(1,Ordering::Relaxed){0=>100,1=>101,2=>102,_=>10000}),0,20000,40000);
 o.enable_edges();let parent=Waker::from(Arc::new(Parent));
 {let mut f=pin!(o.observe(0,std::future::ready(1)));assert!(f.as_mut().poll(&mut Context::from_waker(&parent)).is_ready());}
 let e=o.take_edges().unwrap()[0];assert_eq!(e.events[0],[2,1,101,102]);assert_eq!(e.end-e.events[0][3],9898);
}
#[test]
fn actual_observer_cancel_does_not_export_complete_edges() {
 let mut o=ReadObserver::new(Arc::new(||1),0,10,20);o.enable_edges();
 let parent=Waker::from(Arc::new(Parent));
 {let mut f=pin!(o.observe(0,std::future::pending::<()>()));assert!(f.as_mut().poll(&mut Context::from_waker(&parent)).is_pending());}
 assert_eq!(o.take_edges().unwrap()[0].covered,0);assert_eq!(o.phases[0].unknown,1);
}
