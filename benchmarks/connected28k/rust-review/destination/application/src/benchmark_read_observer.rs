//! Opt-in read-future observations; no transport or pacing decisions.
use std::sync::Arc;
pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;
pub fn remaining(now: u64, origin: u64, window: u64, duration: u64) -> u64 {
    assert!(window > 0 && now >= origin);
    let elapsed = now - origin;
    if elapsed >= duration {
        0
    } else {
        (window - elapsed % window).min(duration - elapsed)
    }
}
#[derive(Clone, Copy, Debug, Default)]
pub struct Edges {
 pub start:u64,pub end:u64,pub covered:u64,pub len:u64,pub overflow:u64,pub invalid:u64,
 pub events:[[u64;4];16],
}
impl Edges {
 fn push(&mut self,k:u64,n:u64,a:u64,b:u64) {
  if b<a {self.invalid=self.invalid.saturating_add(1)}
  if self.len==16 {self.overflow=self.overflow.saturating_add(1);return}
  self.events[self.len as usize]=[k,n,a,b];self.len+=1;
 }
}
#[cfg(test)] mod edge_tests {use super::*;include!("edge_tests.rs");}
#[cfg(test)] #[path="edge_integration_tests.rs"] mod edge_integration_tests;

#[derive(Clone, Copy, Debug, Default)]
pub struct Phase {
    pub covered: u64,
    pub unknown: u64,
    pub pending: u64,
    pub ready: u64,
    pub wakes: u64,
    pub coalesced: u64,
    pub wake_polls: u64,
    pub wake_delay_ns: u64,
    pub poll_ns: u64,
    pub elapsed_ns: u64,
    pub budget_min_ns: u64,
    pub crossed: u64,
}
use std::{
    future::{Future, poll_fn},
    pin::pin,
    sync::Mutex,
    task::{Context, Poll, Wake, Waker},
};
#[derive(Default)]
struct State {
    edges: Option<Box<Edges>>,
    active: bool,
    parent: Option<Waker>,
    pending: Option<u64>,
    stats: Phase,
}
struct Slot {
    edges_enabled: bool,
    clock: Clock,
    state: Mutex<State>,
}
impl Wake for Slot {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        let wake_entry = self.edges_enabled.then(|| (self.clock)());
        let parent = {
            let mut s = self.state.lock().unwrap();
            if s.active {
                let now = (self.clock)();
                s.stats.wakes = s.stats.wakes.checked_add(1).unwrap();
                let ordinal=s.stats.wakes;
                if let Some(e)=&mut s.edges {e.push(3,ordinal,wake_entry.unwrap(),now)}
                if s.pending.is_some() {
                    s.stats.coalesced = s.stats.coalesced.checked_add(1).unwrap();
                } else {
                    s.pending = Some(now);
                }
            }
            s.parent.clone()
        };
        if let Some(w) = parent {
            w.wake();
        }
    }
}
struct Active<'a> {
    slot: &'a Slot,
    phase: &'a mut Phase,
    finished: bool,
}
impl Drop for Active<'_> {
    fn drop(&mut self) {
        self.slot.state.lock().unwrap().active = false;
        if !self.finished {
            *self.phase = Phase {
                unknown: 1,
                ..Phase::default()
            };
        }
    }
}
pub struct ReadObserver {
    edge_phases: Option<Box<[Edges;3]>>,
    pub residual_ns: u64,
    slot: Arc<Slot>,
    origin: u64,
    window: u64,
    duration: u64,
    pub phases: [Phase; 3],
}
impl ReadObserver {
    pub fn new(clock: Clock, origin: u64, window: u64, duration: u64) -> Self {
        assert!(window > 0);
        Self {
            edge_phases: None,
            residual_ns: 0,
            slot: Arc::new(Slot {
                edges_enabled: false,
                clock,
                state: Mutex::new(State::default()),
            }),
            origin,
            window,
            duration,
            phases: [Phase::default(); 3],
        }
    }
    pub fn enable_edges(&mut self) {
        assert!(self.edge_phases.is_none());
        let slot=Arc::get_mut(&mut self.slot).expect("edges before observer use");
        slot.edges_enabled=true;
        slot.state.get_mut().unwrap().edges=Some(Box::new(Edges::default()));
        self.edge_phases=Some(Box::new([Edges::default();3]));
    }
    pub fn take_edges(&mut self)->Option<[Edges;3]> {
        self.edge_phases.as_mut().map(|e|std::mem::take(e.as_mut()))
    }
    pub fn now(&self) -> u64 {
        (self.slot.clock)()
    }
    pub fn take(&mut self) -> [Phase; 3] {
        std::mem::take(&mut self.phases)
    }
    pub async fn observe<F: Future>(&mut self, phase: usize, f: F) -> F::Output {
        if let Some(e)=&mut self.edge_phases {e[phase]=Edges::default();}
        // No Weak references are exposed. An old retained waker prevents reuse.
        if Arc::strong_count(&self.slot) != 1 {
            self.phases[phase].unknown += 1;
            return f.await;
        }
        let start = (self.slot.clock)();
        let budget = remaining(start, self.origin, self.window, self.duration);
        {
            let mut s = self.slot.state.lock().unwrap();
            assert!(!s.active);
            let edges=s.edges.take().map(|mut e|{*e=Edges::default();e});
            *s = State {
                edges,
                active: true,
                ..State::default()
            };
        }
        let mut active = Active {
            slot: &self.slot,
            phase: &mut self.phases[phase],
            finished: false,
        };
        let w = Waker::from(self.slot.clone());
        let mut f = pin!(f);
        let result = poll_fn(|cx| {
            let entry = {
                let mut s = self.slot.state.lock().unwrap();
                s.parent = Some(cx.waker().clone());
                let entry = (self.slot.clock)();
                if let Some(wake) = s.pending.take() {
                    s.stats.wake_polls += 1;
                    s.stats.wake_delay_ns = s
                        .stats
                        .wake_delay_ns
                        .max(entry.checked_sub(wake).expect("observer clock regressed"));
                }
                entry
            };
            let value = f.as_mut().poll(&mut Context::from_waker(&w));
            let end = (self.slot.clock)();
            {
                let mut s = self.slot.state.lock().unwrap();
                s.stats.poll_ns = s
                    .stats
                    .poll_ns
                    .max(end.checked_sub(entry).expect("observer clock regressed"));
                let ordinal=s.stats.pending+s.stats.ready+1;
                if let Some(e)=&mut s.edges {e.push(if value.is_ready(){2}else{1},ordinal,entry,end)}
                match value {
                    Poll::Ready(_) => {
                        s.stats.ready += 1;
                        s.active = false;
                    }
                    Poll::Pending => s.stats.pending += 1,
                }
            }
            value
        })
        .await;
        active.finished = true;
        drop(active);
        let end = (self.slot.clock)();
        let state=self.slot.state.lock().unwrap();
        let mut d = state.stats;
        if let (Some(target),Some(e))=(&mut self.edge_phases,&state.edges) {
            let mut e=**e;e.start=start;e.end=end;e.covered=1;target[phase]=e;
        }
        drop(state);
        d.covered = 1;
        d.elapsed_ns = end.checked_sub(start).expect("observer clock regressed");
        d.budget_min_ns = budget;
        d.crossed = u64::from(budget > 0 && d.elapsed_ns >= budget);
        self.phases[phase] = d;
        result
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        future::{Future, ready},
        pin::{Pin, pin},
        sync::{
            Mutex,
            atomic::{AtomicU64, Ordering},
        },
        task::{Context, Poll, Wake, Waker},
    };
    struct Parent(AtomicU64);
    impl Wake for Parent {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }
    struct Controlled {
        saved: Arc<Mutex<Option<Waker>>>,
        ready: Arc<AtomicU64>,
    }
    impl Future for Controlled {
        type Output = u64;
        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<u64> {
            *self.saved.lock().unwrap() = Some(cx.waker().clone());
            if self.ready.load(Ordering::Relaxed) > 0 {
                Poll::Ready(7)
            } else {
                Poll::Pending
            }
        }
    }
    fn fixture() -> (Arc<AtomicU64>, ReadObserver, Waker, Arc<Parent>) {
        let t = Arc::new(AtomicU64::new(1));
        let c = t.clone();
        let o = ReadObserver::new(Arc::new(move || c.load(Ordering::Relaxed)), 0, 10, 25);
        let p = Arc::new(Parent(AtomicU64::new(0)));
        (t, o, Waker::from(p.clone()), p)
    }
    #[test]
    fn immediate_ready_has_coverage_without_pending() {
        let (_, mut o, w, _) = fixture();
        {
            let mut f = pin!(o.observe(0, ready(7)));
            assert_eq!(
                f.as_mut().poll(&mut Context::from_waker(&w)),
                Poll::Ready(7)
            );
        }
        assert_eq!(o.phases[0].covered, 1);
        assert_eq!(o.phases[0].ready, 1);
        assert_eq!(o.phases[0].pending, 0);
        assert_eq!(o.phases[0].budget_min_ns, 9);
    }
    #[test]
    fn coalesced_wakes_measure_earliest_without_suppressing_forwarding() {
        let (t, mut o, w, p) = fixture();
        let saved = Arc::new(Mutex::new(None));
        let done = Arc::new(AtomicU64::new(0));
        {
            let mut f = pin!(o.observe(
                1,
                Controlled {
                    saved: saved.clone(),
                    ready: done.clone()
                }
            ));
            let mut cx = Context::from_waker(&w);
            assert!(f.as_mut().poll(&mut cx).is_pending());
            t.store(4, Ordering::Relaxed);
            saved.lock().unwrap().as_ref().unwrap().wake_by_ref();
            t.store(5, Ordering::Relaxed);
            saved.lock().unwrap().as_ref().unwrap().wake_by_ref();
            t.store(12, Ordering::Relaxed);
            done.store(1, Ordering::Relaxed);
            assert_eq!(f.as_mut().poll(&mut cx), Poll::Ready(7));
        }
        assert_eq!(p.0.load(Ordering::Relaxed), 2);
        let d = o.phases[1];
        assert_eq!(d.wakes, 2);
        assert_eq!(d.coalesced, 1);
        assert_eq!(d.wake_delay_ns, 8);
        assert_eq!(d.pending, 1);
        assert_eq!(d.crossed, 1);
    }
    #[test]
    fn retained_waker_and_cancel_are_not_relabelled() {
        let (_, mut o, w, p) = fixture();
        let saved = Arc::new(Mutex::new(None));
        {
            let mut f = pin!(o.observe(
                0,
                Controlled {
                    saved: saved.clone(),
                    ready: Arc::new(AtomicU64::new(0))
                }
            ));
            assert!(f.as_mut().poll(&mut Context::from_waker(&w)).is_pending());
        }
        saved.lock().unwrap().as_ref().unwrap().wake_by_ref();
        assert_eq!(p.0.load(Ordering::Relaxed), 1);
        assert_eq!(o.phases[0].unknown, 1);
        {
            let mut f = pin!(o.observe(1, ready(9)));
            assert_eq!(
                f.as_mut().poll(&mut Context::from_waker(&w)),
                Poll::Ready(9)
            );
        }
        assert_eq!(o.phases[1].unknown, 1);
        assert_eq!(o.phases[1].covered, 0);
        *saved.lock().unwrap() = None;
        {
            let mut f = pin!(o.observe(2, ready(10)));
            assert!(f.as_mut().poll(&mut Context::from_waker(&w)).is_ready());
        }
        assert_eq!(o.phases[2].covered, 1);
    }

    #[test]
    fn wake_during_poll_is_consumed_only_by_next_poll() {
        let (t, mut o, w, parent) = fixture();
        let mut calls = 0;
        {
            let c = t.clone();
            let future = poll_fn(move |cx| {
                calls += 1;
                if calls == 1 {
                    c.store(3, Ordering::Relaxed);
                    cx.waker().wake_by_ref();
                    c.store(4, Ordering::Relaxed);
                    Poll::Pending
                } else {
                    Poll::Ready(9)
                }
            });
            let mut observed = pin!(o.observe(0, future));
            let mut cx = Context::from_waker(&w);
            assert!(observed.as_mut().poll(&mut cx).is_pending());
            t.store(8, Ordering::Relaxed);
            assert_eq!(observed.as_mut().poll(&mut cx), Poll::Ready(9));
        }
        assert_eq!(parent.0.load(Ordering::Relaxed), 1);
        assert_eq!(o.phases[0].wake_delay_ns, 5);
        assert_eq!(o.phases[0].poll_ns, 3);
    }
    #[test]
    fn post_ready_wake_is_forwarded_without_changing_observation() {
        let (_, mut o, w, parent) = fixture();
        let saved = Arc::new(Mutex::new(None));
        {
            let mut f = pin!(o.observe(
                2,
                Controlled {
                    saved: saved.clone(),
                    ready: Arc::new(AtomicU64::new(1))
                }
            ));
            assert!(f.as_mut().poll(&mut Context::from_waker(&w)).is_ready());
        }
        saved.lock().unwrap().as_ref().unwrap().wake_by_ref();
        assert_eq!(parent.0.load(Ordering::Relaxed), 1);
        assert_eq!(o.slot.state.lock().unwrap().stats.wakes, 0);
    }
    #[test]
    fn disabled_phase_delegates_without_observer_storage_or_clock() {
        let w = Waker::from(Arc::new(Parent(AtomicU64::new(0))));
        let mut none = None;
        let mut f = pin!(phase(&mut none, 0, ready(11)));
        assert_eq!(
            f.as_mut().poll(&mut Context::from_waker(&w)),
            Poll::Ready(11)
        );
        assert!(std::mem::size_of::<ReadObserver>() + std::mem::size_of::<Slot>() < 2048);
    }
    #[test]
    fn budget_boundaries_and_partial_final_window() {
        for (now, want) in [
            (0, 10),
            (9, 1),
            (10, 10),
            (20, 5),
            (24, 1),
            (25, 0),
            (26, 0),
        ] {
            assert_eq!(remaining(now, 0, 10, 25), want);
        }
    }
}

pub async fn phase<F: Future>(
    observer: &mut Option<&mut ReadObserver>,
    index: usize,
    f: F,
) -> F::Output {
    if let Some(o) = observer {
        o.observe(index, f).await
    } else {
        f.await
    }
}
impl Phase {
    pub fn merge(&mut self, other: Self) {
        if other.covered > 0 {
            self.budget_min_ns = if self.covered == 0 {
                other.budget_min_ns
            } else {
                self.budget_min_ns.min(other.budget_min_ns)
            };
        }
        self.covered = self.covered.checked_add(other.covered).unwrap();
        self.unknown = self.unknown.checked_add(other.unknown).unwrap();
        self.pending = self.pending.checked_add(other.pending).unwrap();
        self.ready = self.ready.checked_add(other.ready).unwrap();
        self.wakes = self.wakes.checked_add(other.wakes).unwrap();
        self.coalesced = self.coalesced.checked_add(other.coalesced).unwrap();
        self.wake_polls = self.wake_polls.checked_add(other.wake_polls).unwrap();
        self.crossed = self.crossed.checked_add(other.crossed).unwrap();
        self.wake_delay_ns = self.wake_delay_ns.max(other.wake_delay_ns);
        self.poll_ns = self.poll_ns.max(other.poll_ns);
        self.elapsed_ns = self.elapsed_ns.max(other.elapsed_ns);
    }
    pub fn values(&self) -> [u64; 12] {
        [
            self.covered,
            self.unknown,
            self.pending,
            self.ready,
            self.wakes,
            self.coalesced,
            self.wake_polls,
            self.wake_delay_ns,
            self.poll_ns,
            self.elapsed_ns,
            self.budget_min_ns,
            self.crossed,
        ]
    }
}
