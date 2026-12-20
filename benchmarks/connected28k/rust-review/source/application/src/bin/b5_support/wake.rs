// Source-only, fixed-size observations. Never participate in admission or pacing.
use std::sync::atomic::{AtomicU64, Ordering::{Acquire, Release, Relaxed}};

#[derive(Default)]
struct Tick {
    notified: AtomicU64,
    resumed: AtomicU64,
    max_delay: AtomicU64,
}

pub(super) struct Wake(Box<[Tick]>);

impl Wake {
    pub(super) fn new() -> Self {
        Self((0..2000).map(|_| Tick::default()).collect())
    }

    fn tick(&self, origin: u64, deadline: u64) -> Option<&Tick> {
        let delta = deadline.checked_sub(origin)?;
        if delta % super::WINDOW != 0 { return None; }
        self.0.get(usize::try_from((delta / super::WINDOW).checked_sub(1)?).ok()?)
    }

    pub(super) fn notify(&self, origin: u64, deadline: u64, now: u64) {
        if let Some(t) = self.tick(origin, deadline) {
            t.notified.store(now, Release);
        }
    }

    pub(super) fn resume(&self, origin: u64, deadline: u64, now: u64) {
        if let Some(t) = self.tick(origin, deadline) {
            let sent = t.notified.load(Acquire);
            if sent != 0 && now >= sent {
                t.max_delay.fetch_max(now - sent, Relaxed);
                t.resumed.fetch_add(1, Relaxed);
            }
        }
    }

    pub(super) fn summary(&self, origin: u64) -> Vec<[u64; 6]> {
        self.0.chunks(100).enumerate().map(|(sec, ticks)| {
            let mut row = [0; 6];
            for (i,t) in ticks.iter().enumerate() {
                let tick = (sec * 100 + i + 1) as u64;
                let sent = t.notified.load(Acquire);
                if sent == 0 { continue; }
                row[0] += 1;
                row[1] += t.resumed.load(Relaxed);
                let late = sent.saturating_sub(origin).saturating_sub(tick * super::WINDOW);
                if late > row[2] { row[2]=late; row[3]=tick; }
                let delay=t.max_delay.load(Relaxed);
                if delay > row[4] { row[4]=delay; row[5]=tick; }
            }
            row
        }).collect()
    }
}

#[test]
fn sphere_credit_setup_wake_matches_only_observed_boundaries() {
    let w=Wake::new();
    let o=100;
    let d=o+super::WINDOW;
    w.resume(o,d,d+9);
    w.notify(o,d+1,d+8);
    w.notify(o,d,d+7);
    w.resume(o,d,d+6);
    w.resume(o,d,d+10);
    w.resume(o,d,d+17);
    w.notify(o,o+2001*super::WINDOW,o+2001*super::WINDOW);
    let rows=w.summary(o);
    assert_eq!(rows.len(),20);
    assert_eq!(rows[0],[1,2,7,1,10,1]);
    assert!(rows[1..].iter().all(|r|*r==[0;6]));
}
