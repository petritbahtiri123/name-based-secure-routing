//! Tested pacing/accounting primitives. Live integration is a separate gate.
use std::sync::Mutex;

type Error = &'static str;

#[derive(Clone, Copy, Debug)]
pub(crate) struct PacingCounts {
    pub(crate) offered: u64,
    pub(crate) reserved: u64,
    pub(crate) missed: u64,
    pub(crate) unreserved_current: u64,
    pub(crate) max_reservation_lateness_ns: u64,
}

pub(crate) struct PacingWindow {
    numerator: u64,
    denominator_ns: u128,
    partitions: u64,
    partition: u64,
    window_ns: u64,
    duration_ns: u64,
    last_elapsed: u64,
    current_window: Option<u64>,
    invalid: bool,
    counts: PacingCounts,
    pub(crate) gaps: Vec<[u64; 3]>,
}

impl PacingWindow {
    pub(crate) fn new(
        numerator: u64,
        denominator: u64,
        partitions: usize,
        partition: usize,
        window_ns: u64,
        duration_ns: u64,
    ) -> Result<Self, Error> {
        if numerator == 0
            || denominator == 0
            || !(1..=256).contains(&partitions)
            || partition >= partitions
            || window_ns == 0
            || duration_ns == 0
        {
            return Err("invalid pacing configuration");
        }
        let value = Self {
            numerator,
            denominator_ns: u128::from(denominator)
                .checked_mul(1_000_000_000)
                .ok_or("rate overflow")?,
            partitions: partitions as u64,
            partition: partition as u64,
            window_ns,
            duration_ns,
            last_elapsed: 0,
            current_window: None,
            invalid: false,
            gaps: Vec::with_capacity(16),
            counts: PacingCounts {
                offered: 0,
                reserved: 0,
                missed: 0,
                unreserved_current: 0,
                max_reservation_lateness_ns: 0,
            },
        };
        // Require the complete aggregate budget, not just one partition, to fit u64.
        value.aggregate(duration_ns)?;
        Ok(value)
    }

    fn aggregate(&self, elapsed: u64) -> Result<u64, Error> {
        let product = u128::from(self.numerator)
            .checked_mul(u128::from(elapsed))
            .ok_or("rate overflow")?;
        u64::try_from(product / self.denominator_ns).map_err(|_| "budget overflow")
    }

    fn cumulative(&self, elapsed: u64) -> Result<u64, Error> {
        let aggregate = u128::from(self.aggregate(elapsed)?);
        let balanced = aggregate
            .checked_add(u128::from(self.partitions - 1 - self.partition))
            .ok_or("partition overflow")?
            / u128::from(self.partitions);
        u64::try_from(balanced).map_err(|_| "partition overflow")
    }

    fn advance_checked(&mut self, elapsed: u64) -> Result<PacingCounts, Error> {
        if self.invalid || elapsed < self.last_elapsed {
            return Err("invalid pacing clock");
        }
        if elapsed >= self.duration_ns {
            let offered = self.cumulative(self.duration_ns)?;
            self.counts.offered = offered;
            self.counts.missed = offered
                .checked_sub(self.counts.reserved)
                .ok_or("reservation overflow")?;
            self.counts.unreserved_current = 0;
            self.last_elapsed = elapsed;
            return Ok(self.counts);
        }
        let window = elapsed / self.window_ns;
        if self.current_window != Some(window) {
            let start = window
                .checked_mul(self.window_ns)
                .ok_or("window overflow")?;
            let end = u64::try_from(
                (u128::from(start) + u128::from(self.window_ns)).min(u128::from(self.duration_ns)),
            )
            .map_err(|_| "window overflow")?;
            let before = self.cumulative(start)?;
            let offered = self.cumulative(end)?;
            self.counts.missed = before
                .checked_sub(self.counts.reserved)
                .ok_or("reservation overflow")?;
            self.counts.offered = offered;
            self.counts.unreserved_current =
                offered.checked_sub(before).ok_or("budget regression")?;
            self.current_window = Some(window);
        }
        self.last_elapsed = elapsed;
        Ok(self.counts)
    }

    pub(crate) fn advance(&mut self, elapsed: u64) -> Result<PacingCounts, Error> {
        let previous = self.counts.missed;
        let last = self.last_elapsed;
        let result = self.advance_checked(elapsed);
        if let Ok(counts) = result {
            if counts.missed > previous && self.gaps.len() < 16 {
                self.gaps.push([last, elapsed, counts.missed - previous]);
            }
        }
        if result.is_err() {
            self.invalid = true;
        }
        result
    }

    // Read-only diagnostic view: reuse the exact allocation arithmetic, never
    // advance pacing state. End-of-duration closes a possibly partial window.
    pub(crate) fn closed_budget(&self, elapsed: u64) -> Result<(u64, u64, Option<u64>), Error> {
        let boundary = if elapsed >= self.duration_ns {
            self.duration_ns
        } else {
            elapsed / self.window_ns * self.window_ns
        };
        let next = (boundary < self.duration_ns).then(|| {
            boundary
                .saturating_add(self.window_ns)
                .min(self.duration_ns)
        });
        Ok((boundary, self.cumulative(boundary)?, next))
    }

    pub(crate) fn reserve(&mut self, elapsed: u64) -> Result<bool, Error> {
        // next() already advanced at this exact instant under the same lock.
        // A fresh timestamp, a first call at zero, or any invalidation must
        // still take the full checked transition. No budget survives expiry.
        if self.invalid || self.current_window.is_none() || elapsed != self.last_elapsed {
            self.advance(elapsed)?;
        }
        if self.counts.unreserved_current == 0 {
            return Ok(false);
        }
        let Some(reserved) = self.counts.reserved.checked_add(1) else {
            self.invalid = true;
            return Err("reservation overflow");
        };
        self.counts.reserved = reserved;
        self.counts.unreserved_current -= 1;
        self.counts.max_reservation_lateness_ns = self
            .counts
            .max_reservation_lateness_ns
            .max(elapsed % self.window_ns);
        Ok(true)
    }
}

pub(crate) fn prepared_sample_buffer(capacity: usize) -> Result<Vec<u64>, Error> {
    let mut samples = Vec::new();
    samples
        .try_reserve_exact(capacity)
        .map_err(|_| "sample allocation failed")?;
    // Reservation alone leaves private pages untouched. Prepare the full
    // bounded fixture before timing, so sample writes do not look like growth.
    // A nonzero fill plus an opaque observation keeps these writes observable.
    samples.resize(capacity, u64::MAX);
    std::hint::black_box(samples.as_slice());
    samples.clear();
    Ok(samples)
}

pub(crate) struct CollectedWindow {
    pub(crate) completed: u64,
    pub(crate) group_completed: Vec<u64>,
    pub(crate) latency_samples_ns: Vec<u64>,
    pub(crate) sample_capacity: usize,
}

pub(crate) struct CollectorStatus {
    pub(crate) completed: u64,
    pub(crate) retained_samples: usize,
    pub(crate) overflow_count: u64,
    pub(crate) evidence_valid: bool,
}

struct CollectorState {
    tail: Vec<[[u64;2];3]>,
    window: usize,
    ordinal: u64,
    completed: u64,
    groups: Vec<u64>,
    samples: Vec<u64>,
    overflow: u64,
    valid: bool,
}

pub(crate) struct BoundedCollector {
    stride: u64,
    capacity: usize,
    state: Mutex<CollectorState>,
}

impl BoundedCollector {
    pub(crate) fn new(groups: usize, stride: u64, capacity: usize) -> Result<Self, Error> {
        if !(1..=4).contains(&groups) || stride == 0 || capacity == 0 {
            return Err("invalid collector configuration");
        }
        let samples = prepared_sample_buffer(capacity)?;
        Ok(Self {
            stride,
            capacity,
            state: Mutex::new(CollectorState {
                tail: vec![[[0;2];3];21],
                window: 0,
                ordinal: 0,
                completed: 0,
                groups: vec![0; groups],
                samples,
                overflow: 0,
                valid: true,
            }),
        })
    }

    pub(crate) fn record_completed(&self, group: usize, latency_ns: u64) -> Result<(), Error> {
        self.record_at(group, latency_ns, 0)
    }

    pub(crate) fn tail(&self) -> Vec<[[u64;2];3]> {
        let state = self.state.lock().unwrap();
        state.tail[..state.window].to_vec()
    }

    pub(crate) fn record_at(&self, group: usize, latency_ns: u64, elapsed: u64) -> Result<(), Error> {
        let mut state = self.state.lock().map_err(|_| "collector lock poisoned")?;
        if group >= state.groups.len() {
            state.valid = false;
            return Err("unknown collector group");
        }
        // Continue exact completion accounting after sample overflow until caller stops.
        let values = state
            .ordinal
            .checked_add(1)
            .zip(state.completed.checked_add(1))
            .zip(state.groups[group].checked_add(1));
        let Some(((ordinal, completed), group_completed)) = values else {
            state.valid = false;
            return Err("collector counter overflow");
        };
        state.ordinal = ordinal;
        state.completed = completed;
        state.groups[group] = group_completed;
        if !state.valid {
            return Err("collector invalid");
        }
        if ordinal.is_multiple_of(self.stride) {
            if state.samples.len() >= self.capacity {
                state.valid = false;
                state.overflow = state
                    .overflow
                    .checked_add(1)
                    .ok_or("overflow counter exhausted")?;
                return Err("sample capacity exceeded");
            }
            state.samples.push(latency_ns);
            let index = state.window;
            if let Some(top) = state.tail.get_mut(index) {
                let mut item = [latency_ns,elapsed];
                for slot in top {
                    if item[0] > slot[0] {
                        std::mem::swap(slot,&mut item);
                    }
                }
            }
        }
        Ok(())
    }

    pub(crate) fn take_window(
        &self,
        replacement: Option<Vec<u64>>,
    ) -> Result<CollectedWindow, Error> {
        let mut state = self.state.lock().map_err(|_| "collector lock poisoned")?;
        if !state.valid {
            return Err("collector invalid");
        }
        let replacement = match replacement {
            Some(buffer) if buffer.is_empty() && buffer.capacity() >= self.capacity => buffer,
            Some(_) => {
                state.valid = false;
                return Err("invalid replacement sample buffer");
            }
            None => prepared_sample_buffer(self.capacity).inspect_err(|_| state.valid = false)?,
        };
        let result = CollectedWindow {
            completed: state.completed,
            group_completed: state.groups.clone(),
            latency_samples_ns: std::mem::replace(&mut state.samples, replacement),
            sample_capacity: self.capacity,
        };
        state.completed = 0;
        state.groups.fill(0);
        if state.window < state.tail.len() { state.window += 1; }
        Ok(result)
    }

    pub(crate) fn status(&self) -> Result<CollectorStatus, Error> {
        let state = self.state.lock().map_err(|_| "collector lock poisoned")?;
        Ok(CollectorStatus {
            completed: state.completed,
            retained_samples: state.samples.len(),
            overflow_count: state.overflow,
            evidence_valid: state.valid,
        })
    }
}

// Remaining time to the already selected epoch-anchored boundary.
// A fresh observation can shorten/skip sleep, never move the target forward.
pub(crate) fn remaining_to_boundary(boundary:u64, observed_now:u64)->u64 {
    boundary.saturating_sub(observed_now)
}
#[cfg(test)] mod relative_sleep_regression {
    use super::remaining_to_boundary;
    #[test] fn preemption_does_not_get_added_to_relative_sleep() {
        let old_now=2_000_000;let boundary=10_000_000;let fresh_now=7_000_000;
        assert_eq!(fresh_now+(boundary-old_now),15_000_000); // old path oversleeps5ms
        assert_eq!(fresh_now+remaining_to_boundary(boundary,fresh_now),boundary);
    }
    #[test] fn crossed_boundary_not_rescheduled_or_caught_up() {
        assert_eq!(remaining_to_boundary(10_000_000,12_000_000),0);
        assert_eq!(remaining_to_boundary(10_000_000,10_000_000),0);
    }
    #[test] fn no_preemption_preserves_duration() {
        assert_eq!(remaining_to_boundary(10_000_000,2_000_000),8_000_000);
    }
}

#[test]
fn sphere_credit_setup_pacing_matches_full_advance() {
    const WINDOW: u64 = 10_000_000;
    const END: u64 = 2000 * WINDOW;
    for stream in 0..8 {
        let make = || PacingWindow::new(18_000, 1, 8, stream, WINDOW, END).unwrap();
        let (mut fast, mut reference) = (make(), make());
        let counts = |p: &PacingWindow| {
            let c = p.counts;
            (c.offered, c.reserved, c.unreserved_current, c.missed, c.max_reservation_lateness_ns)
        };
        for w in 0..2000 {
            let t = w * WINDOW;
            for i in 0..if w % 17 == 0 { 7 } else { 25 } {
                let now = t + i * 399_999;
                if i != 0 { fast.advance(now).unwrap(); }
                reference.advance(now).unwrap();
                let allowed = reference.counts.unreserved_current > 0;
                if allowed {
                    reference.counts.unreserved_current -= 1;
                    reference.counts.reserved += 1;
                    reference.counts.max_reservation_lateness_ns =
                        reference.counts.max_reservation_lateness_ns.max(now % WINDOW);
                }
                assert_eq!(fast.reserve(now).unwrap(), allowed);
                assert_eq!(counts(&fast), counts(&reference));
            }
        }
        for t in [END, END, END + 1] {
            reference.advance(t).unwrap();
            assert!(!fast.reserve(t).unwrap());
            assert_eq!(counts(&fast), counts(&reference));
        }
        assert_eq!(fast.counts.offered, 45_000);
        assert!(fast.reserve(END).is_err());
        assert!(fast.reserve(END + 1).is_err());
        let mut same = make();
        for _ in 0..(if stream < 4 { 23 } else { 22 }) {
            assert!(same.reserve(0).unwrap());
        }
        assert!(!same.reserve(0).unwrap());
        assert!(same.reserve(WINDOW).unwrap());
        assert!(same.advance(WINDOW - 1).is_err());
        assert!(same.reserve(WINDOW).is_err());
    }
}

#[test]
fn sphere_credit_setup_missing_budget_is_observed_only() {
    let mut p = PacingWindow::new(18000,1,8,0,10_000_000,200_000_000).unwrap();
    assert!(p.reserve(1).unwrap());
    let c = p.advance(10_000_000).unwrap();
    assert_eq!(c.missed,22);
    assert_eq!(p.gaps, vec![[1,10_000_000,22]]);
    for i in 2..=20 { p.advance(i*10_000_000).unwrap(); }
    assert_eq!(p.gaps.len(),16);
    assert_eq!(p.counts.missed,449);
    assert!(!p.reserve(200_000_000).unwrap());
    assert!(p.advance(0).is_err());
}

#[test]
fn sphere_credit_setup_sampled_tail_is_observational() {
    let c = BoundedCollector::new(1,2,8).unwrap();
    for (i,v) in [999,7,999,2,999,8,999,7,999,6].into_iter().enumerate() {
        c.record_at(0,v,i as u64+10).unwrap();
    }
    let row = c.take_window(Some(Vec::with_capacity(8))).unwrap();
    assert_eq!(row.latency_samples_ns,vec![7,2,8,7,6]);
    assert_eq!(row.completed,10);
    assert_eq!(c.tail(),vec![[[8,15],[7,11],[7,17]]]);
    for _ in 0..22 {
        c.record_at(0,888,21).unwrap();
        c.record_at(0,3,22).unwrap();
        assert_eq!(c.take_window(Some(Vec::with_capacity(8))).unwrap().latency_samples_ns,vec![3]);
    }
    assert_eq!(c.tail().len(),21);
    assert_eq!(c.tail()[1],[[3,22],[0,0],[0,0]]);
}
