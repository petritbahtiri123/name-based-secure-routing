//! Deterministic diagnostic contracts; no transport or wall-clock sleeps.
use super::coordinator::{Action, Clock, Config, PacedRun};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
#[derive(Default)]
struct ClockStub(AtomicU64);
impl Clock for ClockStub {
    fn now_ns(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}
fn setup(enabled: bool) -> (Arc<ClockStub>, PacedRun<ClockStub>) {
    let clock = Arc::new(ClockStub::default());
    let run = PacedRun::new(
        Config {
            groups: 1,
            streams_per_group: 2,
            max_outstanding: 1,
            rate_numerator: 400,
            rate_denominator: 1,
            window_ns: 10_000_000,
            duration_ns: 20_000_000,
            sample_stride: 1,
            sample_capacity: 32,
        },
        clock.clone(),
    )
    .unwrap();
    if enabled {
        run.enable_diagnostics().unwrap();
    }
    run.ready(0).unwrap();
    (clock, run)
}
#[test]
fn fractional_partial_window_and_snapshot_order_do_not_change_boundary_totals() {
    for snapshot_first in [false, true] {
        let c = Arc::new(ClockStub::default());
        let r = PacedRun::new(
            Config {
                groups: 1,
                streams_per_group: 2,
                max_outstanding: 1,
                rate_numerator: 500,
                rate_denominator: 3,
                window_ns: 10_000_000,
                duration_ns: 25_000_000,
                sample_stride: 1,
                sample_capacity: 16,
            },
            c.clone(),
        )
        .unwrap();
        r.enable_diagnostics().unwrap();
        r.ready(0).unwrap();
        assert_eq!(r.next(0).unwrap(), Action::Permit);
        c.0.store(10_000_000, Ordering::Relaxed);
        if snapshot_first {
            r.snapshot(false, None).unwrap();
        }
        r.issued(0).unwrap();
        c.0.store(25_000_000, Ordering::Relaxed);
        r.completed(0, 25_000_000).unwrap();
        r.drained(0).unwrap();
        let z = r.snapshot(true, None).unwrap();
        assert_eq!(z.totals.offered, 4);
        assert_eq!(z.totals.missed, 3);
        let b = z.diagnostic.unwrap().boundary_expired;
        assert_eq!(b.full, 1);
        assert_eq!(b.pending, 0);
        assert_eq!(b.available, 2);
    }
}
#[test]
fn boundary_state_precedes_completion_and_is_not_observation_state() {
    for (when, expected_full) in [(9_999_999, 0), (10_000_000, 1), (10_000_001, 1)] {
        let (c, r) = setup(true);
        assert_eq!(r.next(0).unwrap(), Action::Permit);
        r.issued(0).unwrap();
        c.0.store(when, Ordering::Relaxed);
        r.completed(0, when).unwrap();
        c.0.store(10_000_002, Ordering::Relaxed);
        let a = r.snapshot(false, None).unwrap().diagnostic.unwrap();
        assert_eq!(a.boundary_expired.full, expected_full);
        assert_eq!(a.boundary_expired.available, 3 - expected_full);
        assert_eq!(a.expired_observed_full, 0);
        assert_eq!(a.missed_unattributed, 3);
    }
}
#[test]
fn boundary_pending_and_multiple_skipped_windows_reconcile() {
    let (c, r) = setup(true);
    assert_eq!(r.next(0).unwrap(), Action::Permit);
    c.0.store(20_000_005, Ordering::Relaxed);
    r.issued(0).unwrap();
    r.completed(0, 20_000_005).unwrap();
    r.drained(0).unwrap();
    let a = r.snapshot(true, None).unwrap().diagnostic.unwrap();
    assert_eq!(a.boundary_expired.pending, 3);
    assert_eq!(a.boundary_expired.available, 4);
    assert_eq!(a.boundary_expired.full, 0);
    assert_eq!(a.missed_unattributed, 7);
}
#[test]
fn expiration_observations_reconcile_without_claiming_cause() {
    let (c, r) = setup(true);
    assert_eq!(r.next(0).unwrap(), Action::Permit);
    r.issued(0).unwrap();
    assert_eq!(r.next(1).unwrap(), Action::Permit); // pending write at snapshot
    c.0.store(10_000_003, Ordering::Relaxed);
    let a = r.snapshot(false, None).unwrap().diagnostic.unwrap();
    assert_eq!(a.expired_observed_full, 1);
    assert_eq!(a.expired_observed_pending, 1);
    assert_eq!(a.expired_observed_available, 0);
    assert_eq!(a.missed_unattributed, 2);
    // Same pacing window: next() and snapshots must not count expiration twice.
    assert_eq!(r.next(0).unwrap(), Action::Read);
    c.0.store(10_000_004, Ordering::Relaxed);
    let b = r.snapshot(false, None).unwrap().diagnostic.unwrap();
    assert_eq!(b.expired_observed_full + b.expired_observed_pending, 0);
    r.issued(1).unwrap();
    r.completed(0, 10).unwrap();
    r.completed(1, 10).unwrap();
    c.0.store(20_000_000, Ordering::Relaxed);
    r.drained(0).unwrap();
    let z = r.snapshot(true, None).unwrap().diagnostic.unwrap();
    assert_eq!(z.expired_observed_available, 4);
    assert_eq!(z.missed_unattributed, 4);
}
#[test]
fn skipped_windows_are_observations_not_reconstructed_history() {
    let (c, r) = setup(true);
    c.0.store(20_000_005, Ordering::Relaxed);
    assert_eq!(r.next(0).unwrap(), Action::Draining);
    r.drained(0).unwrap();
    let z = r.snapshot(true, None).unwrap().diagnostic.unwrap();
    assert_eq!(z.expired_observed_available, 8);
    assert_eq!(z.missed_unattributed, 8);
}
#[test]
fn diagnostics_preserve_actions_counts_and_samples() {
    let (c, a) = setup(false);
    let (d, b) = setup(true);
    for t in [1, 2, 3, 10_000_001, 10_000_002] {
        c.0.store(t, Ordering::Relaxed);
        d.0.store(t, Ordering::Relaxed);
        for p in 0..2 {
            let x = a.next(p).unwrap();
            let y = b.next(p).unwrap();
            assert_eq!(x, y);
            if x == Action::Permit {
                a.issued(p).unwrap();
                b.issued(p).unwrap();
                a.completed(p, 17).unwrap();
                b.completed(p, 17).unwrap();
            }
        }
    }
    c.0.store(20_000_001, Ordering::Relaxed);
    d.0.store(20_000_001, Ordering::Relaxed);
    let x = a.snapshot(false, None).unwrap();
    let y = b.snapshot(false, None).unwrap();
    assert_eq!(x.totals, y.totals);
    assert_eq!(x.latency_samples_ns, y.latency_samples_ns);
    assert!(x.diagnostic.is_none());
    assert!(y.diagnostic.is_some());
}
#[test]
fn occupancy_and_pending_time_split_exactly_at_snapshot() {
    let (c, r) = setup(true);
    c.0.store(10, Ordering::Relaxed);
    assert_eq!(r.next(0).unwrap(), Action::Permit);
    c.0.store(20, Ordering::Relaxed);
    r.issued(0).unwrap();
    c.0.store(30, Ordering::Relaxed);
    let a = r.snapshot(false, None).unwrap().diagnostic.unwrap();
    assert_eq!(a.outstanding_request_ns, 10);
    assert_eq!(a.pending_write_ns, 10);
    assert_eq!(a.full_partition_ns, 10);
    assert_eq!(a.all_full_ns, 0);
    assert_eq!(a.reservation_to_issue.count, 1);
    assert_eq!(a.reservation_to_issue.max_ns, 10);
    c.0.store(40, Ordering::Relaxed);
    r.completed(0, 30).unwrap();
    c.0.store(50, Ordering::Relaxed);
    let b = r.snapshot(false, None).unwrap().diagnostic.unwrap();
    assert_eq!(b.outstanding_request_ns, 10);
    assert_eq!(b.pending_write_ns, 0);
    assert_eq!(b.response.count, 1);
    assert_eq!(b.response.max_ns, 30);
    assert_eq!(b.reservation_to_issue.count, 0);
}
#[test]
fn wakes_and_missed_slots_are_window_deltas_not_causal_labels() {
    let (c, r) = setup(true);
    c.0.store(10_000_009, Ordering::Relaxed);
    r.observe_wake(10_000_000, 10_000_004, false).unwrap();
    r.observe_wake(10_000_001, 10_000_004, true).unwrap();
    let a = r.snapshot(false, None).unwrap().diagnostic.unwrap();
    assert_eq!(a.timer_wake.max_ns, 4);
    assert_eq!(a.task_wake.max_ns, 3);
    assert_eq!(a.wake_recording_delay.max_ns, 5);
    assert_eq!(a.missed_unattributed, 4);
    c.0.store(20_000_000, Ordering::Relaxed);
    let b = r.snapshot(false, None).unwrap().diagnostic.unwrap();
    assert_eq!(b.missed_unattributed, 4);
    assert_eq!(b.timer_wake.count, 0);
    assert!(r.enable_diagnostics().is_err());
}
#[test]
fn full_stream_time_and_drain_are_accounted_without_double_counting() {
    let (c, r) = setup(true);
    for p in 0..2 {
        assert_eq!(r.next(p).unwrap(), Action::Permit);
        r.issued(p).unwrap();
    }
    c.0.store(10, Ordering::Relaxed);
    assert_eq!(r.next(0).unwrap(), Action::Read);
    let a = r.snapshot(false, None).unwrap().diagnostic.unwrap();
    assert_eq!(a.outstanding_request_ns, 20);
    assert_eq!(a.full_partition_ns, 20);
    assert_eq!(a.all_full_ns, 10);
    assert_eq!(a.read_at_capacity, 1);
    c.0.store(20_000_010, Ordering::Relaxed);
    r.completed(0, 20_000_010).unwrap();
    r.completed(1, 20_000_010).unwrap();
    r.drained(0).unwrap();
    let b = r.snapshot(true, None).unwrap().diagnostic.unwrap();
    assert_eq!(b.all_full_ns, 20_000_000);
    assert_eq!(b.response.count, 2);
    c.0.store(20_000_020, Ordering::Relaxed);
    r.observe_wake(20_000_000, 20_000_015, false).unwrap();
    assert!(r.status().sealed);
    assert!(!r.status().failed);
}

#[test]
fn eight_stream_read_return_and_release_are_distinct_at_deadline() {
    struct Stepped {
        now: AtomicU64,
        step: AtomicU64,
    }
    impl Clock for Stepped {
        fn now_ns(&self) -> u64 {
            self.now
                .fetch_add(self.step.load(Ordering::Relaxed), Ordering::Relaxed)
        }
    }
    for delayed_lock in [false, true] {
        let c = Arc::new(Stepped {
            now: AtomicU64::new(0),
            step: AtomicU64::new(0),
        });
        let r = PacedRun::new(
            Config {
                groups: 1,
                streams_per_group: 8,
                max_outstanding: 1,
                rate_numerator: 16000,
                rate_denominator: 1,
                window_ns: 10_000_000,
                duration_ns: 20_000_000,
                sample_stride: 64,
                sample_capacity: 32,
            },
            c.clone(),
        )
        .unwrap();
        r.enable_diagnostics().unwrap();
        r.ready(0).unwrap();
        for p in 0..8 {
            for _ in 0..18 {
                assert_eq!(r.next(p).unwrap(), Action::Permit);
                r.issued(p).unwrap();
                r.completed(p, 100).unwrap();
            }
            assert_eq!(r.next(p).unwrap(), Action::Permit);
            r.issued(p).unwrap();
        }
        c.now.store(9_950_000, Ordering::Relaxed);
        c.step
            .store(if delayed_lock { 60_000 } else { 0 }, Ordering::Relaxed);
        r.completed_observed(0, 9_800_000, Some((9_800_000, 9_900_000)))
            .unwrap();
        c.step.store(0, Ordering::Relaxed);
        // Before the deadline the twentieth permit remains available; after it,
        // the same Permit belongs to the next window and the old slot expired.
        assert_eq!(r.next(0).unwrap(), Action::Permit);
        let snap = r.snapshot(false, None).unwrap();
        assert_eq!(snap.totals.missed, if delayed_lock { 8 } else { 0 });
        let d = snap.diagnostic.unwrap();
        assert_eq!(d.completion_stage_count, 1);
        assert_eq!(d.read_to_validation_max_ns, 100_000);
        assert_eq!(d.validation_to_call_max_ns, 50_000);
        assert_eq!(
            d.completion_lock_max_ns,
            if delayed_lock { 60_000 } else { 0 }
        );
        assert_eq!(
            d.read_return_before_boundary,
            if delayed_lock { 1 } else { 0 }
        );
    }
}

#[test]
fn completion_stage_order_is_checked_and_windows_reset() {
    for stages in [(21, 20), (10, 31)] {
        let (c, r) = setup(true);
        assert_eq!(r.next(0).unwrap(), Action::Permit);
        r.issued(0).unwrap();
        c.0.store(30, Ordering::Relaxed);
        assert!(r.completed_observed(0, 30, Some(stages)).is_err());
    }
    let (c, r) = setup(true);
    assert_eq!(r.next(0).unwrap(), Action::Permit);
    r.issued(0).unwrap();
    c.0.store(30, Ordering::Relaxed);
    r.completed_observed(0, 30, Some((10, 20))).unwrap();
    c.0.store(40, Ordering::Relaxed);
    let a = r.snapshot(false, None).unwrap().diagnostic.unwrap();
    assert_eq!(a.completion_stage_count, 1);
    assert_eq!(a.read_to_validation_max_ns, 10);
    assert_eq!(a.validation_to_call_max_ns, 10);
    c.0.store(50, Ordering::Relaxed);
    let b = r.snapshot(false, None).unwrap().diagnostic.unwrap();
    assert_eq!(b.completion_stage_count, 0);
    assert_eq!(b.read_to_validation_max_ns, 0);
    assert_eq!(b.validation_to_call_max_ns, 0);
    assert_eq!(b.read_return_before_boundary, 0);
}

#[test]
fn completion_stages_cover_partial_final_boundary() {
    for read in [24_000_000, 25_000_000, 25_500_000] {
        let c = Arc::new(ClockStub::default());
        let r = PacedRun::new(
            Config {
                groups: 1,
                streams_per_group: 8,
                max_outstanding: 1,
                rate_numerator: 16000,
                rate_denominator: 1,
                window_ns: 10_000_000,
                duration_ns: 25_000_000,
                sample_stride: 64,
                sample_capacity: 32,
            },
            c.clone(),
        )
        .unwrap();
        r.enable_diagnostics().unwrap();
        r.ready(0).unwrap();
        assert_eq!(r.next(0).unwrap(), Action::Permit);
        r.issued(0).unwrap();
        c.0.store(26_000_000, Ordering::Relaxed);
        r.completed_observed(0, 26_000_000, Some((read, read)))
            .unwrap();
        let d = r.snapshot(false, None).unwrap().diagnostic.unwrap();
        assert_eq!(d.read_return_before_boundary, u64::from(read < 25_000_000));
    }
}

#[test]
fn correlation_preserves_expiration_occupant_across_late_completion() {
    let c = Arc::new(ClockStub::default());
    let r = PacedRun::new(
        Config {
            groups: 1,
            streams_per_group: 8,
            max_outstanding: 1,
            rate_numerator: 16000,
            rate_denominator: 1,
            window_ns: 10_000_000,
            duration_ns: 20_000_000_000,
            sample_stride: 1,
            sample_capacity: 32,
        },
        c.clone(),
    )
    .unwrap();
    r.enable_diagnostics().unwrap();
    r.enable_correlation().unwrap();
    r.ready(0).unwrap();
    assert_eq!(r.next(0).unwrap(), Action::Permit);
    r.issued_key(
        0,
        Some(nbsr_transport::benchmark_correlation::Key {
            stream: 4,
            sequence: 42,
        }),
    )
    .unwrap();
    c.0.store(10_000_000, Ordering::Relaxed);
    let phase=nbsr_transport::benchmark_read_observer::Phase { covered:1,ready:1,..Default::default() };
    r.completed_read(0, 10_000_000,Some((9_999_998,9_999_999)),Some(([phase;3],1))).unwrap();
    let j = r
        .correlation_json("00000000000000000000000000000001")
        .unwrap();
    assert!(j.contains("[4,42]"));
    assert!(j.contains("\"expired\":19"));
    assert!(j.contains("\"timings\":[[4,42,0,2,[9999998,9999999,10000000,10000000,10000000,1,"));
}
