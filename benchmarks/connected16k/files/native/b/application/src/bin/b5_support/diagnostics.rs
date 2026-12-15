//! Opt-in, bounded benchmark observations. Never influences scheduling decisions.
use super::super::paced::PacingWindow;

#[derive(Clone, Debug, Default)]
pub(crate) struct BoundaryCounts {
    pub(crate) full: u64,
    pub(crate) pending: u64,
    pub(crate) available: u64,
    pub(crate) unknown: u64,
}
#[derive(Clone, Default)]
struct BoundaryState {
    closed: u64,
    budget: u64,
    reserved: u64,
    next: u64,
    finished: bool,
}
#[derive(Clone, Debug)]
pub(crate) struct Histogram {
    pub(crate) bins: [u64; 65],
    pub(crate) count: u64,
    pub(crate) max_ns: u64,
}
impl Default for Histogram {
    fn default() -> Self {
        Self {
            bins: [0; 65],
            count: 0,
            max_ns: 0,
        }
    }
}
impl Histogram {
    pub(crate) fn record(&mut self, ns: u64) {
        let bin = if ns == 0 {
            0
        } else {
            (64 - ns.leading_zeros()) as usize
        };
        self.bins[bin] = self.bins[bin]
            .checked_add(1)
            .expect("diagnostic bin overflow");
        self.count = self
            .count
            .checked_add(1)
            .expect("diagnostic count overflow");
        self.max_ns = self.max_ns.max(ns);
    }
    fn json(&self) -> String {
        format!(
            "{{\"count\":{},\"max_ns\":{},\"log2_ns_bins\":[{}]}}",
            self.count,
            self.max_ns,
            self.bins
                .iter()
                .map(u64::to_string)
                .collect::<Vec<_>>()
                .join(",")
        )
    }
}
#[derive(Clone, Debug, Default)]
pub(crate) struct Window {
    pub(crate) read_phases: [nbsr_transport::benchmark_read_observer::Phase; 3],
    pub(crate) read_count: u64,
    pub(crate) read_complete: u64,
    pub(crate) read_residual_max_ns: u64,
    pub(crate) timer_wake: Histogram,
    pub(crate) wake_recording_delay: Histogram,
    pub(crate) task_wake: Histogram,
    pub(crate) reservation_to_issue: Histogram,
    pub(crate) response: Histogram,
    pub(crate) completion_stage_count: u64,
    pub(crate) read_to_validation_max_ns: u64,
    pub(crate) validation_to_call_max_ns: u64,
    pub(crate) completion_lock_max_ns: u64,
    pub(crate) read_return_before_boundary: u64,
    pub(crate) outstanding_request_ns: u128,
    pub(crate) pending_write_ns: u128,
    pub(crate) full_partition_ns: u128,
    pub(crate) all_full_ns: u64,
    pub(crate) read_at_capacity: u64,
    pub(crate) missed_unattributed: u64,
    pub(crate) expired_observed_full: u64,
    pub(crate) expired_observed_pending: u64,
    pub(crate) expired_observed_available: u64,
    pub(crate) boundary_expired: BoundaryCounts,
}
impl Window {
    pub(crate) fn read_json(&self, index: u64, start: u64, end: u64) -> String {
        format!(
            "{{\"schema\":\"nbsr-paced-read-v1\",\"event\":\"diagnostic\",\"window_index\":{},\"start_ns\":{},\"end_ns\":{},\"reads\":{},\"complete\":{},\"residual_max_ns\":{},\"phases\":{:?}}}",
            index,
            start,
            end,
            self.read_count,
            self.read_complete,
            self.read_residual_max_ns,
            self.read_phases.map(|p| p.values())
        )
    }
    pub(crate) fn json(
        &self,
        index: u64,
        start: u64,
        end: u64,
        partitions: usize,
        depth: usize,
    ) -> String {
        format!(
            concat!(
                "{{\"schema\":\"nbsr-paced-diagnostic-v5\",\"event\":\"diagnostic\",",
                "\"window_index\":{},\"start_ns\":{},\"end_ns\":{},\"partitions\":{},\"depth\":{},",
                "\"wake_recording_delay\":{},\"timer_wake\":{},\"task_wake\":{},\"reservation_to_issue\":{},\"response\":{},",
                "\"outstanding_request_ns\":{},\"pending_write_ns\":{},\"full_partition_ns\":{},\"all_full_ns\":{},",
                "\"read_at_capacity\":{},\"missed_unattributed\":{},",
                "\"expired_observed_full\":{},\"expired_observed_pending\":{},\"expired_observed_available\":{},",
                "\"completion_stage_count\":{},\"read_to_validation_max_ns\":{},\"validation_to_call_max_ns\":{},\"completion_lock_max_ns\":{},\"read_return_before_boundary\":{},",
                "\"boundary_expired\":{{\"full\":{},\"pending\":{},\"available\":{},\"unknown\":{}}}}}"
            ),
            index,
            start,
            end,
            partitions,
            depth,
            self.wake_recording_delay.json(),
            self.timer_wake.json(),
            self.task_wake.json(),
            self.reservation_to_issue.json(),
            self.response.json(),
            self.outstanding_request_ns,
            self.pending_write_ns,
            self.full_partition_ns,
            self.all_full_ns,
            self.read_at_capacity,
            self.missed_unattributed,
            self.expired_observed_full,
            self.expired_observed_pending,
            self.expired_observed_available,
            self.completion_stage_count,
            self.read_to_validation_max_ns,
            self.validation_to_call_max_ns,
            self.completion_lock_max_ns,
            self.read_return_before_boundary,
            self.boundary_expired.full,
            self.boundary_expired.pending,
            self.boundary_expired.available,
            self.boundary_expired.unknown
        )
    }
}
pub(crate) struct Diagnostics {
    pub(crate) correlation: Option<nbsr_transport::benchmark_correlation::Client>,
    pub(crate) window: Window,
    reserved_at: Vec<Option<u64>>,
    pub(crate) full_partitions: usize,
    pending: usize,
    last_ns: u64,
    previous_missed: u64,
    partition_missed: Vec<u64>,
    boundaries: Vec<BoundaryState>,
}
impl Diagnostics {
    pub(crate) fn new(partitions: usize) -> Self {
        Self {
            correlation: None,
            window: Window::default(),
            reserved_at: vec![None; partitions],
            full_partitions: 0,
            pending: 0,
            last_ns: 0,
            previous_missed: 0,
            partition_missed: vec![0; partitions],
            boundaries: vec![BoundaryState::default(); partitions],
        }
    }
    pub(crate) fn advance(&mut self, elapsed: u64, outstanding: u64) {
        let dt = elapsed
            .checked_sub(self.last_ns)
            .expect("diagnostic clock regressed");
        self.window.outstanding_request_ns += u128::from(dt) * u128::from(outstanding);
        self.window.pending_write_ns += u128::from(dt) * self.pending as u128;
        self.window.full_partition_ns += u128::from(dt) * self.full_partitions as u128;
        if self.full_partitions == self.reserved_at.len() {
            self.window.all_full_ns = self
                .window
                .all_full_ns
                .checked_add(dt)
                .expect("diagnostic full time overflow");
        }
        self.last_ns = elapsed;
    }
    pub(crate) fn reserved(&mut self, partition: usize, now: u64) {
        self.boundaries[partition].reserved = self.boundaries[partition]
            .reserved
            .checked_add(1)
            .expect("boundary reservation overflow");
        self.reserved_at[partition] = Some(now);
        self.pending += 1;
    }
    // Call BEFORE each partition state transition. Between calls its state is
    // unchanged, so all crossed deadlines have the supplied pre-transition state.
    pub(crate) fn boundary(
        &mut self,
        partition: usize,
        elapsed: u64,
        pacer: &PacingWindow,
        pending: bool,
        full: bool,
    ) -> Result<(), &'static str> {
        let b = &mut self.boundaries[partition];
        // No allocation arithmetic on ordinary events within the same window.
        if b.finished || elapsed < b.next {
            return Ok(());
        }
        let (closed, budget, next) = pacer.closed_budget(elapsed)?;
        b.finished = next.is_none();
        b.next = next.unwrap_or(u64::MAX);
        if closed < b.closed {
            return Err("boundary clock regressed");
        }
        if closed == b.closed {
            return Ok(());
        }
        let expired = budget
            .checked_sub(b.budget)
            .and_then(|n| n.checked_sub(b.reserved))
            .ok_or("boundary accounting mismatch")?;
        if let Some(c) = &mut self.correlation { c.window_boundary(partition, closed, expired > 0); }
        if expired > 0 {
            if let Some(c) = &mut self.correlation {
                c.expire(
                    partition,
                    b.budget + b.reserved,
                    budget,
                    b.closed,
                    closed,
                    full && !pending,
                );
            }
        }
        let count = if pending {
            &mut self.window.boundary_expired.pending
        } else if full {
            &mut self.window.boundary_expired.full
        } else {
            &mut self.window.boundary_expired.available
        };
        *count = count
            .checked_add(expired)
            .ok_or("boundary count overflow")?;
        b.closed = closed;
        b.budget = budget;
        b.reserved = 0;
        Ok(())
    }
    // State when advance reveals expiration, NOT state at the historical deadline.
    // Pending/full/available are mutually exclusive observations, never causal labels.
    pub(crate) fn expired(&mut self, partition: usize, missed: u64, pending: bool, full: bool) {
        let delta = missed
            .checked_sub(self.partition_missed[partition])
            .expect("diagnostic missed regressed");
        self.partition_missed[partition] = missed;
        let counter = if pending {
            &mut self.window.expired_observed_pending
        } else if full {
            &mut self.window.expired_observed_full
        } else {
            &mut self.window.expired_observed_available
        };
        *counter = counter
            .checked_add(delta)
            .expect("diagnostic expiration overflow");
    }
    pub(crate) fn issued(&mut self, partition: usize, now: u64) {
        let reserved = self.reserved_at[partition]
            .take()
            .expect("missing diagnostic reservation");
        self.pending -= 1;
        self.window.reservation_to_issue.record(
            now.checked_sub(reserved)
                .expect("diagnostic clock regressed"),
        );
    }
    pub(crate) fn take(&mut self, missed: u64) -> Window {
        self.window.missed_unattributed = missed
            .checked_sub(self.previous_missed)
            .expect("diagnostic missed regressed");
        self.previous_missed = missed;
        let b = &self.window.boundary_expired;
        assert_eq!(
            u128::from(b.full)
                + u128::from(b.pending)
                + u128::from(b.available)
                + u128::from(b.unknown),
            u128::from(self.window.missed_unattributed),
            "boundary reconciliation failed"
        );
        std::mem::take(&mut self.window)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn histogram_covers_zero_powers_and_u64_max() {
        let mut h = Histogram::default();
        for v in [0, 1, 2, 3, 4, u64::MAX] {
            h.record(v);
        }
        assert_eq!(&h.bins[..4], &[1, 1, 2, 1]);
        assert_eq!(h.bins[64], 1);
        assert_eq!(h.count, 6);
        assert_eq!(h.max_ns, u64::MAX);
    }
    #[test]
    fn pending_reservation_survives_window_reset() {
        let mut d = Diagnostics::new(1);
        d.advance(4, 0);
        d.reserved(0, 4);
        d.advance(10, 0);
        assert_eq!(d.take(0).pending_write_ns, 6);
        d.advance(15, 0);
        d.issued(0, 15);
        let w = d.take(0);
        assert_eq!(w.pending_write_ns, 5);
        assert_eq!(w.reservation_to_issue.max_ns, 11);
    }
    #[test]
    fn output_is_bounded_even_at_maximum_counters() {
        let mut w = Window::default();
        for h in [
            &mut w.response,
            &mut w.timer_wake,
            &mut w.task_wake,
            &mut w.wake_recording_delay,
            &mut w.reservation_to_issue,
        ] {
            // A real histogram has sum(bins) <= u64::MAX. Maximize decimal
            // digits by filling the cheaper digit thresholds first: 65 bins
            // at 10^17, then 13 at 10^18; another promotion exceeds u64.
            h.bins = [100_000_000_000_000_000; 65];
            for bin in &mut h.bins[52..] {
                *bin = 1_000_000_000_000_000_000;
            }
            h.count = h.bins.iter().sum();
            h.max_ns = u64::MAX;
        }
        w.outstanding_request_ns = u128::MAX;
        w.pending_write_ns = u128::MAX;
        w.full_partition_ns = u128::MAX;
        w.completion_stage_count = u64::MAX;
        w.read_return_before_boundary = u64::MAX;
        w.read_to_validation_max_ns = u64::MAX;
        w.validation_to_call_max_ns = u64::MAX;
        w.completion_lock_max_ns = u64::MAX;
        w.all_full_ns = u64::MAX;
        w.read_at_capacity = u64::MAX;
        w.missed_unattributed = u64::MAX;
        w.expired_observed_full = u64::MAX;
        w.expired_observed_pending = u64::MAX;
        w.expired_observed_available = u64::MAX;
        w.boundary_expired = BoundaryCounts {
            full: u64::MAX,
            pending: u64::MAX,
            available: u64::MAX,
            unknown: u64::MAX,
        };
        assert!(w.json(u64::MAX, 0, u64::MAX, 256, 64).len() < 8192);
        // 36 u64 phase fields plus six u64 metadata fields fit below2KiB,
        // even with20digits each. This leaves the existing8KiB record unchanged.
        assert!(w.read_json(u64::MAX, 0, u64::MAX).len() + 42 * 20 < 2048);
    }
    #[test]
    fn boundary_storage_is_bounded() {
        assert!(
            std::mem::size_of::<BoundaryState>() * 256 + std::mem::size_of::<BoundaryCounts>()
                < 32 * 1024
        );
    }
}
