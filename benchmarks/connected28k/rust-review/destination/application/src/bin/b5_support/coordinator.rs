//! Test-only paced lifecycle/accounting coordinator. No transport operations.
#[path = "diagnostics.rs"]
pub(crate) mod diagnostics;
use super::paced::{BoundedCollector, PacingWindow};
use diagnostics::{Diagnostics, Window};
use std::sync::{Arc, Mutex, OnceLock};
#[path="boundary_pairs.rs"]
pub(crate) mod boundary_pairs;
use boundary_pairs::Trace;

type Error = &'static str;
pub(crate) trait Clock: Send + Sync {
    fn now_ns(&self) -> u64;
}
pub(crate) struct Config {
    pub(crate) groups: usize,
    pub(crate) streams_per_group: usize,
    pub(crate) max_outstanding: usize,
    pub(crate) rate_numerator: u64,
    pub(crate) rate_denominator: u64,
    pub(crate) window_ns: u64,
    pub(crate) duration_ns: u64,
    pub(crate) sample_stride: u64,
    pub(crate) sample_capacity: usize,
}
#[derive(Debug, PartialEq)]
pub(crate) enum Action {
    AwaitReady,
    Permit,
    Read,
    WaitUntil(u64),
    Draining,
}
#[derive(Debug, PartialEq)]
pub(crate) enum Phase {
    Steady,
    Mixed,
    Drain,
}
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct Counts {
    pub(crate) offered: u64,
    pub(crate) reserved: u64,
    pub(crate) issued: u64,
    pub(crate) completed: u64,
    pub(crate) missed: u64,
    pub(crate) unreserved_current: u64,
}
impl Counts {
    fn add(&mut self, other: Self) -> Result<(), Error> {
        macro_rules! add { ($($f:ident),*) => { $(self.$f = self.$f.checked_add(other.$f).ok_or("counter overflow")?;)* }; }
        add!(
            offered,
            reserved,
            issued,
            completed,
            missed,
            unreserved_current
        );
        Ok(())
    }
}
pub(crate) struct Status {
    pub(crate) origin_ns: Option<u64>,
    pub(crate) deadline_ns: Option<u64>,
    pub(crate) failed: bool,
    pub(crate) postflight_allowed: bool,
    pub(crate) all_groups_drained: bool,
    pub(crate) sealed: bool,
}
pub(crate) struct Snapshot {
    pub(crate) diagnostic: Option<Window>,
    pub(crate) window_index: u64,
    pub(crate) start_ns: u64,
    pub(crate) end_ns: u64,
    pub(crate) issue_deadline_ns: u64,
    pub(crate) phase: Phase,
    pub(crate) totals: Counts,
    pub(crate) groups: Vec<Counts>,
    pub(crate) sample_count: usize,
    pub(crate) latency_samples_ns: Vec<u64>,
    pub(crate) sample_stride: u64,
    pub(crate) sample_capacity: usize,
    pub(crate) sample_overflow_count: u64,
    pub(crate) max_outstanding_observed: u64,
    pub(crate) max_reservation_lateness_ns: u64,
}
struct Partition {
    timing: [u64;3],
    pacer: PacingWindow,
    pending: bool,
    issued: u64,
    completed: u64,
}
struct State {
    split: Vec<[u64;10]>,
    service: Vec<[u64;10]>,
    diagnostic: Option<Diagnostics>,
    failed: bool,
    ready: Vec<bool>,
    drained: Vec<bool>,
    guards: Vec<bool>,
    origin: Option<u64>,
    deadline: Option<u64>,
    last_clock: Option<u64>,
    last_end: u64,
    index: u64,
    sealed: bool,
    published: bool,
    outstanding: u64,
    max_outstanding: u64,
    partitions: Vec<Partition>,
    collector: BoundedCollector,
}
pub(crate) struct PacedRun<C: Clock> {
    config: Config,
    clock: Arc<C>,
    state: Mutex<State>,
    pairs: OnceLock<Trace>,
}
impl<C: Clock> PacedRun<C> {
    pub(crate) fn new(config: Config, clock: Arc<C>) -> Result<Self, Error> {
        if !matches!(config.groups, 1 | 2 | 4)
            || !(1..=64).contains(&config.streams_per_group)
            || !(1..=64).contains(&config.max_outstanding)
        {
            return Err("invalid coordinator bounds");
        }
        let count = config
            .groups
            .checked_mul(config.streams_per_group)
            .ok_or("partition overflow")?;
        let partitions = (0..count)
            .map(|id| {
                Ok(Partition {
                    pacer: PacingWindow::new(
                        config.rate_numerator,
                        config.rate_denominator,
                        count,
                        id,
                        config.window_ns,
                        config.duration_ns,
                    )?,
                    timing: [0;3],
                    pending: false,
                    issued: 0,
                    completed: 0,
                })
            })
            .collect::<Result<Vec<_>, Error>>()?;
        let collector =
            BoundedCollector::new(config.groups, config.sample_stride, config.sample_capacity)?;
        let state = State {
            split: if config.max_outstanding==1 && config.window_ns==10_000_000 && config.duration_ns==20_000_000_000 {
                vec![[0;10];2000]
            } else { Vec::new() },
            service: if config.max_outstanding==1 && config.window_ns==10_000_000 && config.duration_ns==20_000_000_000 {
                vec![[0;10];2000]
            } else {Vec::new()},
            diagnostic: None,
            failed: false,
            ready: vec![false; config.groups],
            drained: vec![false; config.groups],
            guards: vec![false; config.groups],
            origin: None,
            deadline: None,
            last_clock: None,
            last_end: 0,
            index: 0,
            sealed: false,
            published: false,
            outstanding: 0,
            max_outstanding: 0,
            partitions,
            collector,
        };
        Ok(Self {
            config,
            clock,
            state: Mutex::new(state),
            pairs: OnceLock::new(),
        })
    }
    // This is the sole mutation entry. Inner collector locks are always acquired
    // while holding this outer lock. Accounting clock reads cannot precede lock acquisition; optional lock-entry samples are observational only.
    fn change<T>(
        &self,
        operation: impl FnOnce(&mut State, u64) -> Result<T, Error>,
    ) -> Result<T, Error> {
        self.change_observed(|s,now,_,_| operation(s,now))
    }
    fn change_observed<T>(&self, operation: impl FnOnce(&mut State,u64,u64,u64)->Result<T,Error>) -> Result<T,Error> {
        let entry = self.pairs.get().map(|_| self.clock.now_ns()).unwrap_or(0);
        let mut state = self.state.lock().map_err(|_| "coordinator lock poisoned")?;
        let acquired=self.pairs.get().map(|_|self.clock.now_ns()).unwrap_or(0);
        if state.failed {
            return Err("coordinator failed");
        }
        let now = self.clock.now_ns();
        if state.last_clock.is_some_and(|last| now < last) {
            state.failed = true;
            return Err("clock regressed");
        }
        state.last_clock = Some(now);
        if state.diagnostic.is_some() {
            if let Some(origin) = state.origin {
                let outstanding = state.outstanding;
                state
                    .diagnostic
                    .as_mut()
                    .unwrap()
                    .advance(now - origin, outstanding);
            }
        }
        let result = operation(&mut state, now, entry, acquired);
        if result.is_err() {
            state.failed = true;
        }
        result
    }
    pub(crate) fn enable_pairs(&self) -> Result<(),Error> {
        let s=self.state.lock().map_err(|_| "pairs lock")?;
        if s.origin.is_some() || s.ready.iter().any(|v|*v) || self.config.groups!=1 || self.config.streams_per_group!=8 || self.config.max_outstanding!=1 || self.config.duration_ns!=20_000_000_000 || self.config.window_ns!=boundary_pairs::WINDOW {return Err("pairs require 20s/8streams/depth1")}
        self.pairs.set(Trace::new(2000,8)?).map_err(|_|"pairs already enabled")
    }
    pub(crate) fn pairs(&self)->Option<&Trace>{self.pairs.get()}
    pub(crate) fn status_at(&self, target:u64,p:usize)->(Status,u64) {
        let entry=self.pairs.get().map(|_|self.clock.now_ns()).unwrap_or(0);
        let state=self.state.lock().unwrap_or_else(|e|e.into_inner());
        let acquired=self.pairs.get().map(|_|self.clock.now_ns()).unwrap_or(0);
        let result=self.status_locked(&state);drop(state);
        if acquired>=target {if let Some(t)=self.pairs.get(){t.status(target,p,entry,acquired)}}(result,acquired)
    }
    pub(crate) fn enable_diagnostics(&self) -> Result<(), Error> {
        self.change(|s, _| {
            if s.ready.iter().any(|v| *v) || s.diagnostic.is_some() {
                return Err("diagnostics must be enabled once before readiness");
            }
            s.diagnostic = Some(Diagnostics::new(s.partitions.len()));
            Ok(())
        })
    }
    pub(crate) fn enable_correlation(&self) -> Result<(), Error> {
        if self.config.groups != 1
            || self.config.streams_per_group != 8
            || self.config.max_outstanding != 1
            || self.config.rate_numerator != 16000
            || self.config.rate_denominator != 1
            || self.config.duration_ns != 20_000_000_000
        {
            return Err("correlation requires fixed20s eight-stream envelope");
        }
        self.change(|s, _| {
            if s.ready.iter().any(|x| *x) {
                return Err("correlation before readiness only");
            }
            let d = s
                .diagnostic
                .as_mut()
                .ok_or("correlation requires diagnostics")?;
            if d.correlation.is_some() {
                return Err("correlation already enabled");
            }
            d.correlation = Some(nbsr_transport::benchmark_correlation::Client::new(4096));
            Ok(())
        })
    }
    pub(crate) fn enable_edges(&self)->Result<(),Error> {
        self.change(|s,_| {
            if s.ready.iter().any(|x|*x) {return Err("edges before readiness only")}
            let c=s.diagnostic.as_mut().and_then(|d|d.correlation.as_mut()).ok_or("edges require correlation")?;
            c.enable_edges();Ok(())
        })
    }
    pub(crate) fn edges_json(&self,run:&str)->Result<String,Error> {
        let s=self.state.lock().map_err(|_|"edge state lock")?;
        let c=s.diagnostic.as_ref().and_then(|d|d.correlation.as_ref()).ok_or("edges require correlation")?;
        c.edge_retention.as_ref().ok_or("edges disabled")?.json(run,s.origin.ok_or("no origin")?)
    }
    pub(crate) fn correlation_json(&self, run: &str) -> Result<String, Error> {
        {
            let s = self.state.lock().map_err(|_| "correlation lock")?;
            let c=s.diagnostic.as_ref().and_then(|d|d.correlation.as_ref()).ok_or("correlation disabled")?;
            let mut json=c.json(run);
            if let Some(t)=self.pairs.get(){
                let pairs=t.json(&c.omission_window_starts())?;
                let extension=format!(",\"boundary_pairs\":{pairs}");
                if json.len()+extension.len()<=nbsr_transport::benchmark_correlation::CLIENT_OUTPUT_CAP {
                    json.pop();json.push_str(&extension);json.push('}');
                } else {
                    let omitted=",\"boundary_pairs\":{\"status\":\"OMITTED_OUTPUT_CAP\"}";
                    if json.len()+omitted.len()<=nbsr_transport::benchmark_correlation::CLIENT_OUTPUT_CAP{json.pop();json.push_str(omitted);json.push('}');}
                    // Preserve the original correlation evidence even if no extension fits.
                }
            }
            Ok(json)
        }
    }

    pub(crate) fn observe_wake(
        &self,
        deadline: u64,
        observed: u64,
        task: bool,
    ) -> Result<(), Error> {
        self.observe_wake_at(deadline,observed,task,None)
    }
    pub(crate) fn observe_wake_at(&self,deadline:u64,observed:u64,task:bool,partition:Option<usize>)->Result<(),Error>{
        self.change_observed(|s, now, entry, acquired| {
            if let (Some(t),Some(p))=(self.pairs.get(),partition){t.wake_lock(deadline,p,entry,acquired)}
            // A timer may finish concurrently with final publication. Ignore late observations.
            if !s.sealed && s.origin.is_some() {
                if let Some(d) = &mut s.diagnostic {
                    let delay = observed
                        .checked_sub(deadline)
                        .ok_or("wake before deadline")?;
                    d.window.wake_recording_delay.record(
                        now.checked_sub(observed)
                            .ok_or("wake observation in future")?,
                    );
                    if task {
                        d.window.task_wake.record(delay);
                    } else {
                        d.window.timer_wake.record(delay);
                    }
                }
            }
            Ok(())
        })
    }
    pub(crate) fn split_rows(&self) -> Vec<[u64;10]> {
        let rows=self.service_rows();
        let state=self.state.lock().unwrap();
        rows.iter().map(|r|{
            let mut v=state.split[r[0] as usize-1];
            v[0]=r[0];
            v
        }).collect()
    }
    pub(crate) fn service_rows(&self) -> Vec<[u64;10]> {
        let mut rows=self.state.lock().unwrap().service.clone();
        for (i,row) in rows.iter_mut().enumerate(){row[0]=i as u64+1;}
        rows.sort_unstable_by_key(|r|(r[1],std::cmp::Reverse(r[5]),r[0]));
        rows.truncate(24);
        rows
    }
    pub(crate) fn tail_windows(&self) -> Vec<[[u64;2];3]> {
        self.state.lock().unwrap().collector.tail()
    }
    pub(crate) fn missed_intervals(&self) -> Vec<Vec<[u64;3]>> {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.partitions.iter().map(|p| p.pacer.gaps.clone()).collect()
    }
    pub(crate) fn status(&self) -> Status {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.status_locked(&state)
    }
    fn status_locked(&self,state:&State)->Status {
        let failed = state.failed || self.state.is_poisoned();
        Status {
            origin_ns: state.origin,
            deadline_ns: state.deadline,
            failed,
            postflight_allowed: state.published && !failed,
            all_groups_drained: state.origin.is_some() && state.drained.iter().all(|value| *value),
            sealed: state.sealed,
        }
    }
    pub(crate) fn fail(&self) {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).failed = true;
    }
    pub(crate) fn ready(&self, group: usize) -> Result<(), Error> {
        self.change(|s, now| {
            let ready = s.ready.get_mut(group).ok_or("unknown group")?;
            if *ready || s.sealed {
                return Err("duplicate readiness");
            }
            *ready = true;
            if s.ready.iter().all(|v| *v) {
                s.deadline = Some(
                    now.checked_add(self.config.duration_ns)
                        .ok_or("deadline overflow")?,
                );
                s.origin = Some(now);
                if let Some(t)=self.pairs.get(){t.set_origin(now)}
            }
            Ok(())
        })
    }
    pub(crate) fn next(&self, partition: usize) -> Result<Action, Error> {
        self.change_observed(|s, now, entry, acquired| {
            if s.sealed || partition >= s.partitions.len() {
                return Err("invalid partition state");
            }
            let Some(origin) = s.origin else {
                return Ok(Action::AwaitReady);
            };
            if s.drained[partition % self.config.groups] {
                return Err("group already drained");
            }
            let elapsed = now.checked_sub(origin).ok_or("clock before origin")?;
            let p = &mut s.partitions[partition];
            if p.pending {
                return Err("write still pending");
            }
            let outstanding = p
                .issued
                .checked_sub(p.completed)
                .ok_or("completion mismatch")?;
            if let Some(d) = &mut s.diagnostic {
                d.boundary(
                    partition,
                    elapsed,
                    &p.pacer,
                    p.pending,
                    outstanding == self.config.max_outstanding as u64,
                )?;
            }
            let counts = p.pacer.advance(elapsed)?;
            if let Some(d) = &mut s.diagnostic {
                d.expired(
                    partition,
                    counts.missed,
                    p.pending,
                    outstanding == self.config.max_outstanding as u64,
                );
            }
            if outstanding < self.config.max_outstanding as u64 && p.pacer.reserve(elapsed)? {
                p.pending = true;
                if !s.service.is_empty() {p.timing[0]=elapsed;}
                if let Some(t)=self.pairs.get(){t.permit_at(now,partition,entry,acquired,self.clock.now_ns())}
                if let Some(d) = &mut s.diagnostic {
                    d.reserved(partition, now);
                    if let Some(c) = &mut d.correlation { c.permit_at(partition, elapsed, elapsed / self.config.window_ns * self.config.window_ns); }
                }
                return Ok(Action::Permit);
            }
            if outstanding > 0 {
                if outstanding == self.config.max_outstanding as u64 {
                    if let Some(d) = &mut s.diagnostic {
                        d.window.read_at_capacity = d
                            .window
                            .read_at_capacity
                            .checked_add(1)
                            .ok_or("diagnostic count overflow")?;
                    }
                }
                return Ok(Action::Read);
            }
            if elapsed >= self.config.duration_ns {
                return Ok(Action::Draining);
            }
            let next = (u128::from(elapsed / self.config.window_ns) + 1)
                * u128::from(self.config.window_ns);
            let next = next.min(u128::from(self.config.duration_ns)) as u64;
            Ok(Action::WaitUntil(
                origin.checked_add(next).ok_or("wake deadline overflow")?,
            ))
        })
    }
    pub(crate) fn issued(&self, partition: usize) -> Result<(), Error> {
        self.issued_key(partition, None)
    }
    pub(crate) fn issued_key(
        &self,
        partition: usize,
        key: Option<nbsr_transport::benchmark_correlation::Key>,
    ) -> Result<(), Error> {
        self.change(|s, now| {
            if s.sealed {
                return Err("measurement sealed");
            }
            let p = s.partitions.get_mut(partition).ok_or("unknown partition")?;
            if !p.pending {
                return Err("write without reservation");
            }
            if let Some(d) = &mut s.diagnostic {
                d.boundary(
                    partition,
                    now - s.origin.ok_or("not started")?,
                    &p.pacer,
                    p.pending,
                    p.issued - p.completed == self.config.max_outstanding as u64,
                )?;
            }
            p.issued = p.issued.checked_add(1).ok_or("issued overflow")?;
            p.pending = false;
            if !s.service.is_empty() {p.timing[1]=now-s.origin.ok_or("not started")?;}
            if let Some(d) = &mut s.diagnostic {
                d.issued(partition, now);
                if let Some(c) = &mut d.correlation {
                    if let Some(key) = key {
                        c.issue_at(partition, key, now - s.origin.ok_or("not started")?);
                    }
                }
                if p.issued - p.completed == self.config.max_outstanding as u64 {
                    d.full_partitions += 1;
                }
            }
            s.outstanding = s.outstanding.checked_add(1).ok_or("outstanding overflow")?;
            s.max_outstanding = s.max_outstanding.max(s.outstanding);
            Ok(())
        })
    }
    pub(crate) fn completed(&self, partition: usize, latency_ns: u64) -> Result<(), Error> {
        self.completed_observed(partition, latency_ns, None)
    }
    // Times share this coordinator's monotonic clock. Read return is not wire arrival.
    pub(crate) fn completed_observed(
        &self,
        partition: usize,
        latency_ns: u64,
        stages: Option<(u64, u64)>,
    ) -> Result<(), Error> {
        self.completed_read(partition, latency_ns, stages, None)
    }
    pub(crate) fn completed_read(
        &self,
        partition: usize,
        latency_ns: u64,
        stages: Option<(u64, u64)>,
        read: Option<([nbsr_transport::benchmark_read_observer::Phase; 3], u64)>,
    ) -> Result<(), Error> {
        self.completed_read_edges(partition,latency_ns,stages,read,None)
    }
    pub(crate) fn completed_read_edges(&self,partition:usize,latency_ns:u64,
        stages:Option<(u64,u64)>,read:Option<([nbsr_transport::benchmark_read_observer::Phase;3],u64)>,
        edges:Option<[nbsr_transport::benchmark_read_observer::Edges;3]>) -> Result<(),Error> {
        let entered = stages.map(|_| self.clock.now_ns());
        self.change(|s, now| {
            if s.sealed {
                return Err("measurement sealed");
            }
            let p = s.partitions.get_mut(partition).ok_or("unknown partition")?;
            if p.completed >= p.issued {
                return Err("completion without issue");
            }
            if let Some((read, validated)) = stages {
                let entry = entered.ok_or("missing stage entry")?;
                let origin = s.origin.ok_or("not started")?;
                if read < origin || read > validated || validated > entry || entry > now {
                    return Err("invalid completion stage order");
                }
                let d = s.diagnostic.as_mut().ok_or("stages require diagnostics")?;
                d.window.completion_stage_count = d
                    .window
                    .completion_stage_count
                    .checked_add(1)
                    .ok_or("stage overflow")?;
                d.window.read_to_validation_max_ns =
                    d.window.read_to_validation_max_ns.max(validated - read);
                d.window.validation_to_call_max_ns =
                    d.window.validation_to_call_max_ns.max(entry - validated);
                d.window.completion_lock_max_ns = d.window.completion_lock_max_ns.max(now - entry);
                let elapsed = now - origin;
                let boundary = if elapsed >= self.config.duration_ns {
                    self.config.duration_ns
                } else {
                    elapsed / self.config.window_ns * self.config.window_ns
                };
                if read - origin < boundary {
                    d.window.read_return_before_boundary = d
                        .window
                        .read_return_before_boundary
                        .checked_add(1)
                        .ok_or("stage overflow")?;
                }
            }
            if let Some(d) = &mut s.diagnostic {
                d.boundary(
                    partition,
                    now - s.origin.ok_or("not started")?,
                    &p.pacer,
                    p.pending,
                    p.issued - p.completed == self.config.max_outstanding as u64,
                )?;
                if p.issued - p.completed == self.config.max_outstanding as u64 {
                    d.full_partitions -= 1;
                }
                if let Some(c) = &mut d.correlation {
                    let timing = if c.needs_timing(partition) {
                        match (stages, entered, read) {
                            (Some((returned, validated)), Some(entry), Some((phases, residual))) => {
                                let origin = s.origin.ok_or("not started")?;
                                Some(nbsr_transport::benchmark_correlation::ClientTiming {
                                    read: returned-origin, validated: validated-origin,
                                    entry: entry-origin, completion_observed: now-origin,
                                    response: latency_ns, residual, phases: phases.map(|p|p.values()),
                                })
                            }
                            _ => None,
                        }
                    } else { None };
                    c.preceding_completion(partition, now - s.origin.ok_or("not started")?, stages.map(|(r,_)| r - s.origin.unwrap()), latency_ns);
                    if c.edge_retention.is_some() {
                        let returned=stages.ok_or("edges require read timestamp")?.0;
                        c.capture_edges(partition,returned.checked_sub(s.origin.ok_or("no origin")?).ok_or("edge clock origin")?,edges);
                    }
                    c.complete_observed(partition, timing);
                }
                d.window.response.record(latency_ns);
                if let Some((phases, residual)) = read {
                    d.window.read_count += 1;
                    for (target, phase) in d.window.read_phases.iter_mut().zip(phases) {
                        target.merge(phase);
                    }
                    if phases.iter().all(|p| p.covered == 1) {
                        d.window.read_complete += 1;
                        d.window.read_residual_max_ns = d.window.read_residual_max_ns.max(residual);
                    }
                }
            }
            p.completed = p.completed.checked_add(1).ok_or("completed overflow")?;
            if !s.service.is_empty() {
                if stages.is_none() {
                    if let Some(e) = edges.as_ref() {
                        if let Some(row)=s.split.get_mut((p.timing[0]/10_000_000) as usize) {
                            split_sample(row,&e[0]);
                        }
                    }
                }
                quinn::timing92::complete93(partition,(p.timing[0]/10_000_000) as usize,latency_ns);
                observe_service(&mut s.service,&mut p.timing,now-s.origin.ok_or("not started")?);
            }
            s.outstanding = s
                .outstanding
                .checked_sub(1)
                .ok_or("outstanding underflow")?;
            s.collector
                .record_at(partition % self.config.groups, latency_ns, now - s.origin.ok_or("not started")?)
        })
    }
    pub(crate) fn drained(&self, group: usize) -> Result<(), Error> {
        self.change(|s, now| {
            if group >= self.config.groups || s.sealed || s.drained[group] {
                return Err("invalid drain");
            }
            if now < s.deadline.ok_or("not started")? {
                return Err("issuing still open");
            }
            if s.partitions
                .iter()
                .skip(group)
                .step_by(self.config.groups)
                .any(|p| p.pending || p.issued != p.completed)
            {
                return Err("outstanding work");
            }
            s.drained[group] = true;
            Ok(())
        })
    }
    pub(crate) fn snapshot(
        &self,
        final_window: bool,
        replacement: Option<Vec<u64>>,
    ) -> Result<Snapshot, Error> {
        self.change(|s, now| {
            if s.sealed || (final_window && !s.drained.iter().all(|v| *v)) {
                return Err("invalid final state");
            }
            let end = now
                .checked_sub(s.origin.ok_or("not started")?)
                .ok_or("clock before origin")?;
            if end <= s.last_end {
                return Err("empty snapshot interval");
            }
            let mut groups = vec![Counts::default(); self.config.groups];
            let mut max_lateness = 0;
            for (id, p) in s.partitions.iter_mut().enumerate() {
                if let Some(d) = &mut s.diagnostic {
                    d.boundary(
                        id,
                        end,
                        &p.pacer,
                        p.pending,
                        p.issued - p.completed == self.config.max_outstanding as u64,
                    )?;
                }
                let c = p.pacer.advance(end)?;
                if let Some(d) = &mut s.diagnostic {
                    d.expired(
                        id,
                        c.missed,
                        p.pending,
                        p.issued - p.completed == self.config.max_outstanding as u64,
                    );
                }
                max_lateness = max_lateness.max(c.max_reservation_lateness_ns);
                groups[id % self.config.groups].add(Counts {
                    offered: c.offered,
                    reserved: c.reserved,
                    missed: c.missed,
                    unreserved_current: c.unreserved_current,
                    issued: p.issued,
                    completed: p.completed,
                })?;
            }
            let mut totals = Counts::default();
            for group in &groups {
                totals.add(*group)?;
            }
            let collector = s.collector.status()?;
            if !collector.evidence_valid || collector.overflow_count != 0 {
                return Err("invalid sampled evidence");
            }
            let window = s.collector.take_window(replacement)?;
            if collector.completed != window.completed
                || collector.retained_samples != window.latency_samples_ns.len()
                || window
                    .group_completed
                    .iter()
                    .try_fold(0_u64, |sum, count| sum.checked_add(*count))
                    != Some(window.completed)
            {
                return Err("collector snapshot mismatch");
            }
            let phase = if end <= self.config.duration_ns {
                Phase::Steady
            } else if s.last_end >= self.config.duration_ns {
                Phase::Drain
            } else {
                Phase::Mixed
            };
            s.index = s.index.checked_add(1).ok_or("window index overflow")?;
            let snapshot = Snapshot {
                diagnostic: s.diagnostic.as_mut().map(|d| d.take(totals.missed)),
                window_index: s.index,
                start_ns: s.last_end,
                end_ns: end,
                issue_deadline_ns: self.config.duration_ns,
                phase,
                totals,
                groups,
                sample_count: window.latency_samples_ns.len(),
                latency_samples_ns: window.latency_samples_ns,
                sample_stride: self.config.sample_stride,
                sample_capacity: window.sample_capacity,
                // take_window fails after any collector overflow; no invalid
                // prefix can be published as a valid zero-overflow snapshot.
                sample_overflow_count: collector.overflow_count,
                max_outstanding_observed: s.max_outstanding,
                max_reservation_lateness_ns: max_lateness,
            };
            s.last_end = end;
            s.sealed = final_window;
            Ok(snapshot)
        })
    }
    pub(crate) fn published_final(&self, index: u64) -> Result<(), Error> {
        self.change(|s, _| {
            if !s.sealed || s.published || index != s.index {
                return Err("invalid publication");
            }
            s.published = true;
            Ok(())
        })
    }
    pub(crate) fn group_guard(self: &Arc<Self>, group: usize) -> Result<GroupGuard<C>, Error> {
        self.change(|s, _| {
            let claimed = s.guards.get_mut(group).ok_or("unknown group")?;
            if *claimed || s.ready[group] {
                return Err("guard already claimed or late");
            }
            *claimed = true;
            Ok(GroupGuard {
                run: Arc::clone(self),
                finished: false,
            })
        })
    }
}
pub(crate) struct GroupGuard<C: Clock> {
    run: Arc<PacedRun<C>>,
    finished: bool,
}
impl<C: Clock> GroupGuard<C> {
    pub(crate) fn finish(mut self) -> Result<(), Error> {
        if !self.run.status().postflight_allowed {
            return Err("postflight not allowed");
        }
        self.finished = true;
        Ok(())
    }
}
impl<C: Clock> Drop for GroupGuard<C> {
    fn drop(&mut self) {
        if !self.finished {
            self.run.fail();
        }
    }
}

#[cfg(test)] #[path="coordinator_edge_tests.rs"] mod coordinator_edge_tests;


// Per issue window. Only attribute a pending -> wake -> ready sequence with
// ordered timestamps. Multi-poll, coalesced and unavailable traces stay separate.
fn split_sample(row: &mut [u64;10], e: &nbsr_transport::benchmark_read_observer::Edges) {
    let [a,b,c] = [e.events[0],e.events[1],e.events[2]];
    if (e.covered,e.invalid,e.overflow,e.len) != (1,0,0,3)
        || (a[0],b[0],c[0]) != (1,3,2)
        || !(e.start<=a[2] && a[2]<=a[3] && a[3]<=b[2] && b[2]<=b[3]
            && b[3]<=c[2] && c[2]<=c[3] && c[3]<=e.end) {
        row[2]+=1;
        return;
    }
    let wait=b[2]-a[3];
    let resume=c[2]-b[2];
    row[1]+=1;
    row[3]+=wait;
    row[4]+=resume;
    row[5]=row[5].max(wait);
    row[6]=row[6].max(resume);
    if e.end-e.start>row[7] {
        row[7]=e.end-e.start;
        row[8]=wait;
        row[9]=resume;
    }
}

#[test]
fn sphere_credit_setup_separates_wake_and_poll() {
    let mut row=[0;10];
    let mut e=nbsr_transport::benchmark_read_observer::Edges::default();
    e.covered=1;
    e.end=120;
    e.len=3;
    e.events[..3].copy_from_slice(&[[1,1,1,5],[3,1,95,99],[2,2,110,119]]);
    split_sample(&mut row,&e);
    assert_eq!(row,[0,1,0,90,15,90,15,120,90,15]);
    e.events[1][2]=4;
    split_sample(&mut row,&e);
    e.len=4;
    split_sample(&mut row,&e);
    split_sample(&mut row,&Default::default());
    assert_eq!(row,[0,1,3,90,15,90,15,120,90,15]);
}

fn observe_service(rows:&mut [[u64;10]],timing:&mut [u64;3],end:u64) {
    let [start,issue,previous]=*timing;
    let index=start/10_000_000;
    if let Some(row)=rows.get_mut(index as usize) {
        let write=issue.saturating_sub(start);
        let response=end.saturating_sub(issue);
        let gap=start.saturating_sub(previous.max(index*10_000_000));
        row[1]+=1;
        row[2]+=write;
        row[3]+=response;
        row[4]=row[4].max(write);
        row[5]=row[5].max(response);
        row[6]+=gap;
        row[7]=row[7].max(gap);
        row[8]+=u64::from(end>=(index+1)*10_000_000);
        row[9]+=u64::from(response>=500_000);
    }
    timing[2]=end;
}
#[test]
fn sphere_credit_setup_service_windows_preserve_issue_bucket() {
    let mut rows=[[0;10];2];
    let mut timing=[9_900_000,9_901_000,9_899_000];
    observe_service(&mut rows,&mut timing,10_401_000);
    assert_eq!(rows[0],[0,1,1000,500000,1000,500000,1000,1000,1,1]);
    timing[0]=10_402_000;
    timing[1]=10_404_000;
    observe_service(&mut rows,&mut timing,10_604_000);
    observe_service(&mut rows,&mut [10_010_000,10_011_000,8_000_000],10_012_000);
    assert_eq!(rows[1],[0,2,3000,201000,2000,200000,11000,10000,0,0]);
}
