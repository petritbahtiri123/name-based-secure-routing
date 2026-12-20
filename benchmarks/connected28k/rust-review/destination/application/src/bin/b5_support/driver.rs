//! Explicit paced benchmark driver, shared by Direct and NBSR harnesses only.
#[path="origin_record.rs"] mod origin_record;
#[path = "coordinator.rs"]
pub(crate) mod coordinator;
#[path = "paced.rs"]
pub(crate) mod paced;
#[path = "runtime.rs"]
pub(crate) mod runtime;

pub(crate) use coordinator::Action;
use coordinator::{Clock, Config, Counts, Phase, Snapshot};
use runtime::{AsyncRun, InstantClock};
#[cfg(test)]
#[path = "allocation_contract_tests.rs"]
mod allocation_contract_tests;
use std::collections::BTreeMap;
use std::io::Write;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

#[path="timer_affinity.rs"]
mod timer_affinity;
type Error = &'static str;
pub(crate) type OwnershipObserver =
    Arc<dyn Fn(u64, &'static str) -> std::io::Result<()> + Send + Sync>;
const NS: u64 = 1_000_000_000;
#[path="wake.rs"]
mod wake;
const WINDOW: u64 = 10_000_000;
const STRIDE: u64 = 64;

#[derive(Clone)]
pub(crate) struct DriverConfig {
    pub(crate) groups: usize,
    pub(crate) streams: usize,
    pub(crate) depth: usize,
    pub(crate) payload: u64,
    pub(crate) numerator: u64,
    pub(crate) denominator: u64,
    pub(crate) duration_ns: u64,
    pub(crate) progress_ns: u64,
    pub(crate) sample_capacity: usize,
}

fn number(value: &str) -> Result<u64, Error> {
    if value.is_empty() || !value.bytes().all(|c| c.is_ascii_digit()) {
        return Err("expected unsigned decimal integer");
    }
    value.parse().map_err(|_| "integer overflow")
}
fn seconds(value: &str) -> Result<u64, Error> {
    let (whole, fraction) = value.split_once('.').unwrap_or((value, ""));
    if fraction.len() > 9 || (!fraction.is_empty() && !fraction.bytes().all(|c| c.is_ascii_digit()))
    {
        return Err("invalid exact seconds");
    }
    let fraction = if fraction.is_empty() {
        0
    } else {
        number(fraction)? * 10_u64.pow(9 - fraction.len() as u32)
    };
    number(whole)?
        .checked_mul(NS)
        .and_then(|v| v.checked_add(fraction))
        .ok_or("duration overflow")
}

pub(crate) fn prepare(
    args: impl IntoIterator<Item = String>,
) -> Result<Option<Arc<Driver>>, Error> {
    let args: Vec<String> = args.into_iter().collect();
    if !args.iter().any(|s| s.starts_with("--b5-")) {
        return Ok(None);
    }
    let known = [
        "--b5-origin-record",
        "--b5-diagnostics",
        "--b5-boundary-pairs",
        "--b5-runtime-cpu-clock",
        "--b5-timer-cpu",
        "--b5-rate-numerator",
        "--b5-rate-denominator",
        "--p2a-groups",
        "--p2a-streams",
        "--p2a-outstanding-per-stream",
        "--payload-bytes",
        "--p2a-duration-seconds",
        "--p2a-progress-seconds",
        "--p2a-runtime-workers",
        "--p2a-cooldown-seconds",
        "--lifecycle",
    ];
    let mut values = BTreeMap::new();
    for (index, flag) in args.iter().enumerate() {
        if flag.starts_with("--lifecycle-")
            || [
                "--offered-rate",
                "--b4-admission-rate",
                "--p2a-counter-control",
                "--p2a-operations-per-stream",
            ]
            .contains(&flag.as_str())
        {
            return Err("paced mode conflicts with selected workload");
        }
        if flag.starts_with("--b5-") && !known.contains(&flag.as_str()) {
            return Err("unknown paced flag");
        }
        if known.contains(&flag.as_str()) {
            let value = args
                .get(index + 1)
                .filter(|v| !v.starts_with("--"))
                .ok_or("missing paced argument")?;
            if values.insert(flag.as_str(), value.as_str()).is_some() {
                return Err("duplicate paced argument");
            }
        }
    }
    let required = |key| {
        values
            .get(key)
            .copied()
            .ok_or("required paced argument absent")
    };
    let numerator = number(required("--b5-rate-numerator")?)?;
    let denominator = number(required("--b5-rate-denominator")?)?;
    let groups = number(values.get("--p2a-groups").copied().unwrap_or("1"))?;
    let streams = number(required("--p2a-streams")?)?;
    let depth = number(
        values
            .get("--p2a-outstanding-per-stream")
            .copied()
            .unwrap_or("1"),
    )?;
    let payload = number(required("--payload-bytes")?)?;
    let duration_ns = seconds(required("--p2a-duration-seconds")?)?;
    let progress_ns = seconds(required("--p2a-progress-seconds")?)?;
    if numerator == 0
        || denominator == 0
        || !matches!(groups, 1 | 2 | 4)
        || !(1..=64).contains(&streams)
        || !(1..=64).contains(&depth)
        || !matches!(payload, 1024 | 16384)
        || duration_ns == 0
        || duration_ns > 7200 * NS
        || !(NS..=60 * NS).contains(&progress_ns)
        || number(values.get("--p2a-runtime-workers").copied().unwrap_or("1"))? != 1
        || values.get("--lifecycle").is_some_and(|v| *v != "warm")
        || seconds(values.get("--p2a-cooldown-seconds").copied().unwrap_or("0"))? != 0
    {
        return Err("unsupported paced workload");
    }
    let denom = u128::from(denominator)
        .checked_mul(u128::from(NS))
        .ok_or("rate overflow")?;
    let budget = u128::from(numerator)
        .checked_mul(u128::from(duration_ns))
        .ok_or("rate overflow")?
        / denom;
    u64::try_from(budget).map_err(|_| "complete offered budget overflow")?;
    let span = progress_ns
        .checked_mul(2)
        .and_then(|v| v.checked_add(WINDOW))
        .ok_or("sample span overflow")?;
    let offered = u128::from(numerator)
        .checked_mul(u128::from(span))
        .ok_or("sample budget overflow")?
        .div_ceil(denom);
    let bound = offered
        .checked_add(u128::from(groups * streams))
        .and_then(|v| v.checked_add(u128::from(groups * streams * depth)))
        .ok_or("sample bound overflow")?;
    let capacity = bound
        .div_ceil(u128::from(STRIDE))
        .checked_add(1)
        .ok_or("sample carry overflow")?;
    let config = DriverConfig {
        groups: groups as usize,
        streams: streams as usize,
        depth: depth as usize,
        payload,
        numerator,
        denominator,
        duration_ns,
        progress_ns,
        sample_capacity: usize::try_from(capacity).map_err(|_| "sample capacity overflow")?,
    };
    let diagnostic = match values.get("--b5-diagnostics").copied().unwrap_or("0") {
        "0" => false,
        "1" => true,
        _ => return Err("diagnostics must be 0 or 1"),
    };
    let driver = Driver::from_config(config)?;
    match values.get("--b5-origin-record").copied().unwrap_or("0") {
        "0" => {},
        "1" => {
            if !cfg!(target_os="linux") {return Err("origin record requires Linux")}
            driver.origin_record.store(true, Ordering::Relaxed);
        },
        _ => return Err("origin record must be 0 or 1"),
    }
    if diagnostic {
        driver.run.enable_diagnostics()?;
        driver.diagnostic.store(true, Ordering::Relaxed);
    }
    if let Some(out) = nbsr_transport::benchmark_correlation::Output::from_env()? {
        if !diagnostic || payload != 1024 {
            return Err("correlation requires diagnostics and 1024-byte payloads");
        }
        driver.run.enable_correlation()?;
        *driver.correlation.lock().map_err(|_| "correlation lock")? = Some(out);
    }
    let edge_path=match std::env::var("NBSR_READ_EDGES_FILE") {
        Ok(v)=>Some(v),Err(std::env::VarError::NotPresent)=>None,Err(_)=>return Err("invalid edge path encoding")};
    if let Some(path)=edge_path {
        let c=driver.correlation.lock().map_err(|_|"correlation lock")?;
        let c=c.as_ref().ok_or("edges require correlation")?;
        let path=std::path::PathBuf::from(path);
        if !path.is_absolute() || path.exists() || path==c.path {return Err("invalid edge output path")}
        driver.run.enable_edges()?;
        *driver.edge_output.lock().map_err(|_|"edge output lock")?=Some(nbsr_transport::benchmark_correlation::Output{run:c.run.clone(),path});
        driver.edges_enabled.store(true,Ordering::Relaxed);
    }
    #[cfg(not(feature = "benchmark-recv-trace"))]
    if std::env::var_os("NBSR_SOCKET_TRACE_FILE").is_some() { return Err("socket trace feature unavailable"); }
    #[cfg(feature = "benchmark-recv-trace")]
    if std::env::var_os("NBSR_SOCKET_TRACE_FILE").is_some() && std::env::var_os("NBSR_FRAME_TRACE_FILE").is_none() { return Err("socket trace requires frame trace"); }
    #[cfg(feature = "benchmark-frame-trace")]
    if let Some(path) = std::env::var_os("NBSR_FRAME_TRACE_FILE") {
        let correlation = driver.correlation.lock().map_err(|_|"correlation lock")?;
        let correlation = correlation.as_ref().ok_or("frame trace requires correlation")?;
        let path = std::path::PathBuf::from(path);
        if !driver.edges_enabled.load(Ordering::Relaxed) || groups != 1 || streams != 8 || depth != 1 || payload != 1024
            || !path.is_absolute() || path.exists() || path == correlation.path {
            return Err("frame trace requires the fixed diagnostic profile and fresh output");
        }
        let edge = driver.edge_output.lock().map_err(|_|"edge output lock")?;
        if edge.as_ref().is_none_or(|v| v.path == path) { return Err("frame trace path conflicts with edge output"); }
        let trace_clock = driver.trace_clock();
        let trace = crate::trace_frames::Capture::new(Arc::new(move || trace_clock.now_ns()), 500_000)?;
        #[cfg(feature = "benchmark-recv-trace")]
        let socket_path = if let Some(socket_path)=std::env::var_os("NBSR_SOCKET_TRACE_FILE") {
            let socket_path=std::path::PathBuf::from(socket_path);
            if !socket_path.is_absolute() || socket_path.exists() || socket_path==path || socket_path==correlation.path || edge.as_ref().is_none_or(|v| v.path==socket_path) || socket_path.parent()!=path.parent() {
                return Err("invalid socket trace output path");
            }
            Some(socket_path)
        } else { None };
        tracing::subscriber::set_global_default(Arc::clone(&trace)).map_err(|_|"trace subscriber already installed")?;
        #[cfg(feature = "benchmark-recv-trace")]
        if let Some(socket_path)=socket_path {
            trace.enable_socket_diagnostic();
            *driver.socket_output.lock().map_err(|_|"socket output lock")?=Some(socket_path);
            quinn::nbsr_set_receive_trace(true);
        }
        *driver.frame_trace.lock().map_err(|_|"frame trace lock")? = Some((trace,correlation.run.clone(),path));
    }
    match values.get("--b5-boundary-pairs").copied().unwrap_or("0") {
        "0"=>{},
        "1"=>{if !diagnostic || driver.correlation.lock().map_err(|_|"correlation lock")?.is_none(){return Err("pairs require diagnostics/correlation output")};driver.run.enable_pairs()?;},
        _=>return Err("boundary pairs must be 0 or 1"),
    }
    match values.get("--b5-runtime-cpu-clock").copied().unwrap_or("0") {
        "0"=>{},
        "1"=>{if !cfg!(target_os="linux") || groups!=1{return Err("runtime CPU clock requires one Linux runtime")};driver.run.pairs().ok_or("runtime CPU clock requires boundary pairs")?.enable_cpu()?;},
        _=>return Err("runtime CPU clock must be 0 or 1"),
    }
    if let Some(cpu)=timer_affinity::parse(values.get("--b5-timer-cpu").copied())? {
        if driver.run.pairs().is_none(){return Err("timer affinity requires boundary pairs")}
        driver.timer_cpu.store(cpu,Ordering::Relaxed);
    }
    #[cfg(not(feature="benchmark-recv-errors"))]
    if std::env::var_os("NBSR_RECV_ERRORS_FILE").is_some() || std::env::var_os("NBSR_RECV_ERRORS_RUN").is_some() { return Err("receive-error feature unavailable"); }
    #[cfg(feature="benchmark-recv-errors")]
    match (std::env::var_os("NBSR_RECV_ERRORS_FILE"),std::env::var("NBSR_RECV_ERRORS_RUN")) {
        (None,Err(std::env::VarError::NotPresent))=>{},
        (Some(path),Ok(run))=>{
            if groups!=1 || streams!=12 || depth!=1 || payload!=1024 {return Err("receive-error profile requires one group, twelve depth-one 1024-byte streams")}
            let identity=recv_error_output::process_identity()?;
            let clock=driver.clock.clone();
            let session=quinn::recv_errors::Session::new(&run,identity.0,identity.1,"b5-client-monotonic",Arc::new(move||Some(clock.now_ns())))?;
            let output=recv_error_output::Output::create(std::path::Path::new(&path),session.clone())?;
            quinn::recv_errors::install(session)?;
            *driver.recv_error_output.lock().map_err(|_|"receive-error output state")?=Some(output);
        },
        _=>return Err("receive-error output requires paired path and run identity"),
    }
    Ok(Some(driver))
}

struct FinalSummary {
    end: u64,
    counts_json: String,
    max_outstanding: u64,
}
pub(crate) struct Driver {
    pub(crate) run: Arc<AsyncRun<InstantClock>>,
    pub(crate) config: DriverConfig,
    clock: Arc<InstantClock>,
    started: AtomicBool,
    timer_cpu: std::sync::atomic::AtomicUsize,
    timer_tid: std::sync::atomic::AtomicU32,
    final_summary: Mutex<Option<FinalSummary>>,
    pacing_tick: tokio::sync::Notify,
    wakes: wake::Wake,
    parked79: [std::sync::atomic::AtomicU64;12],
    slept79: std::sync::atomic::AtomicUsize,
    diagnostic: AtomicBool,
    origin_record: AtomicBool,
    correlation: Mutex<Option<nbsr_transport::benchmark_correlation::Output>>,
    edge_output: Mutex<Option<nbsr_transport::benchmark_correlation::Output>>,
    edges_enabled: AtomicBool,
    #[cfg(feature="benchmark-recv-errors")]
    recv_error_output: Mutex<Option<recv_error_output::Output>>,
    #[cfg(feature = "benchmark-frame-trace")]
    frame_trace: Mutex<Option<(Arc<crate::trace_frames::Capture>, String, std::path::PathBuf)>>,
    #[cfg(feature = "benchmark-recv-trace")]
    socket_output: Mutex<Option<std::path::PathBuf>>,
}
impl Driver {
    pub(crate) fn from_config(config: DriverConfig) -> Result<Arc<Self>, Error> {
        let clock = Arc::new(InstantClock::new());
        let run = Arc::new(AsyncRun::new(
            Config {
                groups: config.groups,
                streams_per_group: config.streams,
                max_outstanding: config.depth,
                rate_numerator: config.numerator,
                rate_denominator: config.denominator,
                window_ns: WINDOW,
                duration_ns: config.duration_ns,
                sample_stride: STRIDE,
                sample_capacity: config.sample_capacity,
            },
            Arc::clone(&clock),
        )?);
        Ok(Arc::new(Self {
            run,
            config,
            clock,
            started: AtomicBool::new(false),
            timer_cpu: std::sync::atomic::AtomicUsize::new(usize::MAX),
            timer_tid: std::sync::atomic::AtomicU32::new(0),
            final_summary: Mutex::new(None),
            pacing_tick: tokio::sync::Notify::new(),
            wakes: wake::Wake::new(),
            parked79: std::array::from_fn(|_| std::sync::atomic::AtomicU64::new(0)),
            slept79: std::sync::atomic::AtomicUsize::new(0),
            diagnostic: AtomicBool::new(false),
            origin_record: AtomicBool::new(false),
            correlation: Mutex::new(None),
            edge_output: Mutex::new(None),
            edges_enabled: AtomicBool::new(false),
            #[cfg(feature="benchmark-recv-errors")]
            recv_error_output: Mutex::new(None),
            #[cfg(feature = "benchmark-frame-trace")]
            frame_trace: Mutex::new(None),
            #[cfg(feature = "benchmark-recv-trace")]
            socket_output: Mutex::new(None),
        }))
    }
    pub(crate) fn partition(&self, group: usize, stream: usize) -> Result<usize, Error> {
        if group >= self.config.groups || stream >= self.config.streams {
            return Err("unknown stream partition");
        }
        Ok(stream * self.config.groups + group)
    }
    pub(crate) fn failure_guard(self: &Arc<Self>) -> StreamFailureGuard {
        StreamFailureGuard {
            driver: Arc::clone(self),
            armed: true,
        }
    }
    pub(crate) fn read_observer(
        &self,
    ) -> Option<nbsr_transport::benchmark_read_observer::ReadObserver> {
        if !self.diagnostic.load(Ordering::Relaxed) {
            return None;
        }
        let clock = self.clock.clone();
        let mut observer=nbsr_transport::benchmark_read_observer::ReadObserver::new(
            Arc::new(move || clock.now_ns()),
            self.run.status().origin_ns.expect("measurement ready"),
            WINDOW,
            self.config.duration_ns,
        );
        if self.edges_enabled.load(Ordering::Relaxed) {observer.enable_edges();}
        Some(observer)
    }
    pub(crate) fn diagnostic_timestamp(&self) -> Option<u64> {
        self.diagnostic
            .load(Ordering::Relaxed)
            .then(|| self.clock.now_ns())
    }
    #[cfg(any(test, feature = "benchmark-frame-trace"))]
    pub(crate) fn trace_clock(&self) -> Arc<InstantClock> {
        Arc::clone(&self.clock)
    }
    #[cfg(feature = "benchmark-frame-trace")]
    pub(crate) fn frame_trace(&self) -> Option<Arc<crate::trace_frames::Capture>> {
        self.frame_trace.lock().expect("frame trace lock").as_ref().map(|entry| Arc::clone(&entry.0))
    }
    pub(crate) fn sample_time(&self, origin:u64) -> u64 {
        self.clock.now_ns().saturating_sub(origin)
    }
    pub(crate) fn wake_rows(&self, origin:u64) -> Vec<[u64;6]> {
        self.wakes.summary(origin)
    }
    pub(crate) async fn idle_until(&self, absolute_ns: u64) -> Result<(), Error> {
        self.idle_until_observed(absolute_ns,None).await
    }
    pub(crate) async fn idle_until_partition(&self, absolute_ns:u64,p:usize)->Result<(),Error>{
        if let Some(slot)=self.parked79.get(p) {
            slot.store(absolute_ns,Ordering::Release);
        }
        self.idle_until_observed(absolute_ns,Some(p)).await
    }
    pub(crate) fn slept79(&self)->usize { self.slept79.load(Ordering::Relaxed) }
    async fn idle_until_observed(&self,absolute_ns:u64,partition:Option<usize>)->Result<(),Error>{
        let pairs=self.run.pairs().zip(partition);
        let mut resume=pairs.map(|_|(self.clock.now_ns(),2));
        loop {
            let paired=pairs.filter(|_|resume.is_some_and(|(now,_)|now>=absolute_ns));
            if let (Some((t,p)),Some((now,kind)))=(paired,resume){t.worker_observed(absolute_ns,p,now,kind,||self.clock.now_ns())?}
            let notified = self.pacing_tick.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let observed = self
                .diagnostic
                .load(Ordering::Relaxed)
                .then(|| self.clock.now_ns());
            let (status,acquired)=if let Some((_,p))=pairs{self.run.status_at(absolute_ns,p)}else{(self.run.status(),0)};
            if paired.is_none() && acquired>=absolute_ns {
                if let (Some((t,p)),Some((entered,_)))=(pairs,resume){t.worker_observed(absolute_ns,p,entered,3,||self.clock.now_ns())?}
            }
            if status.failed {return Err("paced run failed");}
            if self.clock.now_ns() >= absolute_ns {
                if let Some(observed) = observed {
                    // An early entry can cross its deadline while waiting for status.
                    // Attribute that time to recording, not a late task wake.
                    if let Some((_,p))=pairs{self.run.observe_wake_at(absolute_ns,observed.max(absolute_ns),p)?;}
                    else{self.run.observe_wake(absolute_ns, observed.max(absolute_ns), true)?;}
                }
                return Ok(());
            }
            tokio::select! {
                result = self.run.wait_failed() => return result,
                () = notified => {
                    let resumed=self.clock.now_ns();
                    if let Some(origin)=status.origin_ns {
                        self.wakes.resume(origin,absolute_ns,resumed);
                    }
                    resume=pairs.map(|_|(resumed,1));
                }
            }
        }
    }

    // One shared timer thread, not one blocking task per stream or operation.
    // Windows diagnostics showed Tokio's wait skipping 10ms windows while this
    // standard-library wait did not. The pacing budget/deadline is unchanged.
    pub(crate) fn bind_runtime_cpu(&self)->Result<Option<coordinator::boundary_pairs::cpu_clock::Lease<'_>>,Error>{
        match self.run.pairs().filter(|t|t.cpu_enabled()) {Some(t)=>{let lease=t.cpu_clock.bind()?;t.calibrate_runtime(||self.clock.now_ns())?;Ok(Some(lease))},None=>Ok(None)}
    }
    pub(crate) fn affinity_measurement_started(&self)->Result<(),Error>{if self.timer_cpu.load(Ordering::Relaxed)!=usize::MAX{timer_affinity::started()?;}Ok(())}
    pub(crate) fn verify_timer_affinity(&self)->Result<(),Error>{
        if let Some(t)=self.run.pairs(){t.cpu_preflight()?;}
        let cpu=self.timer_cpu.load(Ordering::Relaxed);
        if cpu==usize::MAX{return Ok(())}
        timer_affinity::verify(cpu,self.timer_tid.load(Ordering::Acquire))
    }
    fn pacing_clock(self: &Arc<Self>) -> Result<(), Error> {
        let mut failure = self.failure_guard();
        let cpu=self.timer_cpu.load(Ordering::Relaxed);
        if cpu!=usize::MAX {self.timer_tid.store(timer_affinity::apply(cpu)?,Ordering::Release);}
        loop {
            if let Some(t)=self.run.pairs(){t.calibrate_timer(||self.clock.now_ns())?;}
            let status = self.run.status();
            if status.failed {
                return Err("paced run failed");
            }
            let Some(origin) = status.origin_ns else {
                std::thread::sleep(Duration::from_millis(1));
                continue;
            };
            let deadline = status.deadline_ns.ok_or("missing pacing deadline")?;
            let now = self.clock.now_ns();
            if now >= deadline {
                self.pacing_tick.notify_waiters();
                if cpu!=usize::MAX {timer_affinity::finished(cpu)?;}
                failure.disarm();
                return Ok(());
            }
            let window = now.checked_sub(origin).ok_or("clock before origin")? / WINDOW;
            let next = u128::from(origin) + (u128::from(window) + 1) * u128::from(WINDOW);
            let next =
                u64::try_from(next.min(u128::from(deadline))).map_err(|_| "tick overflow")?;
            // Do not add time spent descheduled since `now` to this relative sleep.
            // Keep the selected boundary; an elapsed boundary still notifies below.
            let remaining = paced::remaining_to_boundary(next, self.clock.now_ns());
            if (self.config.numerator, self.config.denominator, self.config.duration_ns)
                == (28_000, 1, 20_000_000_000)
            {
                wait_worker79(next, || self.clock.now_ns(), std::thread::sleep, || {
                    let idle=self.parked79.iter().all(|p| p.load(Ordering::Acquire)==next);
                    if !idle {self.slept79.fetch_add(1,Ordering::Relaxed);}
                    idle
                });
            } else if remaining > 0 {
                std::thread::sleep(Duration::from_nanos(remaining));
            }
            let observed = self
                .diagnostic
                .load(Ordering::Relaxed)
                .then(|| self.clock.now_ns());
            let pairs=self.run.pairs();
            self.wakes.notify(origin,next,self.clock.now_ns());
            let notify_begin=pairs.map(|_|self.clock.now_ns());
            self.pacing_tick.notify_waiters();
            let notify_end=pairs.map(|_|self.clock.now_ns());
            if let Some(t)=pairs{t.timer_cpu(next,||self.clock.now_ns())?;t.timer(next,[observed.expect("pairs require diagnostic"),notify_begin.unwrap(),notify_end.unwrap()]);}
            if let Some(observed) = observed {
                self.run.observe_wake(next, observed, false)?;
            }
        }
    }
    pub(crate) fn start_publisher(
        self: &Arc<Self>,
    ) -> Result<std::thread::JoinHandle<Result<(), Error>>, Error> {
        self.start_publisher_with_observer(None)
    }

    pub(crate) fn start_publisher_with_observer(
        self: &Arc<Self>,
        observer: Option<OwnershipObserver>,
    ) -> Result<std::thread::JoinHandle<Result<(), Error>>, Error> {
        if self.started.swap(true, Ordering::SeqCst) {
            self.run.fail();
            return Err("publisher already started");
        }
        let driver = Arc::clone(self);
        std::thread::Builder::new()
            .name("b5-progress".into())
            .spawn(move || {
                let mut guard = driver.failure_guard();
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|_| "publisher runtime failed")?;
                let result = std::thread::scope(|scope| {
                    let timer = scope.spawn(|| driver.pacing_clock());
                    let result = runtime.block_on(async {
                        // Do not retain StdoutLock across readiness/timer awaits:
                        // group diagnostics also write stdout before readiness.
                        let mut sink = std::io::stdout();
                        if observer.is_some() {
                            driver
                                .publish_to_with_observer(&mut sink, observer.as_ref())
                                .await
                        } else {
                            driver.publish_to(&mut sink).await
                        }
                    });
                    if result.is_err() {
                        driver.run.fail();
                    }
                    let timer_result = timer.join().map_err(|_| "pacing timer panicked")?;
                    result.and(timer_result)
                });
                if result.is_ok() {
                    guard.disarm();
                }
                result
            })
            .map_err(|_| {
                self.run.fail();
                "publisher spawn failed"
            })
    }

    // Single worker owns publication. Raw NDJSON is written and flushed before
    // runtime acknowledges final publication. This method owns no transport.
    pub(crate) async fn publish_to(self: &Arc<Self>, sink: &mut impl Write) -> Result<(), Error> {
        self.publish_to_with_observer(sink, None).await
    }

    fn observe_ownership(
        &self,
        observer: Option<&OwnershipObserver>,
        phase: &'static str,
    ) -> Result<(), Error> {
        if let Some(observer) = observer {
            let status = self.run.status();
            if status.failed {
                return Err("paced run failed");
            }
            let elapsed = self
                .clock
                .now_ns()
                .checked_sub(status.origin_ns.ok_or("ownership before readiness")?)
                .ok_or("ownership clock before origin")?;
            // The callback takes its own diagnostic snapshot, outside coordinator
            // locks. Its timestamp is actual observation time, not a progress end.
            observer(elapsed, phase).map_err(|_| "ownership output failed")?;
        }
        Ok(())
    }

    pub(crate) async fn publish_to_with_observer(
        self: &Arc<Self>,
        sink: &mut impl Write,
        observer: Option<&OwnershipObserver>,
    ) -> Result<(), Error> {
        let mut failure = self.failure_guard();
        self.run.wait_ready().await?;
        self.observe_ownership(observer, "b5_initial")?;
        let ownership_period = Duration::from_secs(1);
        let mut ownership_ticks = tokio::time::interval_at(
            tokio::time::Instant::now() + ownership_period,
            ownership_period,
        );
        ownership_ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let period = Duration::from_nanos(self.config.progress_ns);
        let mut ticks = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut previous_completed = 0;
        if self.origin_record.load(Ordering::Relaxed) {
            let origin=self.run.status().origin_ns.ok_or("origin missing")?;
            let before=origin_record::monotonic_ns()?;
            let relative=self.clock.now_ns();
            let after=origin_record::monotonic_ns()?;
            let (lo,hi)=origin_record::bounds(origin,relative,before,after)?;
            #[cfg(not(feature="benchmark-recv-errors"))]
            writeln!(sink,"{{\"schema\":\"nbsr-origin-monotonic-v1\",\"origin_lo_ns\":{},\"origin_hi_ns\":{},\"sample_before_ns\":{},\"sample_after_ns\":{}}}",lo,hi,before,after).map_err(|_|"origin output failed")?;
            #[cfg(feature="benchmark-recv-errors")]
            writeln!(sink,"{{\"schema\":\"nbsr-origin-monotonic-v1\",\"origin_lo_ns\":{},\"origin_hi_ns\":{},\"sample_before_ns\":{},\"sample_after_ns\":{},\"client_origin_ns\":{},\"client_sample_ns\":{}}}",lo,hi,before,after,origin,relative).map_err(|_|"origin output failed")?;
            sink.flush().map_err(|_|"origin flush failed")?;
        }

        loop {
            let final_window = tokio::select! {
                biased;
                result = self.run.wait_drained() => { result?; true },
                _ = ownership_ticks.tick(), if observer.is_some() => {
                    self.observe_ownership(observer, "b5_sample")?;
                    continue;
                },
                _ = ticks.tick() => false,
            };
            self.run.publish(final_window, |snapshot| {
                let mut line = progress_json(snapshot, previous_completed, self.config.payload);
                line.push('\n');
                if let Some(d) = &snapshot.diagnostic {
                    line.push_str(&d.json(
                        snapshot.window_index,
                        snapshot.start_ns,
                        snapshot.end_ns,
                        self.config.groups * self.config.streams,
                        self.config.depth,
                    ));
                    line.push('\n');
                    line.push_str(&d.read_json(
                        snapshot.window_index,
                        snapshot.start_ns,
                        snapshot.end_ns,
                    ));
                    line.push('\n');
                }
                sink.write_all(line.as_bytes())?;
                sink.flush()?;
                previous_completed = snapshot.totals.completed;
                if final_window {
                    let summary = FinalSummary {
                        end: snapshot.end_ns,
                        counts_json: counts_json(snapshot),
                        max_outstanding: snapshot.max_outstanding_observed,
                    };
                    *self
                        .final_summary
                        .lock()
                        .map_err(|_| std::io::Error::other("final state poisoned"))? =
                        Some(summary);
                }
                Ok(())
            })?;
            if final_window {
                failure.disarm();
                return Ok(());
            }
        }
    }

    // Call only after publisher AND all group threads successfully joined and
    // cleanup was sampled once. cleanup_json must be output from the existing
    // internal cleanup serializer, never CLI/file/network input.
    pub(crate) fn final_record_after_joins(&self, cleanup_json: &str) -> Result<String, Error> {
        let status = self.run.status();
        if !status.postflight_allowed
            || !status.sealed
            || status
                .deadline_ns
                .zip(status.origin_ns)
                .and_then(|(deadline, origin)| deadline.checked_sub(origin))
                != Some(self.config.duration_ns)
            || !cleanup_json.starts_with('{')
            || !cleanup_json.ends_with('}')
        {
            return Err("final evidence unavailable");
        }
        if let Some(out) = self
            .correlation
            .lock()
            .map_err(|_| "correlation lock")?
            .as_ref()
        {
            out.write_client(self.run.correlation_json(&out.run)?.as_bytes())
                .map_err(|_| "correlation output failed")?;
        }
        if let Some(out)=self.edge_output.lock().map_err(|_|"edge output lock")?.as_ref() {
            let json=self.run.edges_json(&out.run)?;
            if json.len()>nbsr_transport::benchmark_correlation::edges::OUTPUT_CAP {return Err("edge output cap")}
            out.write(json.as_bytes()).map_err(|_|"edge output failed")?;
        }
        #[cfg(feature = "benchmark-frame-trace")]
        if let Some((trace,run,path)) = self.frame_trace.lock().map_err(|_|"frame trace lock")?.as_ref() {
            let frame_valid=trace.write_after_joins(run,path).map_err(|_|"frame trace output failed")?;
            #[cfg(feature = "benchmark-recv-trace")]
            if let Some(socket_path)=self.socket_output.lock().map_err(|_|"socket output lock")?.as_ref() {
                quinn::nbsr_set_receive_trace(false);
                if !trace.write_socket_after_joins(run,socket_path,path).map_err(|_|"socket trace output failed")? { return Err("socket trace incomplete"); }
            }
            if !frame_valid { return Err("frame trace incomplete"); }
        }
        #[cfg(feature="benchmark-recv-errors")]
        if let Some(out)=self.recv_error_output.lock().map_err(|_|"receive-error output lock")?.as_ref() {
            out.finish(status.origin_ns.ok_or("receive-error origin unavailable")?,recv_error_output::process_identity()?)?;
        }
        let retained = self
            .final_summary
            .lock()
            .map_err(|_| "final state poisoned")?;
        let s = retained.as_ref().ok_or("no final progress")?;
        let drain = s
            .end
            .checked_sub(self.config.duration_ns)
            .ok_or("final before deadline")?;
        Ok(format!(
            "{{\"schema\":\"nbsr-b5-grouped-final-v1\",\"groups\":{},\"payload_bytes\":{},\"streams_per_group\":{},\"outstanding_per_stream\":{},\"measurement_duration_ns\":{},\"drain_duration_ns\":{}, {},\"max_outstanding_observed\":{},\"errors\":0,\"timeouts\":0,\"collector_overflow_count\":0,\"all_groups_joined\":true,\"source_cleanup\":{},\"evidence_valid\":true}}",
            self.config.groups,
            self.config.payload,
            self.config.streams,
            self.config.depth,
            self.config.duration_ns,
            drain,
            s.counts_json,
            s.max_outstanding,
            cleanup_json
        ))
    }
}

pub(crate) struct StreamFailureGuard {
    driver: Arc<Driver>,
    armed: bool,
}
impl StreamFailureGuard {
    pub(crate) fn disarm(&mut self) {
        self.armed = false;
    }
}
impl Drop for StreamFailureGuard {
    fn drop(&mut self) {
        if self.armed {
            self.driver.run.fail();
        }
    }
}

fn counters(c: &Counts) -> String {
    format!(
        "\"offered\":{},\"reserved\":{},\"issued\":{},\"completed\":{},\"missed\":{},\"unreserved_current\":{}",
        c.offered, c.reserved, c.issued, c.completed, c.missed, c.unreserved_current
    )
}
fn counts_json(snapshot: &Snapshot) -> String {
    let rows = snapshot
        .groups
        .iter()
        .enumerate()
        .map(|(id, c)| format!("{{\"group_id\":{id},{}}}", counters(c)))
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "{},\"group_counters\":[{}]",
        counters(&snapshot.totals),
        rows
    )
}
fn progress_json(snapshot: &Snapshot, previous_completed: u64, payload: u64) -> String {
    // AsyncRun publishes an exclusively owned, sorted window.
    let samples = &snapshot.latency_samples_ns;
    let quantile = |percent: usize| {
        if samples.is_empty() {
            "null".to_owned()
        } else {
            samples[(samples.len() as u128 * percent as u128).div_ceil(100) as usize - 1]
                .to_string()
        }
    };
    let phase = match snapshot.phase {
        Phase::Steady => "steady",
        Phase::Mixed => "mixed",
        Phase::Drain => "drain",
    };
    let goodput =
        (snapshot.totals.completed - previous_completed) as f64 * 2.0 * payload as f64 * NS as f64
            / (snapshot.end_ns - snapshot.start_ns) as f64;
    format!(
        "{{\"schema\":\"nbsr-b5-grouped-progress-v1\",\"event\":\"b5_grouped_progress\",\"window_index\":{},\"phase\":\"{}\",\"elapsed_ns\":{},\"interval_start_ns\":{},\"interval_end_ns\":{},\"issue_deadline_ns\":{}, {},\"goodput_bytes_per_second\":{},\"sample_count\":{},\"sample_stride\":{},\"sample_capacity\":{},\"sample_overflow_count\":{},\"p50_latency_ns\":{},\"p95_latency_ns\":{},\"p99_latency_ns\":{},\"max_reservation_lateness_ns\":{},\"errors\":0,\"timeouts\":0,\"evidence_valid\":true}}",
        snapshot.window_index,
        phase,
        snapshot.end_ns,
        snapshot.start_ns,
        snapshot.end_ns,
        snapshot.issue_deadline_ns,
        counts_json(snapshot),
        goodput,
        snapshot.sample_count,
        snapshot.sample_stride,
        snapshot.sample_capacity,
        snapshot.sample_overflow_count,
        quantile(50),
        quantile(95),
        quantile(99),
        snapshot.max_reservation_lateness_ns
    )
}

#[cfg(test)]
#[path="boundary_driver_tests.rs"]
mod boundary_driver_tests;

#[cfg(test)]
mod trace_clock_binding_tests {
    use super::*;

    #[test]
    fn trace_clock_is_the_same_driver_clock_as_the_existing_read_observer() {
        let driver = Driver::from_config(DriverConfig {
            groups: 1, streams: 8, depth: 1, payload: 1024,
            numerator: 16_000, denominator: 1, duration_ns: 20_000_000_000,
            progress_ns: 1_000_000_000, sample_capacity: 4096,
        }).unwrap();
        driver.diagnostic.store(true, Ordering::Relaxed);
        driver.run.ready(0).unwrap();
        let observer = driver.read_observer().unwrap();
        let trace_clock = driver.trace_clock();
        assert!(Arc::ptr_eq(&trace_clock, &driver.clock));
        let before = trace_clock.now_ns();
        let observed = observer.now();
        let after = trace_clock.now_ns();
        assert!(before <= observed && observed <= after);
        #[cfg(feature = "benchmark-frame-trace")]
        {
            let exact = driver.trace_clock();
            let capture = crate::trace_frames::Capture::new(Arc::new(move || exact.now_ns()),8).unwrap();
            let before=observer.now(); let traced=capture.sample_ns(); let after=observer.now();
            assert!(before<=traced && traced<=after);
        }
    }
}

#[cfg(feature="benchmark-recv-errors")]
#[path="recv_error_output.rs"]
pub(crate) mod recv_error_output;

// Only the dedicated pacing thread waits actively. Never notify before the original tick.
#[cfg(test)]
fn wait_22k(next:u64, now:impl FnMut()->u64, sleep:impl FnMut(Duration)){
    wait_worker79(next,now,sleep,||true)
}
fn wait_worker79(next:u64, mut now:impl FnMut()->u64, mut sleep:impl FnMut(Duration), idle:impl FnOnce()->bool) {
    let coarse = next.saturating_sub(now()).saturating_sub(125_000);
    if coarse != 0 {
        sleep(Duration::from_nanos(coarse));
    }
    if !idle() {
        // Preserve the same tick. Do not spin on the worker CPU during an outstanding read.
        while let Some(left)=next.checked_sub(now()).filter(|n|*n!=0) {
            sleep(Duration::from_nanos(left));
        }
        return;
    }
    while now() < next {
        std::hint::spin_loop();
    }
}

#[test]
fn sphere_credit_setup_busy_worker_sleeps_to_same_tick() {
    for late in [0, 20_000, 130_000] {
        let t=std::cell::Cell::new(0u64);
        let mut calls=0;
        wait_worker79(10_000_000,||t.get(),|d|{
            calls+=1;
            t.set(t.get()+d.as_nanos() as u64+if calls==1 {late} else {0});
        },||false);
        assert_eq!(t.get(),10_000_000.max(9_875_000+late));
        assert_eq!(calls,if late<125_000 {2} else {1});
    }
}
#[test]
fn sphere_credit_setup_exact_tick_after_coarse_sleep() {
    for (start, delay, expected) in [
        (0_u64, 60_000, 9_875_000), (0, 200_000, 9_875_000),
        (9_950_000, 0, 0), (10_000_001, 0, 0),
    ] {
        let time = std::cell::Cell::new(start);
        let mut slept = 0;
        let mut last = 0;
        wait_22k(10_000_000, || {
            last = time.get();
            time.set(last + 1);
            last
        }, |d| {
            slept = d.as_nanos() as u64;
            time.set(time.get() + slept + delay);
        });
        assert_eq!(slept, expected);
        assert_eq!(last, 10_000_000.max(start + 1 + slept + delay));
    }
}
