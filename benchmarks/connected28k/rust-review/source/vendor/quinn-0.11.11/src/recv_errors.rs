#![allow(missing_docs)]
use std::{
    io,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};
pub type Clock = Arc<dyn Fn() -> Option<u64> + Send + Sync>;
pub const MAX_SOCKETS: usize = 4;
pub const MAX_EVENTS: usize = 128;
#[derive(Debug, Clone)]
pub struct Event {
    pub sequence: u64,
    pub ns: u64,
    pub errno: Option<i32>,
}
#[derive(Debug, Clone)]
pub struct SocketSnapshot {
    pub generation: u64,
    pub fd: i32,
    pub inode: u64,
    pub local: String,
    pub registered_ns: u64,
    pub retired_ns: Option<u64>,
    pub total: u64,
    pub overflow: u64,
    pub unknown: u64,
    pub events: Vec<Event>,
}
#[derive(Debug, Clone)]
pub struct Snapshot {
    pub complete: bool,
    pub run: String,
    pub pid: u32,
    pub start_ticks: u64,
    pub domain: String,
    pub started_ns: u64,
    pub ended_ns: u64,
    pub registration_failures: u64,
    pub sockets: Vec<SocketSnapshot>,
}
struct SocketState {
    generation: u64,
    fd: i32,
    inode: u64,
    local: String,
    registered_ns: u64,
    retired: AtomicBool,
    retired_ns: AtomicU64,
    total: AtomicU64,
    overflow: AtomicU64,
    unknown: AtomicU64,
    events: Mutex<Vec<Event>>,
    clock: Clock,
    sealed: Arc<AtomicBool>,
}
pub struct SocketHandle {
    state: Arc<SocketState>,
}
pub struct Session {
    run: String,
    pid: u32,
    start_ticks: u64,
    domain: String,
    started_ns: u64,
    clock: Clock,
    sealed: Arc<AtomicBool>,
    failures: AtomicU64,
    sockets: Mutex<Vec<Arc<SocketState>>>,
}
fn increment(n: &AtomicU64) {
    let _ = n.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |x| {
        Some(x.saturating_add(1))
    });
}
impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReceiveErrorSession")
            .field("run", &self.run)
            .finish_non_exhaustive()
    }
}
impl std::fmt::Debug for SocketHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReceiveErrorSocket")
            .field("generation", &self.state.generation)
            .finish_non_exhaustive()
    }
}
impl Session {
    pub fn identity(&self)->(u32,u64){(self.pid,self.start_ticks)}
    pub fn new(
        run: &str,
        pid: u32,
        start_ticks: u64,
        domain: &str,
        clock: Clock,
    ) -> Result<Arc<Self>, &'static str> {
        if run.len() != 32
            || !run.bytes().all(|c| c.is_ascii_hexdigit())
            || pid == 0
            || start_ticks == 0
            || !matches!(domain, "b5-client-monotonic" | "fixture-monotonic")
        {
            return Err("invalid receive-error identity");
        }
        let started_ns = clock().ok_or("receive-error clock unavailable")?;
        Ok(Arc::new(Self {
            run: run.into(),
            pid,
            start_ticks,
            domain: domain.into(),
            started_ns,
            clock,
            sealed: Arc::new(AtomicBool::new(false)),
            failures: AtomicU64::new(0),
            sockets: Mutex::new(Vec::with_capacity(MAX_SOCKETS)),
        }))
    }
    pub fn register(&self, fd: i32, inode: u64, local: String) -> Option<SocketHandle> {
        let mut all = match self.sockets.lock() {
            Ok(v) => v,
            Err(_) => {
                increment(&self.failures);
                return None;
            }
        };
        let now = match (self.clock)() {
            Some(v) => v,
            None => {
                increment(&self.failures);
                return None;
            }
        };
        if self.sealed.load(Ordering::Acquire)
            || all.len() >= MAX_SOCKETS
            || fd < 0
            || inode == 0
            || local.parse::<std::net::SocketAddr>().is_err()
        {
            increment(&self.failures);
            return None;
        }
        let state = Arc::new(SocketState {
            generation: all.len() as u64 + 1,
            fd,
            inode,
            local,
            registered_ns: now,
            retired: AtomicBool::new(false),
            retired_ns: AtomicU64::new(0),
            total: AtomicU64::new(0),
            overflow: AtomicU64::new(0),
            unknown: AtomicU64::new(0),
            events: Mutex::new(Vec::with_capacity(MAX_EVENTS)),
            clock: self.clock.clone(),
            sealed: self.sealed.clone(),
        });
        all.push(state.clone());
        Some(SocketHandle { state })
    }
    pub fn snapshot(&self) -> Result<Snapshot, &'static str> {
        self.sealed.store(true, Ordering::Release);
        let ended_ns = (self.clock)().ok_or("final clock unavailable")?;
        let all = self
            .sockets
            .lock()
            .map_err(|_| "socket registry poisoned")?;
        let mut sockets = Vec::new();
        let mut complete = !all.is_empty() && self.failures.load(Ordering::Relaxed) == 0;
        for s in all.iter() {
            let events = s
                .events
                .lock()
                .map_err(|_| "event buffer poisoned")?
                .clone();
            let retired = s.retired.load(Ordering::Acquire);
            let r = s.retired_ns.load(Ordering::Acquire);
            let total = s.total.load(Ordering::Relaxed);
            let overflow = s.overflow.load(Ordering::Relaxed);
            let unknown = s.unknown.load(Ordering::Relaxed);
            complete &= retired
                && unknown == 0
                && overflow == 0
                && total == events.len() as u64
                && self.started_ns <= s.registered_ns
                && s.registered_ns <= r
                && r <= ended_ns
                && events.iter().all(|e| s.registered_ns <= e.ns && e.ns <= r);
            sockets.push(SocketSnapshot {
                generation: s.generation,
                fd: s.fd,
                inode: s.inode,
                local: s.local.clone(),
                registered_ns: s.registered_ns,
                retired_ns: retired.then_some(r),
                total,
                overflow,
                unknown,
                events,
            });
        }
        Ok(Snapshot {
            complete,
            run: self.run.clone(),
            pid: self.pid,
            start_ticks: self.start_ticks,
            domain: self.domain.clone(),
            started_ns: self.started_ns,
            ended_ns,
            registration_failures: self.failures.load(Ordering::Relaxed),
            sockets,
        })
    }
}
impl SocketHandle {
    pub fn observe(&self, e: &io::Error) {
        if e.kind() == io::ErrorKind::WouldBlock {
            return;
        }
        let s = &self.state;
        let sequence = match s
            .total
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
        {
            Ok(n) => n + 1,
            Err(_) => {
                increment(&s.unknown);
                return;
            }
        };
        if s.retired.load(Ordering::Acquire) || s.sealed.load(Ordering::Acquire) {
            increment(&s.unknown);
            return;
        }
        if sequence > MAX_EVENTS as u64 {
            increment(&s.overflow);
            return;
        }
        let Some(errno) = e.raw_os_error() else {
            increment(&s.unknown);
            return;
        };
        let Some(ns) = (s.clock)() else {
            increment(&s.unknown);
            return;
        };
        match s.events.try_lock() {
            Ok(mut rows) => rows.push(Event {
                sequence,
                ns,
                errno: Some(errno),
            }),
            Err(_) => increment(&s.unknown),
        }
    }
    fn retire(&self) {
        if !self.state.retired.swap(true, Ordering::AcqRel) {
            match (self.state.clock)() {
                Some(ns) => self.state.retired_ns.store(ns, Ordering::Release),
                None => {
                    self.state.unknown.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }
}
impl Drop for SocketHandle {
    fn drop(&mut self) {
        self.retire();
    }
}
static GLOBAL: OnceLock<Arc<Session>> = OnceLock::new();
pub fn install(session: Arc<Session>) -> Result<(), &'static str> {
    GLOBAL
        .set(session)
        .map_err(|_| "receive-error observer already installed")
}
pub fn current() -> Option<&'static Arc<Session>> {
    GLOBAL.get()
}

impl Snapshot {
    pub fn to_json(&self, origin_ns: u64) -> String {
        let sockets=self.sockets.iter().map(|s|{
   let events=s.events.iter().map(|e|format!("{{\"sequence\":{},\"ns\":{},\"errno\":{}}}",e.sequence,e.ns,e.errno.map(|x|x.to_string()).unwrap_or_else(||"null".into()))).collect::<Vec<_>>().join(",");
   format!("{{\"generation\":{},\"fd\":{},\"inode\":{},\"local\":\"{}\",\"registered_ns\":{},\"retired_ns\":{},\"total\":{},\"overflow\":{},\"unknown\":{},\"events\":[{}]}}",s.generation,s.fd,s.inode,s.local,s.registered_ns,s.retired_ns.map(|x|x.to_string()).unwrap_or_else(||"null".into()),s.total,s.overflow,s.unknown,events)
  }).collect::<Vec<_>>().join(",");
        format!(
            "{{\"schema\":\"nbsr-recv-errors-v1\",\"complete\":{},\"run\":\"{}\",\"role\":\"source\",\"pid\":{},\"start_ticks\":{},\"clock\":\"{}\",\"started_ns\":{},\"ended_ns\":{},\"origin_ns\":{},\"registration_failures\":{},\"sockets\":[{}]}}",
            self.complete,
            self.run,
            self.pid,
            self.start_ticks,
            self.domain,
            self.started_ns,
            self.ended_ns,
            origin_ns,
            self.registration_failures,
            sockets
        )
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn attach_socket(sock: &std::net::UdpSocket) -> Option<SocketHandle> {
    use std::os::fd::AsRawFd;
    let session = current()?;
    let fd = sock.as_raw_fd();
    let identity = std::fs::read_link(format!("/proc/self/fd/{fd}"))
        .ok()
        .and_then(|p| {
            p.to_str().and_then(|s| {
                s.strip_prefix("socket:[")
                    .and_then(|s| s.strip_suffix(']'))
                    .and_then(|s| s.parse::<u64>().ok())
            })
        });
    match (identity, sock.local_addr()) {
        (Some(inode), Ok(addr)) => session.register(fd, inode, addr.to_string()),
        _ => {
            increment(&session.failures);
            None
        }
    }
}
#[cfg(not(target_os = "linux"))]
pub(crate) fn attach_socket(_sock: &std::net::UdpSocket) -> Option<SocketHandle> {
    if let Some(s) = current() {
        increment(&s.failures);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    fn session() -> Arc<Session> {
        Session::new(
            "0123456789abcdef0123456789abcdef",
            7,
            9,
            "fixture-monotonic",
            Arc::new(|| Some(10)),
        )
        .unwrap()
    }
    #[test]
    fn retains_error_without_changing_its_value() {
        let s = session();
        let h = s.register(3, 42, "127.0.0.1:10".into()).unwrap();
        let e = io::Error::from_raw_os_error(104);
        h.observe(&e);
        assert_eq!(e.raw_os_error(), Some(104));
        drop(h);
        let v = s.snapshot().unwrap();
        assert!(v.complete);
        assert_eq!(v.sockets[0].total, 1);
        assert_eq!(v.sockets[0].events[0].errno, Some(104));
    }
    #[test]
    fn wouldblock_is_not_recorded() {
        let s = session();
        let h = s.register(3, 42, "127.0.0.1:10".into()).unwrap();
        h.observe(&io::Error::from(io::ErrorKind::WouldBlock));
        drop(h);
        let v = s.snapshot().unwrap();
        assert!(v.complete);
        assert_eq!(v.sockets[0].total, 0);
    }
    #[test]
    fn overflow_is_explicit_and_never_complete() {
        let s = session();
        let h = s.register(3, 42, "127.0.0.1:10".into()).unwrap();
        for _ in 0..200 {
            h.observe(&io::Error::from_raw_os_error(104));
        }
        drop(h);
        let v = s.snapshot().unwrap();
        assert!(!v.complete);
        let r = &v.sockets[0];
        assert_eq!((r.total, r.events.len(), r.overflow), (200, 128, 72));
    }
    #[test]
    fn contended_buffer_is_unknown_not_blocking_or_zero() {
        let s = session();
        let h = s.register(3, 42, "127.0.0.1:10".into()).unwrap();
        let g = h.state.events.lock().unwrap();
        h.observe(&io::Error::from_raw_os_error(104));
        drop(g);
        drop(h);
        let v = s.snapshot().unwrap();
        assert!(!v.complete);
        assert_eq!((v.sockets[0].total, v.sockets[0].unknown), (1, 1));
    }
    #[test]
    fn incomplete_and_postseal_lifetimes_fail() {
        let s = session();
        let h = s.register(3, 42, "127.0.0.1:10".into()).unwrap();
        assert!(!s.snapshot().unwrap().complete);
        h.observe(&io::Error::from_raw_os_error(104));
        drop(h);
        assert_eq!(s.snapshot().unwrap().sockets[0].unknown, 1);
    }
    #[test]
    fn retired_handle_is_unknown() {
        let s = session();
        let h = s.register(3, 42, "127.0.0.1:10".into()).unwrap();
        h.retire();
        h.observe(&io::Error::from_raw_os_error(104));
        drop(h);
        assert_eq!(s.snapshot().unwrap().sockets[0].unknown, 1);
    }
    #[test]
    fn failed_registration_cannot_be_hidden_by_other_socket() {
        let okay = Arc::new(AtomicBool::new(true));
        let c = okay.clone();
        let s = Session::new(
            "0123456789abcdef0123456789abcdef",
            7,
            9,
            "fixture-monotonic",
            Arc::new(move || c.load(Ordering::Relaxed).then_some(10)),
        )
        .unwrap();
        let h = s.register(3, 42, "127.0.0.1:10".into()).unwrap();
        drop(h);
        okay.store(false, Ordering::Relaxed);
        assert!(s.register(4, 43, "127.0.0.1:11".into()).is_none());
        okay.store(true, Ordering::Relaxed);
        assert!(!s.snapshot().unwrap().complete);
    }
    #[test]
    fn missing_clock_or_errno_never_becomes_zero() {
        let okay = Arc::new(AtomicBool::new(true));
        let c = okay.clone();
        let s = Session::new(
            "0123456789abcdef0123456789abcdef",
            7,
            9,
            "fixture-monotonic",
            Arc::new(move || c.load(Ordering::Relaxed).then_some(10)),
        )
        .unwrap();
        let h = s.register(3, 42, "127.0.0.1:10".into()).unwrap();
        okay.store(false, Ordering::Relaxed);
        h.observe(&io::Error::from_raw_os_error(104));
        okay.store(true, Ordering::Relaxed);
        h.observe(&io::Error::other("no raw code"));
        drop(h);
        let v = s.snapshot().unwrap();
        assert!(!v.complete);
        assert_eq!((v.sockets[0].total, v.sockets[0].unknown), (2, 2));
    }
    #[test]
    fn generations_survive_fd_reuse_and_capacity_fails_closed() {
        let s = session();
        for n in 0..4 {
            let h = s.register(3, 42 + n, "127.0.0.1:10".into()).unwrap();
            drop(h);
        }
        assert!(s.register(3, 99, "127.0.0.1:10".into()).is_none());
        let v = s.snapshot().unwrap();
        assert!(!v.complete);
        assert_eq!(
            v.sockets.iter().map(|x| x.generation).collect::<Vec<_>>(),
            vec![1, 2, 3, 4]
        );
    }
    #[test]
    fn total_counter_does_not_wrap_to_false_zero() {
        let s = session();
        let h = s.register(3, 42, "127.0.0.1:10".into()).unwrap();
        h.state.total.store(u64::MAX, Ordering::Relaxed);
        h.observe(&io::Error::from_raw_os_error(104));
        drop(h);
        let v = s.snapshot().unwrap();
        assert!(!v.complete);
        assert_eq!(v.sockets[0].total, u64::MAX);
        assert_eq!(v.sockets[0].unknown, 1);
    }
    #[test]
    fn exported_record_keeps_identity_coverage_and_errno() {
        let s = session();
        let h = s.register(3, 42, "127.0.0.1:10".into()).unwrap();
        h.observe(&io::Error::from_raw_os_error(104));
        drop(h);
        let json = s.snapshot().unwrap().to_json(10);
        assert!(json.contains("\"schema\":\"nbsr-recv-errors-v1\""));
        assert!(json.contains("\"run\":\"0123456789abcdef0123456789abcdef\""));
        assert!(json.contains("\"errno\":104"));
        assert!(json.contains("\"origin_ns\":10"));
        assert!(json.len() < 65536);
    }
}
