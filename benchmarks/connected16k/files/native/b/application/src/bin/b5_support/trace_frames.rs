//! Disabled-by-default benchmark-only candidate. Not yet qualified for live use.
use std::{
    cell::RefCell,
    collections::HashMap,
    fmt,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};
use tracing::{
    Event, Metadata, Subscriber,
    field::{Field, Visit},
    span::{Attributes, Id, Record},
};
use tracing_core::span::Current;

#[path = "trace_header_filter.rs"]
mod trace_header_filter;
use trace_header_filter::{ObservationBounds, FRAME_BYTES, MAX_FRAME_TOUCHES};

const STACK_MAX: usize = 16;
const SPAN_MAX: usize = 128;
const INVALID_ID: u64 = 1;
const MAX_ROWS: usize = 500_000;
#[derive(Default)]
struct Stack {
    ids: Vec<u64>,
    suppressed: usize,
}
thread_local! { static STACK: RefCell<Stack> = RefCell::new(Stack::default()); }

#[derive(Default)]
struct Fields {
    connection: Option<u64>,
    id: Option<String>,
    offset: Option<u64>,
    len: Option<u64>,
    fin: bool,
    malformed: bool,
    #[cfg(feature = "benchmark-recv-trace")]
    token: Option<u64>,
    #[cfg(feature = "benchmark-recv-trace")]
    age_ns: Option<u64>,
}
impl Visit for Fields {
    fn record_u64(&mut self, f: &Field, v: u64) {
        match f.name() {
            "connection" => self.connection = Some(v),
            #[cfg(feature = "benchmark-recv-trace")]
            "token" => self.token = Some(v),
            #[cfg(feature = "benchmark-recv-trace")]
            "age_ns" => self.age_ns = Some(v),
            "offset" => self.offset = Some(v),
            "len" => self.len = Some(v),
            _ => (),
        }
    }
    fn record_debug(&mut self, f: &Field, v: &dyn fmt::Debug) {
        if f.name() == "id" {
            self.id = Some(format!("{v:?}"));
        } else if matches!(f.name(), "offset" | "len" | "connection" | "fin") {
            self.malformed = true;
        }
    }
    fn record_bool(&mut self, f: &Field, _: bool) {
        if f.name() == "fin" {
            self.fin = true;
        }
    }
}

struct SpanInfo {
    metadata: &'static Metadata<'static>,
    connection: Option<u64>,
    #[cfg(feature = "benchmark-recv-trace")]
    receive: Option<(u64,u64,u64)>,
    refs: u32,
}
struct Row {
    connection: u64,
    stream: u64,
    offset: u64,
    len: u64,
    ns: u64,
    #[cfg(feature = "benchmark-recv-trace")]
    receive: Option<(u64,u64,u64)>,
}

fn headers_complete(rows: &[Row], terminal: &[Option<u64>; 8]) -> bool {
    let mut counts = [0_usize; 8];
    let mut starts = [0_usize; 8];
    let mut total = 0_usize;
    for i in 0..8 {
        let Some(count) = terminal[i].and_then(|v| usize::try_from(v).ok()) else {
            return false;
        };
        if count == 0 {
            return false;
        }
        starts[i] = total;
        counts[i] = count;
        let Some(next) = total.checked_add(count) else {
            return false;
        };
        total = next;
        if total > MAX_ROWS {
            return false;
        }
    }
    let mut bits = Vec::new();
    if bits.try_reserve_exact(total).is_err() {
        return false;
    }
    bits.resize(total, 0_u8);
    let mut touches = 0_u64;
    for row in rows {
        if row.connection != 1
            || row.stream % 4 != 0
            || !(4..=32).contains(&row.stream)
            || row.len > 65535
        {
            return false;
        }
        let slot = (row.stream / 4 - 1) as usize;
        let Some(end) = row.offset.checked_add(row.len) else {
            return false;
        };
        let Some(limit) = (counts[slot] as u64).checked_mul(FRAME_BYTES) else {
            return false;
        };
        if end > limit {
            return false;
        }
        if row.len == 0 {
            continue;
        }
        let first = row.offset / FRAME_BYTES;
        let last = (end - 1) / FRAME_BYTES;
        let Some(next) = touches.checked_add(last - first + 1) else {
            return false;
        };
        touches = next;
        if touches > MAX_FRAME_TOUCHES {
            return false;
        }
        for frame in first..=last {
            let begin = frame * FRAME_BYTES;
            for byte in 0..4_u64 {
                let pos = begin + byte;
                if row.offset <= pos && pos < end {
                    bits[starts[slot] + frame as usize] |= 1 << byte;
                }
            }
        }
    }
    bits.iter().all(|bits| *bits == 15)
}
struct Inner {
    next: u64,
    spans: HashMap<u64, SpanInfo>,
    rows: Vec<Row>,
    overflow: bool,
    confirmed: [bool; 3],
    seen_root: [bool; 3],
    span_peak: usize,
    terminal: [Option<u64>; 8],
    bounds: ObservationBounds,
}
pub(crate) struct Capture {
    state: Mutex<Inner>,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    cap: usize,
    span_cap: usize,
    invalid: AtomicBool,
    #[cfg(feature = "benchmark-recv-trace")]
    socket_enabled: AtomicBool,
}

impl Capture {
    #[cfg(test)]
    pub(crate) fn sample_ns(&self) -> u64 {
        (self.clock)()
    }
    #[cfg(test)]
    pub(crate) fn session_confirmed(&self) -> bool {
        self.state.lock().unwrap().confirmed[1]
    }
    pub(crate) fn new(
        clock: Arc<dyn Fn() -> u64 + Send + Sync>,
        cap: usize,
    ) -> Result<Arc<Self>, &'static str> {
        if cap == 0 || cap > MAX_ROWS {
            return Err("invalid trace capacity");
        }
        let mut rows = Vec::new();
        rows.try_reserve_exact(cap)
            .map_err(|_| "trace allocation")?;
        Ok(Arc::new(Self {
            state: Mutex::new(Inner {
                next: INVALID_ID,
                spans: HashMap::new(),
                rows,
                overflow: false,
                confirmed: [false; 3],
                seen_root: [false; 3],
                span_peak: 0,
                terminal: [None; 8],
                bounds: ObservationBounds::default(),
            }),
            clock,
            cap,
            span_cap: SPAN_MAX,
            invalid: AtomicBool::new(false),
            #[cfg(feature = "benchmark-recv-trace")]
            socket_enabled: AtomicBool::new(false),
        }))
    }
    #[cfg(feature = "benchmark-recv-trace")]
    pub(crate) fn enable_socket_diagnostic(&self) {
        self.socket_enabled.store(true, Ordering::Release);
    }
    pub(crate) fn span(&self) -> tracing::Span {
        tracing::info_span!("experiment_connection", connection = 1_u64)
    }
    fn fail(&self) {
        self.invalid.store(true, Ordering::Relaxed);
    }
    pub(crate) fn confirm(&self, id: u64) {
        if let Ok(mut state) = self.state.try_lock() {
            if !(1..=2).contains(&id) || state.confirmed[id as usize] {
                self.fail();
            } else {
                state.confirmed[id as usize] = true;
            }
        } else {
            self.fail();
        }
    }
    pub(crate) fn bind_session(
        &self,
        connection: &nbsr_transport::AuthenticatedConnection,
        session: &mut nbsr_transport::ControlSession,
        channel: [u8; 16],
    ) -> Result<(), &'static str> {
        connection
            .bind_channel(session, channel)
            .map_err(|_| "channel binding failed")?;
        self.confirm(1);
        if self.invalid.load(Ordering::Relaxed) {
            return Err("trace session confirmation failed");
        }
        Ok(())
    }
    pub(crate) fn record_terminal(&self, stream: u64, sequence: u64) {
        let ordinal = stream.checked_div(4).and_then(|x| x.checked_sub(1));
        if stream % 4 != 0 || ordinal.is_none_or(|x| x >= 8) {
            self.fail();
            return;
        }
        let ordinal = ordinal.unwrap();
        if sequence >> 56 != ordinal {
            self.fail();
            return;
        }
        let Some(count) = (sequence & ((1_u64 << 56) - 1)).checked_add(1) else {
            self.fail();
            return;
        };
        if let Ok(mut inner) = self.state.try_lock() {
            if inner.terminal[ordinal as usize].replace(count).is_some() {
                self.fail();
            }
        } else {
            self.fail();
        }
    }
    pub(crate) fn write_after_joins(
        &self,
        run: &str,
        path: &std::path::Path,
    ) -> std::io::Result<bool> {
        use std::io::Write;
        if run.len() != 32
            || !run
                .bytes()
                .all(|x| x.is_ascii_digit() || (b'a'..=b'f').contains(&x))
            || !path.is_absolute()
        {
            return Err(std::io::Error::other("invalid frame trace output identity"));
        }
        let inner = self
            .state
            .lock()
            .map_err(|_| std::io::Error::other("trace lock poisoned"))?;
        let valid = !self.invalid.load(Ordering::Relaxed)
            && !inner.overflow
            && inner.confirmed[1]
            && inner.seen_root[1]
            && inner.terminal.iter().all(Option::is_some)
            && !inner.rows.is_empty()
            && inner.spans.is_empty()
            && inner.bounds.within_terminals(&inner.terminal)
            && headers_complete(&inner.rows, &inner.terminal);
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options.open(path)?;
        let mut out = std::io::BufWriter::new(file);
        out.write_all(b"NBSRFRM1")?;
        out.write_all(run.as_bytes())?;
        out.write_all(&[u8::from(valid), 0, 0, 0, 0, 0, 0, 0])?;
        out.write_all(&(inner.rows.len() as u64).to_le_bytes())?;
        for count in inner.terminal {
            out.write_all(&count.unwrap_or(u64::MAX).to_le_bytes())?;
        }
        for row in &inner.rows {
            if row.connection != 1 {
                return Err(std::io::Error::other("trace identity"));
            }
            for value in [row.ns, row.stream, row.offset, row.len] {
                out.write_all(&value.to_le_bytes())?;
            }
        }
        out.flush()?;
        out.get_ref().sync_all()?;
        Ok(valid)
    }
}

#[cfg(feature = "benchmark-recv-trace")]
impl Capture {
    /// Write a bounded, hash-bound sidecar for the existing frame rows.
    pub(crate) fn write_socket_after_joins(&self, run: &str, path: &std::path::Path, frame_path: &std::path::Path) -> std::io::Result<bool> {
        use std::io::{Read, Seek, SeekFrom, Write};
        use sha2::{Digest, Sha256};
        if run.len()!=32 || !run.bytes().all(|x|x.is_ascii_digit() || (b'a'..=b'f').contains(&x)) || !path.is_absolute() || !frame_path.is_absolute() || path==frame_path {
            return Err(std::io::Error::other("invalid socket trace output identity"));
        }
        let inner=self.state.lock().map_err(|_|std::io::Error::other("trace lock poisoned"))?;
        let mut original=std::fs::File::open(frame_path)?;
        let expected=120_u64.checked_add((inner.rows.len() as u64).checked_mul(32).ok_or_else(||std::io::Error::other("frame size overflow"))?).ok_or_else(||std::io::Error::other("frame size overflow"))?;
        if original.metadata()?.len()!=expected {return Err(std::io::Error::other("frame size mismatch"));}
        let mut header=[0_u8;56];original.read_exact(&mut header)?;
        if &header[..8]!=b"NBSRFRM1" || &header[8..40]!=run.as_bytes() || header[41..48] != [0;7] || u64::from_le_bytes(header[48..56].try_into().unwrap())!=inner.rows.len() as u64 {
            return Err(std::io::Error::other("frame output identity mismatch"));
        }
        let valid=self.socket_enabled.load(Ordering::Acquire) && !self.invalid.load(Ordering::Relaxed) && !inner.overflow && header[40]==1
            && inner.confirmed[1] && inner.seen_root[1] && inner.terminal.iter().all(Option::is_some) && !inner.rows.is_empty()
            && inner.spans.is_empty() && inner.bounds.within_terminals(&inner.terminal) && headers_complete(&inner.rows,&inner.terminal)
            && inner.rows.iter().all(|r|r.connection==1 && r.receive.is_some_and(|(token,upper,age)|token!=0 && upper.checked_add(age).is_some_and(|v|v<=r.ns)));
        original.seek(SeekFrom::Start(0))?;let mut hash=Sha256::new();let mut buf=[0_u8;65536];loop {let n=original.read(&mut buf)?;if n==0 {break}hash.update(&buf[..n]);}
        let mut options=std::fs::OpenOptions::new();options.write(true).create_new(true);
        #[cfg(unix)] { use std::os::unix::fs::OpenOptionsExt;options.mode(0o600); }
        let file=options.open(path)?;let mut out=std::io::BufWriter::new(file);
        out.write_all(b"NBSRSKT2")?;out.write_all(run.as_bytes())?;out.write_all(&[u8::from(valid),0,0,0,0,0,0,0])?;
        out.write_all(&(inner.rows.len() as u64).to_le_bytes())?;out.write_all(&hash.finalize())?;
        for row in &inner.rows {let (token,upper,age)=row.receive.unwrap_or((0,0,0));out.write_all(&token.to_le_bytes())?;out.write_all(&upper.to_le_bytes())?;out.write_all(&age.to_le_bytes())?;}
        out.flush()?;out.get_ref().sync_all()?;Ok(valid)
    }
}

impl Subscriber for Capture {
    fn enabled(&self, m: &Metadata<'_>) -> bool {
        if m.is_span() {
            return matches!(m.name(), "experiment_connection" | "drive" | "recv")
                || cfg!(feature = "benchmark-recv-trace") && m.name() == "nbsr_recv" && m.target() == "nbsr_socket_frame";
        }
        m.is_event()
            && m.target().starts_with("quinn_proto::connection")
            && ["id", "offset", "len", "fin"]
                .iter()
                .all(|x| m.fields().field(x).is_some())
    }
    fn new_span(&self, attrs: &Attributes<'_>) -> Id {
        #[cfg(feature = "benchmark-recv-trace")]
        let span_observed_ns = if attrs.metadata().name() == "nbsr_recv" { (self.clock)() } else { 0 };
        let mut f = Fields::default();
        attrs.record(&mut f);
        if attrs.metadata().name() == "experiment_connection"
            && (f.malformed || !matches!(f.connection, Some(1 | 2)))
        {
            self.fail();
        }
        let Ok(mut inner) = self.state.try_lock() else {
            self.fail();
            return Id::from_u64(INVALID_ID);
        };
        if attrs.metadata().name() == "experiment_connection" {
            if let Some(id @ 1..=2) = f.connection {
                if inner.seen_root[id as usize] {
                    self.fail();
                }
                inner.seen_root[id as usize] = true;
            }
        }
        if inner.spans.len() >= self.span_cap {
            self.fail();
            return Id::from_u64(INVALID_ID);
        }
        let Some(id) = inner.next.checked_add(1) else {
            self.fail();
            return Id::from_u64(INVALID_ID);
        };
        inner.next = id;
        inner.spans.insert(
            id,
            SpanInfo {
                metadata: attrs.metadata(),
                connection: f.connection,
                #[cfg(feature = "benchmark-recv-trace")]
                receive: if attrs.metadata().name() == "nbsr_recv" {
                    match (f.token, f.age_ns, f.age_ns.and_then(|age| span_observed_ns.checked_sub(age))) {
                        (Some(token @ 1..), Some(age), Some(upper)) => Some((token, upper, age)),
                        _ => { self.fail(); None },
                    }
                } else { None },
                refs: 1,
            },
        );
        inner.span_peak = inner.span_peak.max(inner.spans.len());
        Id::from_u64(id)
    }
    fn record(&self, id: &Id, _: &Record<'_>) {
        if let Ok(inner) = self.state.try_lock() {
            if inner
                .spans
                .get(&id.into_u64())
                .is_none_or(|s| s.connection.is_some())
            {
                self.fail();
            }
        } else {
            self.fail();
        }
    }
    fn record_follows_from(&self, _: &Id, _: &Id) {}
    fn enter(&self, id: &Id) {
        STACK.with(|s| {
            let mut s = s.borrow_mut();
            if s.suppressed > 0 || s.ids.len() >= STACK_MAX {
                self.fail();
                s.suppressed = s.suppressed.saturating_add(1);
            } else {
                s.ids.push(id.into_u64());
            }
        });
    }
    fn exit(&self, id: &Id) {
        STACK.with(|s| {
            let mut s = s.borrow_mut();
            if s.suppressed > 0 {
                s.suppressed -= 1;
            } else if s.ids.pop() != Some(id.into_u64()) {
                self.fail();
            }
        });
    }
    fn current_span(&self) -> Current {
        STACK.with(|s| {
            let s = s.borrow();
            if s.suppressed > 0 {
                self.fail();
                return Current::none();
            }
            match s.ids.last() {
                Some(id) => {
                    if let Ok(inner) = self.state.try_lock() {
                        if let Some(span) = inner.spans.get(id) {
                            return Current::new(Id::from_u64(*id), span.metadata);
                        }
                    }
                    self.fail();
                    Current::none()
                }
                None => Current::none(),
            }
        })
    }
    fn clone_span(&self, id: &Id) -> Id {
        if id.into_u64() == INVALID_ID {
            self.fail();
            return id.clone();
        }
        if let Ok(mut inner) = self.state.try_lock() {
            if let Some(span) = inner.spans.get_mut(&id.into_u64()) {
                if let Some(refs) = span.refs.checked_add(1) {
                    span.refs = refs;
                    return id.clone();
                }
            }
        }
        self.fail();
        id.clone()
    }
    fn try_close(&self, id: Id) -> bool {
        if id.into_u64() == INVALID_ID {
            self.fail();
            return true;
        }
        if let Ok(mut inner) = self.state.try_lock() {
            if let Some(span) = inner.spans.get_mut(&id.into_u64()) {
                if span.refs > 1 {
                    span.refs -= 1;
                    return false;
                }
                if span.refs == 1 {
                    inner.spans.remove(&id.into_u64());
                    return true;
                }
            }
        }
        self.fail();
        false
    }
    fn event(&self, event: &Event<'_>) {
        let ns = (self.clock)();
        let mut fields = Fields::default();
        event.record(&mut fields);
        let Ok(mut inner) = self.state.try_lock() else {
            self.fail();
            return;
        };
        #[cfg(feature = "benchmark-recv-trace")]
        let mut receive = None;
        let connection = STACK.with(|s| {
            let stack = s.borrow();
            let mut drive = false;
            let mut recv = false;
            let mut connection = None;
            if stack.suppressed > 0 {
                self.fail();
                return None;
            }
            for id in stack.ids.iter() {
                let Some(span) = inner.spans.get(id) else {
                    self.fail();
                    return None;
                };
                match span.metadata.name() {
                    "experiment_connection" => connection = span.connection,
                    "drive" => drive = true,
                    "recv" => recv = true,
                    #[cfg(feature = "benchmark-recv-trace")]
                    "nbsr_recv" => {
                        if receive.is_some() || span.receive.is_none() { self.fail(); }
                        receive = span.receive;
                    },
                    _ => (),
                }
            }
            if connection.is_some() && !(drive && recv) {
                self.fail();
            }
            if drive && recv { connection } else { None }
        });
        if fields.malformed || !fields.fin {
            self.fail();
            return;
        }
        let (Some(id), Some(offset), Some(len)) = (fields.id, fields.offset, fields.len) else {
            self.fail();
            return;
        };
        if id.len() > 64 {
            self.fail();
            return;
        }
        let Some(index) = id
            .strip_prefix("client bidirectional stream ")
            .and_then(|n| n.parse::<u64>().ok())
        else {
            self.fail();
            return;
        };
        if index == 0 {
            return;
        } // Control stream precedes NBSR session confirmation.
        if index > 8 || len > 65535 || offset.checked_add(len).is_none() {
            self.fail();
            return;
        }
        if let Some(connection) = connection {
            if connection != 1 || !inner.confirmed[1] {
                self.fail();
                return;
            }
            #[cfg(feature = "benchmark-recv-trace")]
            if self.socket_enabled.load(Ordering::Acquire) && receive.is_none_or(|(_,upper,age)| upper.checked_add(age).is_none_or(|observed| observed > ns)) {
                self.fail();
                return;
            }
            // Account for every valid frame before dropping payload-only events.
            // This preserves end-offset and processing bounds for discarded rows.
            let keep = match inner.bounds.observe((index-1) as usize, offset, len) {
                Ok(keep) => keep,
                Err(()) => { self.fail(); return; }
            };
            if !keep { return; }
            if inner.rows.len() >= self.cap {
                inner.overflow = true;
                self.fail();
            } else {
                inner.rows.push(Row {
                    connection,
                    stream: index * 4,
                    offset,
                    len,
                    ns,
                    #[cfg(feature = "benchmark-recv-trace")]
                    receive,
                });
            }
        } else {
            self.fail();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(stream: u64, offset: u64, len: u64) -> Row {
        Row {
            connection: 1,
            stream,
            offset,
            len,
            ns: 1,
            #[cfg(feature = "benchmark-recv-trace")]
            receive: None,
        }
    }

    #[test]
    fn trace_ignores_payload_only_events_without_losing_header_coverage() {
        let capture=Capture::new(Arc::new(|| 1_u64),8).unwrap();
        tracing::subscriber::with_default(Arc::clone(&capture), || {
            let root=capture.span();let _a=root.enter();capture.confirm(1);
            let drive=tracing::debug_span!("drive");let _b=drive.enter();
            let recv=tracing::trace_span!("recv");let _c=recv.enter();
            for index in 1..=8 {
                let id=format!("client bidirectional stream {index}");
                tracing::trace!(target:"quinn_proto::connection",id=%id,offset=0_u64,len=4_u64,fin=false,"header");
                tracing::trace!(target:"quinn_proto::connection",id=%id,offset=4_u64,len=100_u64,fin=false,"payload");
            }
        });
        let inner=capture.state.lock().unwrap();
        assert!(!capture.invalid.load(Ordering::Relaxed));
        assert!(!inner.overflow);assert_eq!(inner.rows.len(),8);
        assert!(headers_complete(&inner.rows,&[Some(1);8]));
    }

    #[test]
    fn trace_header_overflow_remains_invalid() {
        let capture=Capture::new(Arc::new(|| 1_u64),1).unwrap();
        tracing::subscriber::with_default(Arc::clone(&capture), || {
            let root=capture.span();let _a=root.enter();capture.confirm(1);
            let drive=tracing::debug_span!("drive");let _b=drive.enter();
            let recv=tracing::trace_span!("recv");let _c=recv.enter();
            tracing::trace!(target:"quinn_proto::connection",id=%"client bidirectional stream 1",offset=0_u64,len=4_u64,fin=false,"first");
            tracing::trace!(target:"quinn_proto::connection",id=%"client bidirectional stream 2",offset=0_u64,len=4_u64,fin=false,"overflow");
        });
        assert!(capture.invalid.load(Ordering::Relaxed));
        assert!(capture.state.lock().unwrap().overflow);
    }

    #[test]
    fn trace_unretained_payload_still_constrains_terminal_offsets() {
        let capture=Capture::new(Arc::new(|| 1_u64),8).unwrap();
        tracing::subscriber::with_default(Arc::clone(&capture), || {
            let root=capture.span();let _a=root.enter();capture.confirm(1);
            let drive=tracing::debug_span!("drive");let _b=drive.enter();
            let recv=tracing::trace_span!("recv");let _c=recv.enter();
            tracing::trace!(target:"quinn_proto::connection",id=%"client bidirectional stream 1",offset=1060_u64,len=1_u64,fin=false,"out of range payload");
        });
        let inner=capture.state.lock().unwrap();
        assert!(inner.rows.is_empty());
        assert!(!inner.bounds.within_terminals(&[Some(1);8]));
    }

    #[test]
    fn full_prefix_coverage_requires_every_stream_and_handles_fragmentation() {
        let terminal = [Some(1); 8];
        let mut rows: Vec<Row> = (1..=8).map(|i| row(i * 4, 0, 4)).collect();
        rows[0] = row(4, 0, 2);
        rows.push(row(4, 2, 2));
        assert!(headers_complete(&rows, &terminal));
        rows.pop();
        assert!(!headers_complete(&rows, &terminal));
        rows.push(row(4, 2, 2));
        rows.push(row(4, 1056, 1));
        assert!(!headers_complete(&rows, &terminal));
    }

    #[test]
    fn missing_terminal_excess_rows_or_oversized_fragment_fail_closed() {
        let mut terminal = [Some(1); 8];
        let mut rows: Vec<Row> = (1..=8).map(|i| row(i * 4, 0, 4)).collect();
        terminal[0] = None;
        assert!(!headers_complete(&rows, &terminal));
        terminal[0] = Some(1_000_001);
        assert!(!headers_complete(&rows, &terminal));
        terminal[0] = Some(1);
        rows[0].len = 65536;
        assert!(!headers_complete(&rows, &terminal));
    }

    #[test]
    fn excessive_fragment_processing_cannot_report_complete() {
        let mut terminal = [Some(1); 8];
        terminal[0] = Some(64);
        let mut rows: Vec<Row> = (0..65_000).map(|_| row(4, 0, 65535)).collect();
        rows.push(row(4, 63 * FRAME_BYTES, 4));
        rows.extend((2..=8).map(|i| row(i * 4, 0, 4)));
        assert!(!headers_complete(&rows, &terminal));
    }

    #[test]
    fn trace_capacity_respects_the_service_file_limit() {
        assert!(120 + MAX_ROWS * 32 < 16 * 1024 * 1024);
        assert!(Capture::new(Arc::new(|| 1_u64), MAX_ROWS + 1).is_err());
    }

    #[test]
    fn application_events_before_session_confirmation_are_invalid() {
        let capture = Capture::new(Arc::new(|| 1_u64), 8).unwrap();
        tracing::subscriber::with_default(Arc::clone(&capture), || {
            let root = capture.span();
            let _a = root.enter();
            let drive = tracing::debug_span!("drive");
            let _b = drive.enter();
            let recv = tracing::trace_span!("recv");
            let _c = recv.enter();
            tracing::trace!(target:"quinn_proto::connection",id=%"client bidirectional stream 1",offset=0_u64,len=4_u64,fin=false,"got stream frame");
        });
        assert!(capture.invalid.load(Ordering::Relaxed));
    }

    #[test]
    fn preconfirmation_control_stream_does_not_poison_capture() {
        let capture = Capture::new(Arc::new(|| 1_u64), 8).unwrap();
        tracing::subscriber::with_default(Arc::clone(&capture), || {
            let root = capture.span();
            let _a = root.enter();
            let drive = tracing::debug_span!("drive");
            let _b = drive.enter();
            let recv = tracing::trace_span!("recv");
            let _c = recv.enter();
            tracing::trace!(target:"quinn_proto::connection",id=%"client bidirectional stream 0",offset=0_u64,len=4_u64,fin=false,"got stream frame");
        });
        assert!(!capture.invalid.load(Ordering::Relaxed));
    }

    #[cfg(feature = "benchmark-recv-trace")]
    #[test]
    fn socket_scope_binds_matching_fragment_and_conservative_receive_upper() {
        let capture = Capture::new(Arc::new(|| 100_u64), 8).unwrap();
        capture.enable_socket_diagnostic();
        tracing::subscriber::with_default(Arc::clone(&capture), || {
            let root=capture.span();let _a=root.enter();capture.confirm(1);
            let drive=tracing::debug_span!("drive");let _b=drive.enter();
            let packet=tracing::trace_span!(target:"nbsr_socket_frame", "nbsr_recv",token=7_u64,age_ns=10_u64);let _c=packet.enter();
            let recv=tracing::trace_span!("recv");let _d=recv.enter();
            tracing::trace!(target:"quinn_proto::connection",id=%"client bidirectional stream 1",offset=0_u64,len=4_u64,fin=false,"got stream frame");
        });
        assert!(!capture.invalid.load(Ordering::Relaxed));
        let inner=capture.state.lock().unwrap();
        assert_eq!(inner.rows.len(),1);
        assert_eq!(inner.rows[0].receive,Some((7,90,10)));
        assert_eq!(inner.rows[0].ns,100);
    }
    #[cfg(feature = "benchmark-recv-trace")]
    #[test]
    fn socket_scope_missing_fails_closed_and_disabled_legacy_still_works() {
        for enabled in [false,true] {
            let capture=Capture::new(Arc::new(||100_u64),8).unwrap();
            if enabled {capture.enable_socket_diagnostic();}
            tracing::subscriber::with_default(Arc::clone(&capture), || {
                let root=capture.span();let _a=root.enter();capture.confirm(1);
                let drive=tracing::debug_span!("drive");let _b=drive.enter();
                let recv=tracing::trace_span!("recv");let _c=recv.enter();
                tracing::trace!(target:"quinn_proto::connection",id=%"client bidirectional stream 1",offset=0_u64,len=4_u64,fin=false,"got stream frame");
            });
            assert_eq!(capture.invalid.load(Ordering::Relaxed),enabled);
        }
    }
    #[cfg(feature = "benchmark-recv-trace")]
    #[test]
    fn socket_scope_invalid_age_and_token_fail_closed() {
        for (token,age) in [(0_u64,10_u64),(1,101)] {
            let capture=Capture::new(Arc::new(||100_u64),8).unwrap();
            capture.enable_socket_diagnostic();
            tracing::subscriber::with_default(Arc::clone(&capture), || {
                let root=capture.span();let _a=root.enter();capture.confirm(1);
                let drive=tracing::debug_span!("drive");let _b=drive.enter();
                let packet=tracing::trace_span!(target:"nbsr_socket_frame", "nbsr_recv",token,age_ns=age);let _c=packet.enter();
                let recv=tracing::trace_span!("recv");let _d=recv.enter();
                tracing::trace!(target:"quinn_proto::connection",id=%"client bidirectional stream 1",offset=0_u64,len=4_u64,fin=false,"got stream frame");
            });
            assert!(capture.invalid.load(Ordering::Relaxed));
        }
    }

    #[cfg(feature = "benchmark-recv-trace")]
    #[test]
    fn socket_sidecar_binds_original_frame_hash_and_fails_on_reuse() {
        use sha2::{Digest,Sha256};
        let capture=Capture::new(Arc::new(||100_u64),16).unwrap();capture.enable_socket_diagnostic();
        tracing::subscriber::with_default(Arc::clone(&capture),|| {
            let root=capture.span();let _a=root.enter();capture.confirm(1);
            let drive=tracing::debug_span!("drive");let _b=drive.enter();
            for i in 1..=8 {
                let nbsr=tracing::trace_span!(target:"nbsr_socket_frame","nbsr_recv",token=i as u64,age_ns=10_u64);let _c=nbsr.enter();
                let recv=tracing::trace_span!("recv");let _d=recv.enter();
                let id=format!("client bidirectional stream {i}");
                tracing::trace!(target:"quinn_proto::connection",id=%id,offset=0_u64,len=4_u64,fin=false,"got stream frame");
            }
        });
        for i in 0..8 {capture.record_terminal((i+1)*4,i<<56);}
        let base=std::env::temp_dir().join(format!("nbsr-socket-sidecar-{}",std::process::id()));std::fs::create_dir(&base).unwrap();
        let frame=base.join("frame.bin");let socket=base.join("socket.bin");let run="0123456789abcdef0123456789abcdef";
        assert!(capture.write_after_joins(run,&frame).unwrap());assert!(capture.write_socket_after_joins(run,&socket,&frame).unwrap());
        let data=std::fs::read(&socket).unwrap();assert_eq!(&data[..8],b"NBSRSKT2");assert_eq!(&data[8..40],run.as_bytes());assert_eq!(data[40],1);
        assert_eq!(u64::from_le_bytes(data[48..56].try_into().unwrap()),8);assert_eq!(&data[56..88],Sha256::digest(std::fs::read(&frame).unwrap()).as_slice());
        assert_eq!(data.len(),88+8*24);assert_eq!(u64::from_le_bytes(data[88..96].try_into().unwrap()),1);assert_eq!(u64::from_le_bytes(data[96..104].try_into().unwrap()),90);assert_eq!(u64::from_le_bytes(data[104..112].try_into().unwrap()),10);
        assert!(capture.write_socket_after_joins(run,&socket,&frame).is_err());
        assert!(88+MAX_ROWS*24<16*1024*1024);
    }
    #[cfg(feature = "benchmark-recv-trace")]
    #[test]
    fn socket_sidecar_marks_missing_context_incomplete() {
        let capture=Capture::new(Arc::new(||100_u64),16).unwrap();capture.enable_socket_diagnostic();
        tracing::subscriber::with_default(Arc::clone(&capture),|| {
            let root=capture.span();let _a=root.enter();capture.confirm(1);let drive=tracing::debug_span!("drive");let _b=drive.enter();let recv=tracing::trace_span!("recv");let _c=recv.enter();
            tracing::trace!(target:"quinn_proto::connection",id=%"client bidirectional stream 1",offset=0_u64,len=4_u64,fin=false,"got stream frame");
        });
        for i in 0..8 {capture.record_terminal((i+1)*4,i<<56);}
        let base=std::env::temp_dir().join(format!("nbsr-socket-incomplete-{}",std::process::id()));std::fs::create_dir(&base).unwrap();
        let frame=base.join("frame.bin");let socket=base.join("socket.bin");let run="0123456789abcdef0123456789abcdef";
        assert!(!capture.write_after_joins(run,&frame).unwrap());assert!(!capture.write_socket_after_joins(run,&socket,&frame).unwrap());assert_eq!(std::fs::read(socket).unwrap()[40],0);
    }

    #[test]
    fn rust_producer_writes_valid_and_incomplete_fixtures() {
        let output_dir = std::env::var_os("NBSR_TRACE_TEST_OUTPUT")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let run = "0123456789abcdef0123456789abcdef";
        for (label, streams, expected) in [("valid", 8_u64, true), ("missing", 7_u64, false)] {
            let capture = Capture::new(Arc::new(|| 1_u64), 16).unwrap();
            tracing::subscriber::with_default(Arc::clone(&capture), || {
                let root = capture.span();
                let _a = root.enter();
                capture.confirm(1);
                let drive = tracing::debug_span!("drive");
                let _b = drive.enter();
                let recv = tracing::trace_span!("recv");
                let _c = recv.enter();
                for index in 1..=streams {
                    let id = format!("client bidirectional stream {index}");
                    tracing::trace!(target:"quinn_proto::connection",id=%id,offset=0_u64,len=4_u64,fin=false,"got stream frame");
                }
            });
            for ordinal in 0..8 {
                capture.record_terminal((ordinal + 1) * 4, ordinal << 56);
            }
            let path = output_dir.join(format!("frame-fixture-{label}-{}.bin", std::process::id()));
            assert_eq!(capture.write_after_joins(run, &path).unwrap(), expected);
            let bytes = std::fs::read(&path).unwrap();
            assert_eq!(&bytes[..8], b"NBSRFRM1");
            assert_eq!(bytes[40], u8::from(expected));
            println!("RUST_TRACE_FIXTURE {}", path.display());
        }
    }
}

#[cfg(all(test, feature = "benchmark-recv-trace"))]
#[path = "socket_loopback_tests.rs"]
mod socket_loopback_tests;
