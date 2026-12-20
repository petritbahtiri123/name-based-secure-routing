#[path="read_edge_retention.rs"]
pub mod edges;
#[path="benchmark_window.rs"]
mod window;
// Bounded correlation observations only; never schedules requests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Key {
    pub stream: u64,
    pub sequence: u64,
}
#[derive(Clone, Debug)]
pub struct Expiration {
    pub partition: usize,
    pub first_slot: u64,
    pub end_slot: u64,
    pub after_ns: u64,
    pub through_ns: u64,
    pub occupant: Option<Key>,
}
pub struct Client {
    pub edge_retention: Option<Box<edges::Retention>>,
    edge_affected: [Option<u64>;8],
    pub rows: Vec<Expiration>,
    pub expired: u64,
    pub overflow: u64,
    active: [Option<Key>; 8],
    cap: usize,
    issued_at: [u64; 8],
    selected: [Option<usize>; 8],
    attempted: [bool; 8],
    timings: Vec<TimingRow>,
    timing_overflow: u64,
    windows: [window::State; 8],
    window_rows: Vec<window::Row>,
    window_overflow: u64,
    previous: [Option<Previous>; 8],
    permit: [Option<(u64, u64, Option<Previous>)>; 8],
    first_permit: [Option<(u64, u64, Option<Previous>)>; 8],
    first_permit_rows: Vec<Option<(u64, u64, Option<Previous>)>>,
}
#[derive(Clone, Copy, Debug)]
pub struct ClientTiming {
    pub read: u64,
    pub validated: u64,
    pub entry: u64,
    pub completion_observed: u64,
    pub response: u64,
    pub residual: u64,
    pub phases: [[u64; 12]; 3],
}
#[derive(Clone, Copy)]
struct Previous { key: Key, issued: u64, read: Option<u64>, observed: u64, response: u64 }
struct TimingRow {
    issuance: Option<(u64, u64, Option<Previous>)>,
    key: Key,
    issued: u64,
    completed: bool,
    data: Option<ClientTiming>,
}
pub const CLIENT_OUTPUT_CAP: usize = 4 * 1024 * 1024;
const TIMING_CAP: usize = 768;
const WINDOW_CAP: usize = 1024;
impl Client {
    pub fn new(cap: usize) -> Self {
        assert!(cap <= 4096);
        Self {
            edge_retention: None,
            edge_affected: [None;8],
            rows: Vec::with_capacity(cap),
            expired: 0,
            overflow: 0,
            active: [None; 8],
            cap,
            issued_at: [0; 8],
            selected: [None; 8],
            attempted: [false; 8],
            timings: Vec::with_capacity(TIMING_CAP),
            timing_overflow: 0,
            windows: [window::State::default();8],
            window_rows: Vec::with_capacity(WINDOW_CAP),
            window_overflow: 0,
            previous: [None; 8],
            permit: [None; 8],
            first_permit: [None; 8],
            first_permit_rows: Vec::with_capacity(WINDOW_CAP),
        }
    }
    // Observations only. Eligibility lower bound is derived offline, never scheduled here.
    pub fn omission_window_starts(&self)->Vec<u64>{
        let mut starts:Vec<_>=self.window_rows.iter().map(|r|r.start).collect();starts.sort_unstable();starts.dedup();starts
    }
    pub fn permit_at(&mut self, p: usize, now: u64, window_start: u64) {
        assert!(window_start <= now && self.active[p].is_none());
        self.windows[p].event(now,1);
        self.permit[p] = Some((now, window_start, self.previous[p]));
        if self.first_permit[p].is_none() { self.first_permit[p] = self.permit[p]; }
    }
    pub fn preceding_completion(&mut self, p: usize, now: u64, read: Option<u64>, response: u64) {
        self.windows[p].event(now,0);
        if let Some(key) = self.active[p] {
            assert!(self.issued_at[p] <= now && read.is_none_or(|r| self.issued_at[p] <= r && r <= now));
            self.previous[p] = Some(Previous { key, issued: self.issued_at[p], read, observed: now, response });
        }
    }
    pub fn issue(&mut self, p: usize, key: Key) {
        self.issue_at(p, key, 0);
    }
    pub fn issue_at(&mut self, p: usize, key: Key, now: u64) {
        assert!(self.active[p].is_none());
        self.windows[p].event(now,2);
        self.active[p] = Some(key);
        self.issued_at[p] = now;
        self.selected[p] = None;
        self.attempted[p] = false;
    }
    pub fn enable_edges(&mut self) {assert!(self.edge_retention.is_none());self.edge_retention=Some(Box::new(edges::Retention::new()));}
    pub fn capture_edges(&mut self,p:usize,read:u64,phases:Option<[crate::benchmark_read_observer::Edges;3]>) {
        if let Some(e)=&mut self.edge_retention {
            let key=self.active[p].expect("edge completion identity");
            e.completed(p,edges::Request{key:[key.stream,key.sequence],issued:self.issued_at[p],read,
                edges:phases.unwrap_or_default()},self.edge_affected[p]);
        }
    }
    pub fn complete(&mut self, p: usize) {
        self.complete_observed(p, None);
    }
    pub fn needs_timing(&self, p: usize) -> bool { self.selected[p].is_some() }
    pub fn complete_observed(&mut self, p: usize, data: Option<ClientTiming>) {
        if let Some(i) = self.selected[p] {
            if let Some(t) = data {
                assert!(self.issued_at[p] <= t.read && t.read <= t.validated && t.validated <= t.entry && t.entry <= t.completion_observed);
            }
            self.timings[i].completed = true;
            self.timings[i].data = data;
        }
        self.selected[p] = None;
        self.active[p] = None;
        self.edge_affected[p] = None;
        self.permit[p] = None;
    }
    pub fn window_boundary(&mut self,p:usize,through:u64,omission:bool) {
        // A multi-window expiration lacks per-window slot attribution; retain
        // interval rows but label that limitation at the enclosing expiry join.
        let single=through.checked_sub(self.windows[p].start)==Some(10_000_000);
        while self.windows[p].start < through {
            let end=(self.windows[p].start+10_000_000).min(through);
            let row=self.windows[p].close(p,end);
            if let Some(e)=&mut self.edge_retention {e.closed_window(p,row.start,row.end,u64::from(omission),single && row.complete);}
            let first = self.first_permit[p].take();
            if let Some((at,start,_)) = first { assert!(start==row.start && at>=row.start && at<row.end); }
            if omission {if self.window_rows.len()<WINDOW_CAP {self.window_rows.push(row);self.first_permit_rows.push(first)}else{self.window_overflow+=1}}
        }
    }
    pub fn expire(&mut self, p: usize, first: u64, end: u64, after: u64, through: u64, full: bool) {
        assert!(p < 8 && first <= end && after < through);
        let count = end - first;
        if count == 0 {
            return;
        }
        if self.edge_retention.is_some() && full && self.active[p].is_some() && self.edge_affected[p].is_none() {self.edge_affected[p]=Some(after);self.edge_retention.as_mut().unwrap().select();}
        self.expired = self.expired.checked_add(count).unwrap();
        if self.rows.len() == self.cap {
            self.overflow = self.overflow.checked_add(count).unwrap();
            return;
        }
        if full && !self.attempted[p] {
            if let Some(key) = self.active[p] {
                self.attempted[p] = true;
                if self.timings.len() == TIMING_CAP {
                    self.timing_overflow = self.timing_overflow.checked_add(1).unwrap();
                } else {
                    self.selected[p] = Some(self.timings.len());
                    self.timings.push(TimingRow { issuance: self.permit[p], key, issued: self.issued_at[p], completed: false, data: None });
                }
            }
        }
        self.rows.push(Expiration {
            partition: p,
            first_slot: first,
            end_slot: end,
            after_ns: after,
            through_ns: through,
            occupant: if full { self.active[p] } else { None },
        });
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServerRow {
    pub key: Key,
    pub to_write: u64,
    pub write: u64,
}
pub struct Server {
    pub rows: Vec<ServerRow>,
    pub attempted: u64,
    pub overflow: u64,
    pub invalid: u64,
    pub ignored: u64,
    cap: usize,
}
impl Server {
    pub fn new(cap: usize) -> Self {
        assert!(cap <= 400000);
        Self {
            rows: Vec::with_capacity(cap),
            attempted: 0,
            overflow: 0,
            invalid: 0,
            ignored: 0,
            cap,
        }
    }
    pub fn record(&mut self, key: Key, read: u64, begin: u64, end: u64) {
        self.attempted = self.attempted.checked_add(1).unwrap();
        if read > begin || begin > end {
            self.invalid += 1;
            return;
        }
        if self.rows.len() == self.cap {
            self.overflow += 1;
            return;
        }
        self.rows.push(ServerRow {
            key,
            to_write: begin - read,
            write: end - begin,
        });
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn window_retention_only_on_omission_and_bounded() {
        let mut c=Client::new(4096);c.window_boundary(0,10_000_000,false);assert!(c.window_rows.is_empty());
        c.window_boundary(0,10_270_000_000,true);assert_eq!(c.window_rows.len(),WINDOW_CAP);assert_eq!(c.window_overflow,2);
        assert!(c.json("00000000000000000000000000000001").len()<CLIENT_OUTPUT_CAP);
    }
    #[test]
    fn issuance_freezes_previous_completion_at_permit() {
        let mut c=Client::new(4);
        let old=Key{stream:4,sequence:0};let current=Key{stream:4,sequence:1};
        c.permit_at(0,5,0);c.issue_at(0,old,10);
        c.preceding_completion(0,30,Some(29),20);c.complete(0);
        c.permit_at(0,40,0);c.issue_at(0,current,45);
        c.expire(0,1,2,0,50,true);
        c.preceding_completion(0,70,Some(69),25);c.complete(0);
        c.permit_at(0,80,50);
        let (permit,start,previous)=c.timings[0].issuance.unwrap();
        assert_eq!((permit,start),(40,0));let previous=previous.unwrap();
        assert_eq!(previous.key,old);assert_eq!((previous.issued,previous.read,previous.observed,previous.response),(10,Some(29),30,20));
        assert!(c.json("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").contains("[4, 1,40,0,[4,0,10,29,30,20]]"));
    }
    #[test]
    fn absent_permit_is_explicit_and_retention_stays_bounded() {
        let mut c=Client::new(4096);
        for seq in 0..TIMING_CAP as u64+2 {
            c.issue_at(0,Key{stream:4,sequence:seq},seq*10);
            c.expire(0,seq,seq+1,seq*10,seq*10+5,true);c.complete(0);
        }
        assert_eq!(c.timings.len(),TIMING_CAP);assert_eq!(c.timing_overflow,2);
        let json=c.json("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        assert!(json.contains("null,null,null"));assert!(json.len()<=CLIENT_OUTPUT_CAP);
    }
    #[test]
    fn expiration_keeps_old_identity_after_completion_and_reuse() {
        let mut c = Client::new(4);
        let k = Key {
            stream: 4,
            sequence: 0,
        };
        c.issue(0, k);
        c.expire(0, 18, 20, 0, 10, true);
        c.complete(0);
        c.issue(
            0,
            Key {
                stream: 4,
                sequence: 1,
            },
        );
        assert_eq!(c.rows[0].occupant, Some(k));
        assert_eq!(c.expired, 2);
    }
    #[test]
    fn unknown_and_overflow_are_counted() {
        let mut c = Client::new(1);
        c.expire(0, 0, 2, 0, 10, true);
        c.expire(0, 2, 5, 10, 25, false);
        assert_eq!(c.rows[0].occupant, None);
        assert_eq!((c.expired, c.overflow), (5, 3));
    }
    #[test]
    fn pending_write_does_not_claim_issued_occupant() {
        let mut c = Client::new(1);
        c.issue(
            0,
            Key {
                stream: 4,
                sequence: 1,
            },
        );
        c.expire(0, 0, 1, 0, 10, false);
        assert_eq!(c.rows[0].occupant, None);
    }
    #[test]
    fn server_uses_only_local_durations_and_counts_invalid_overflow() {
        let k = Key {
            stream: 4,
            sequence: 0,
        };
        let mut s = Server::new(1);
        s.record(k, 1000, 1003, 1010);
        s.record(k, 9, 8, 10);
        s.record(k, 20, 21, 22);
        assert_eq!(
            s.rows,
            vec![ServerRow {
                key: k,
                to_write: 3,
                write: 7
            }]
        );
        assert_eq!((s.attempted, s.invalid, s.overflow), (3, 1, 1));
    }
}

impl Client {
    pub fn json(&self, run: &str) -> String {
        use std::fmt::Write;
        assert!(valid_run(run));
        let mut out = BoundedJson(String::new());
        write!(out,"{{\"schema\":\"nbsr-correlation-client-v3\",\"run\":\"{}\",\"expired\":{},\"overflow\":{},\"rows\":[",run,self.expired,self.overflow).unwrap();
        for (i,r) in self.rows.iter().enumerate() {
            if i>0 { write!(out,",").unwrap(); }
            write!(out,"[{},{},{},{},{},",r.partition,r.first_slot,r.end_slot,r.after_ns,r.through_ns).unwrap();
            match r.occupant { Some(k)=>write!(out,"[{},{}]",k.stream,k.sequence).unwrap(), None=>write!(out,"null").unwrap() }
            write!(out,"]").unwrap();
        }
        write!(out,"],\"timing_overflow\":{},\"timings\":[",self.timing_overflow).unwrap();
        for (i,r) in self.timings.iter().enumerate() {
            if i>0 { write!(out,",").unwrap(); }
            let status=if r.data.is_some(){2}else if r.completed{1}else{0};
            write!(out,"[{},{},{},{},",r.key.stream,r.key.sequence,r.issued,status).unwrap();
            match r.data {
                None=>write!(out,"null").unwrap(),
                Some(t)=>write!(out,"[{},{},{},{},{},{},{:?}]",t.read,t.validated,t.entry,t.completion_observed,t.response,t.residual,t.phases).unwrap(),
            }
            write!(out,"]").unwrap();
        }
        write!(out,"],\"issuance\":[").unwrap();
        for (i,r) in self.timings.iter().enumerate() {
            if i>0 { write!(out,",").unwrap(); }
            write!(out,"[{}, {},",r.key.stream,r.key.sequence).unwrap();
            match r.issuance {
                None=>write!(out,"null,null,null").unwrap(),
                Some((permit,start,previous))=>{
                    write!(out,"{permit},{start},").unwrap();
                    match previous {
                        None=>write!(out,"null").unwrap(),
                        Some(v)=>write!(out,"[{},{},{},{},{},{}]",v.key.stream,v.key.sequence,v.issued,v.read.map_or("null".to_owned(),|n|n.to_string()),v.observed,v.response).unwrap(),
                    }
                }
            }
            write!(out,"]").unwrap();
        }
        assert_eq!(self.window_rows.len(),self.first_permit_rows.len());
        write!(out,"],\"first_permits\":[").unwrap();
        for (i,(r,first)) in self.window_rows.iter().zip(&self.first_permit_rows).enumerate() {
            if i>0 {write!(out,",").unwrap();}
            write!(out,"[{},{},{},",r.partition,r.start,r.end).unwrap();
            match first {
                None=>write!(out,"null,null").unwrap(),
                Some((permit,start,previous))=>{
                    assert_eq!(*start,r.start);write!(out,"{permit},").unwrap();
                    match previous {
                        None=>write!(out,"null").unwrap(),
                        Some(v)=>write!(out,"[{},{},{},{},{},{}]",v.key.stream,v.key.sequence,v.issued,v.read.map_or("null".to_owned(),|n|n.to_string()),v.observed,v.response).unwrap(),
                    }
                }
            }
            write!(out,"]").unwrap();
        }
        write!(out,"],\"window_accounting\":{{\"overflow\":{},\"rows\":[",self.window_overflow).unwrap();
        for (i,r) in self.window_rows.iter().enumerate() {
            if i>0 {write!(out,",").unwrap();}
            write!(out,"[{},{},{},{},{},{},{},{},{},{},{},{},{}]",r.partition,r.start,r.end,r.gap,r.pending,r.response,r.inflight,r.unknown,r.permits,r.issues,r.completions,r.first.map_or("null".to_owned(),|v|v.to_string()),r.complete).unwrap();
        }
        write!(out,"]}}}}").unwrap();
        out.0
    }
}
struct BoundedJson(String);
impl std::fmt::Write for BoundedJson {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        if s.len()>CLIENT_OUTPUT_CAP-self.0.len() { return Err(std::fmt::Error); }
        self.0.push_str(s); Ok(())
    }
}
pub fn valid_run(s: &str) -> bool {
    s.len() == 32
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
impl Server {
    pub fn bytes(&self, run: &str) -> Vec<u8> {
        assert!(valid_run(run));
        let mut b = Vec::with_capacity(80 + self.rows.len() * 32);
        b.extend_from_slice(b"NBSRCOR1");
        b.extend_from_slice(run.as_bytes());
        for n in [
            self.attempted,
            self.invalid,
            self.overflow,
            self.ignored,
            self.rows.len() as u64,
        ] {
            b.extend_from_slice(&n.to_le_bytes());
        }
        for r in &self.rows {
            for n in [r.key.stream, r.key.sequence, r.to_write, r.write] {
                b.extend_from_slice(&n.to_le_bytes());
            }
        }
        b
    }
}

#[derive(Clone)]
pub struct Output {
    pub run: String,
    pub path: std::path::PathBuf,
}
impl Output {
    pub fn write_client(&self, bytes: &[u8]) -> std::io::Result<()> {
        if bytes.len()>CLIENT_OUTPUT_CAP { return Err(std::io::Error::other("client correlation output bound")); }
        self.write(bytes)
    }
    pub fn from_env() -> Result<Option<Self>, &'static str> {
        match (
            std::env::var("NBSR_CORRELATION_RUN"),
            std::env::var("NBSR_CORRELATION_FILE"),
        ) {
            (Err(std::env::VarError::NotPresent), Err(std::env::VarError::NotPresent)) => Ok(None),
            (Ok(run), Ok(path)) => {
                let path = std::path::PathBuf::from(path);
                if !valid_run(&run) || !path.is_absolute() || path.exists() {
                    return Err("invalid correlation output");
                }
                Ok(Some(Self { run, path }))
            }
            _ => Err("paired correlation settings required"),
        }
    }
    pub fn write(&self, bytes: &[u8]) -> std::io::Result<()> {
        use std::io::Write;
        if bytes.len() > 80 + 400000 * 32 {
            return Err(std::io::Error::other("correlation output bound"));
        }
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&self.path)?;
        f.write_all(bytes)?;
        f.sync_all()
    }
}

#[cfg(test)]
mod output_tests {
    use super::*;
    fn timing() -> ClientTiming {
        ClientTiming { read:2,validated:3,entry:4,completion_observed:5,response:7,residual:1,phases:[[0;12];3] }
    }
    #[test]
    fn repeated_expiry_one_timing_and_reuse_does_not_overwrite() {
        let mut c=Client::new(4);
        c.issue_at(0,Key{stream:4,sequence:1},1);
        c.expire(0,0,1,0,10,true); c.expire(0,1,2,10,20,true);
        assert!(c.needs_timing(0)); c.complete_observed(0,Some(timing()));
        c.issue_at(0,Key{stream:4,sequence:2},6); c.complete_observed(0,None);
        assert_eq!(c.timings.len(),1); assert_eq!(c.timings[0].data.unwrap().completion_observed,5);
        assert_eq!(c.rows.len(),2);
    }
    #[test]
    fn pending_missing_overflow_and_no_expiry_are_distinct() {
        let mut c=Client::new(4096);
        c.issue(0,Key{stream:4,sequence:0});c.complete(0);assert!(c.timings.is_empty());
        for i in 0..TIMING_CAP as u64+1 {
            c.issue(0,Key{stream:4,sequence:i+1});c.expire(0,i,i+1,i,i+1,true);
            if i<TIMING_CAP as u64 { assert!(c.needs_timing(0)); }
            c.expire(0,i,i+1,i,i+1,true); // repeated links do not inflate timing overflow
            c.complete(0);
        }
        assert_eq!(c.timings.len(),TIMING_CAP);assert_eq!(c.timing_overflow,1);
        assert!(c.timings.iter().all(|t| t.completed && t.data.is_none()));
        let mut pending=Client::new(1);pending.issue(0,Key{stream:4,sequence:1});pending.expire(0,0,1,0,10,true);
        assert!(!pending.timings[0].completed);
    }
    #[test]
    fn maximum_serialization_and_writer_are_bounded() {
        use std::fmt::Write;
        let mut c=Client::new(4096);
        for i in 0..4096 {
            c.rows.push(Expiration{partition:7,first_slot:u64::MAX,end_slot:u64::MAX,after_ns:u64::MAX,through_ns:u64::MAX,occupant:Some(Key{stream:u64::MAX,sequence:u64::MAX})});
            if i<TIMING_CAP {c.timings.push(TimingRow{issuance:Some((u64::MAX,u64::MAX,Some(Previous{key:Key{stream:u64::MAX,sequence:u64::MAX},issued:u64::MAX,read:Some(u64::MAX),observed:u64::MAX,response:u64::MAX}))),key:Key{stream:u64::MAX,sequence:u64::MAX},issued:u64::MAX,completed:true,data:Some(ClientTiming{read:u64::MAX,validated:u64::MAX,entry:u64::MAX,completion_observed:u64::MAX,response:u64::MAX,residual:u64::MAX,phases:[[u64::MAX;12];3]})});}
        }
        assert!(c.json(&"f".repeat(32)).len()<CLIENT_OUTPUT_CAP);
        let mut b=BoundedJson("x".repeat(CLIENT_OUTPUT_CAP));assert!(b.write_str("x").is_err());assert_eq!(b.0.len(),CLIENT_OUTPUT_CAP);
        let out=Output{run:"f".repeat(32),path:std::path::PathBuf::from("must-not-be-created-client-cap")};
        assert!(out.write_client(&vec![0;CLIENT_OUTPUT_CAP+1]).is_err());assert!(!out.path.exists());
    }
    #[test]
    fn client_schema_retains_expiration_linked_timing_coverage() {
        let mut c = Client::new(1);
        c.issue(0, Key { stream: 4, sequence: 1 });
        c.expire(0, 0, 1, 0, 10, true);
        c.complete(0);
        let json = c.json(&"1".repeat(32));
        assert!(json.contains("nbsr-correlation-client-v3"));
        assert!(json.contains("\"timings\":[[4,1,0,1,null]]"));
    }
    #[test]
    fn serialization_bounds_and_ignored_frames() {
        let mut s = Server::new(1);
        s.attempted = 1;
        s.ignored = 1;
        let b = s.bytes(&"1".repeat(32));
        assert_eq!(b.len(), 80);
        assert_eq!(u64::from_le_bytes(b[64..72].try_into().unwrap()), 1);
        let c = Client::new(0);
        assert!(c.json(&"1".repeat(32)).contains("\"expired\":0"));
        assert!(!valid_run(&"A".repeat(32)));
        assert!(!valid_run("../x"));
    }
    #[test]
    fn output_refuses_overwrite() {
        let path = std::env::temp_dir().join(format!(
            "nbsr-correlation-output-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let out = Output {
            run: "1".repeat(32),
            path: path.clone(),
        };
        out.write(b"first").unwrap();
        assert!(out.write(b"second").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"first");
        std::fs::remove_file(path).unwrap();
    }
}

#[cfg(test)]
#[path="predecessor_tests.rs"] mod predecessor_tests;

#[cfg(test)] mod split_detail_retention_regression {
 use super::*;
 #[test] fn observed_windows_fit_and_overflow_remains_explicit(){
  let mut c=Client::new(4096);c.window_boundary(0,8_810_000_000,true);
  assert_eq!((c.window_rows.len(),c.window_overflow),(881,0));
  c.window_boundary(0,10_250_000_000,true);assert_eq!((c.window_rows.len(),c.window_overflow),(1024,1));
 }
 #[test] fn observed_timings_fit_and_overflow_remains_explicit(){
  let mut c=Client::new(4096);for n in 0..769 {c.issue_at(0,Key{stream:4,sequence:n},n*10);c.expire(0,n,n+1,n*10,n*10+5,true);c.complete(0);}
  assert_eq!((c.timings.len(),c.timing_overflow),(768,1));
 }
}
