//! Candidate SPHERE B5 setup only. No command-line entry or traffic authorization.
//! On any failure the supervisor must retire the entire session, never retry it.
use nbsr_transport::{
    ApplicationStream, AuthenticatedConnection, STREAM_CREDIT_COUNT, SharedControlSession,
    StreamCreditSnapshot,
};
use std::time::Duration;

const WIDTH: usize = 12;
#[test]
fn sphere_credit_setup_remote_wakes97() {
    let rt = nbsr_transport::p2a_benchmark::build_benchmark_runtime(1).unwrap();
    rt.block_on(async {
        let mut tasks = tokio::task::JoinSet::new();
        let mut senders = Vec::new();
        let (ready, mut seen) = tokio::sync::mpsc::channel(WIDTH);
        for id in 0..WIDTH {
            let (tx, rx) = tokio::sync::oneshot::channel();
            senders.push(tx);
            let ready = ready.clone();
            tasks.spawn(async move {
                ready.send(id).await.unwrap();
                assert_eq!(rx.await.unwrap(), id);
                1usize << id
            });
        }
        for _ in 0..WIDTH { seen.recv().await.unwrap(); }
        let sender = std::thread::spawn(move || {
            for (id, tx) in senders.into_iter().enumerate() { tx.send(id).unwrap(); }
        });
        let mut bits = 0;
        while let Some(result) = tasks.join_next().await {
            let bit = result.unwrap();
            assert_eq!(bits & bit, 0);
            bits |= bit;
        }
        sender.join().unwrap();
        assert_eq!(bits, (1usize << WIDTH) - 1);
    });
}
#[test]
fn sphere_credit_setup_interval93(){
    quinn::TokioRuntime::check102();
    use quinn::timing92 as m;
    m::write(4,1,10);m::accepted(4,100);m::encoded(4,100,104);m::sent(25);
    m::batch(Some(30));m::received(4,4);m::wake(4,50);m::read(4,1,55,0);
    m::complete93(0,1999,400_000);
    m::check93();
    m::check147();
}

fn check(state: StreamCreditSnapshot, epoch: u64, ids: &[u64]) -> Result<(), &'static str> {
    if ids.len() > WIDTH || ids.iter().enumerate().any(|(i, id)| ids[..i].contains(id)) {
        return Err("invalid stream set");
    }
    if state.current_epoch != epoch
        || state.active_epochs != 1
        || state.draining_epoch.is_some()
        || state.pending_refill.is_some()
        || state.replay_limit < WIDTH
        || state.replay_entries != ids.len()
        || usize::from(state.remaining_credits) + ids.len() != usize::from(STREAM_CREDIT_COUNT)
    {
        return Err("credit accounting mismatch");
    }
    Ok(())
}

// Fixed by the including binary. Only a complete batch can reach the B5 worker boundary.
#[allow(dead_code)]
pub(super) async fn prepare(
    connection: &AuthenticatedConnection,
    session: &SharedControlSession,
    channel: [u8; 16],
) -> Result<[ApplicationStream; WIDTH], &'static str> {
    tokio::time::timeout(Duration::from_secs(5), async {
        let initial = session
            .inspect(|s| s.stream_credit_snapshot(channel))
            .map_err(|_| "missing credit authority")?;
        let epoch = initial.current_epoch;
        check(initial, epoch, &[])?;
        let mut streams = Vec::with_capacity(WIDTH);
        let mut ids = Vec::with_capacity(WIDTH);
        for _ in 0..WIDTH {
            let stream = if super::SPHERE_SOURCE {
                connection
                    .open_credited_session_stream(session, channel)
                    .await
            } else {
                connection
                    .accept_credited_session_stream(session, channel)
                    .await
            }
            .map_err(|_| "credit admission failed")?;
            ids.push(stream.id());
            session.inspect(|s| {
                for id in &ids {
                    s.application_stream_permit(channel, *id)
                        .map_err(|_| "missing permit")?;
                }
                check(
                    s.stream_credit_snapshot(channel)
                        .map_err(|_| "lost authority")?,
                    epoch,
                    &ids,
                )
            })?;
            streams.push(stream);
        }
        streams.try_into().map_err(|_| "incomplete credit batch")
    })
    .await
    .map_err(|_| "credit setup timeout")?
}

#[test]
fn fresh_window_through_twelve_admissions() {
    let mut state = StreamCreditSnapshot {
        current_epoch: 1,
        draining_epoch: None,
        remaining_credits: STREAM_CREDIT_COUNT,
        pending_refill: None,
        active_epochs: 1,
        replay_entries: 0,
        replay_limit: WIDTH,
    };
    let mut ids = Vec::new();
    check(state, 1, &ids).unwrap();
    for i in 1..=WIDTH {
        ids.push(4 * i as u64);
        assert!(check(state, 1, &ids).is_err());
        state.remaining_credits -= 1;
        state.replay_entries += 1;
        check(state, 1, &ids).unwrap();
    }
    for bad in [
        StreamCreditSnapshot {
            pending_refill: Some(2),
            ..state
        },
        StreamCreditSnapshot {
            current_epoch: 2,
            ..state
        },
        StreamCreditSnapshot {
            draining_epoch: Some(0),
            ..state
        },
        StreamCreditSnapshot {
            active_epochs: 2,
            ..state
        },
        StreamCreditSnapshot {
            replay_entries: 11,
            ..state
        },
        StreamCreditSnapshot {
            replay_limit: 11,
            ..state
        },
        StreamCreditSnapshot {
            remaining_credits: 53,
            ..state
        },
    ] {
        assert!(check(bad, 1, &ids).is_err());
    }
    ids[11] = ids[0];
    assert!(check(state, 1, &ids).is_err());
    ids[11] = 48;
    ids.push(52);
    assert!(
        check(
            StreamCreditSnapshot {
                replay_entries: 13,
                replay_limit: 13,
                remaining_credits: 51,
                ..state
            },
            1,
            &ids
        )
        .is_err()
    );
}

// Workload check only. The external launcher still authenticates both commands.
fn matches_profile(args: &[String], streams: Option<&str>) -> bool {
    let expected: &[&str] = if super::SPHERE_SOURCE { &["--samples", "1", "--authority-dir", "*", "--endpoint", "*", "--payload-bytes", "1024", "--p2a-streams", "12", "--p2a-runtime-workers", "1", "--p2a-outstanding-per-stream", "1", "--p2a-warmup-seconds", "3", "--p2a-duration-seconds", "20", "--p2a-groups", "1", "--p2a-progress-seconds", "1", "--b5-rate-numerator", "28000", "--b5-rate-denominator", "1", "--b5-diagnostics", "0", "--b5-boundary-pairs", "0", "--b5-runtime-cpu-clock", "0", "--b5-origin-record", "1", "--p2a-cleanup-report", "*", "--benchmark-client-bind", "192.0.2.2:0"] } else { &["--ready", "*", "--result", "*", "--authority-dir", "*", "--completion-ack", "*", "--p2a-runtime-workers", "1", "--p2a-cleanup-report", "*", "--benchmark-listen", "192.0.2.1:0"] };
    if super::SPHERE_SOURCE {
        let address = args.windows(2).find(|w| w[0]=="--endpoint")
            .and_then(|w| w[1].parse::<std::net::SocketAddrV4>().ok());
        if !address.is_some_and(|a| a.ip().octets()==[192,0,2,1] && a.port()!=0) {return false;}
    }
    streams == if super::SPHERE_SOURCE { None } else { Some("12") } &&
    args.len()==expected.len() && args.iter().zip(expected).all(|(a,&e)|
        if e=="*" { !a.is_empty() && !a.starts_with("--") } else { a==e })
}
pub(super) fn matches_sphere_workload() -> bool {
    matches_profile(&std::env::args().skip(1).collect::<Vec<_>>(), std::env::var("NBSR_P2A_STREAMS").ok().as_deref())
}
#[test]
fn sphere_workload() {
    let expected: &[&str] = if super::SPHERE_SOURCE { &["--samples", "1", "--authority-dir", "*", "--endpoint", "*", "--payload-bytes", "1024", "--p2a-streams", "12", "--p2a-runtime-workers", "1", "--p2a-outstanding-per-stream", "1", "--p2a-warmup-seconds", "3", "--p2a-duration-seconds", "20", "--p2a-groups", "1", "--p2a-progress-seconds", "1", "--b5-rate-numerator", "28000", "--b5-rate-denominator", "1", "--b5-diagnostics", "0", "--b5-boundary-pairs", "0", "--b5-runtime-cpu-clock", "0", "--b5-origin-record", "1", "--p2a-cleanup-report", "*", "--benchmark-client-bind", "192.0.2.2:0"] } else { &["--ready", "*", "--result", "*", "--authority-dir", "*", "--completion-ack", "*", "--p2a-runtime-workers", "1", "--p2a-cleanup-report", "*", "--benchmark-listen", "192.0.2.1:0"] };
    let mut a:Vec<_>=expected.iter().map(|v|v.to_string()).collect();
    let streams=if super::SPHERE_SOURCE {None} else {Some("12")};
    if super::SPHERE_SOURCE {
        let i=a.iter().position(|v|v=="--endpoint").unwrap()+1;
        assert!(!matches_profile(&a,streams));
        a[i]="192.0.2.1:4433".into();
    }
    assert!(matches_profile(&a,streams));
    if super::SPHERE_SOURCE {
        let mut old = a.clone();
        let i = old.iter().position(|v| v == "--b5-rate-numerator").unwrap() + 1;
        old[i] = "26000".into();
        assert!(!matches_profile(&old, streams));
    }
    assert!(!matches_profile(&a,Some("8")));
    if super::SPHERE_SOURCE {
        let mut prior=a.clone();
        let i=prior.iter().position(|s|s=="--p2a-streams").unwrap()+1;
        prior[i]="8".into();
        assert!(!matches_profile(&prior,None));
    }
    assert!(!matches_profile(&a,Some("7")));
    for i in 0..a.len() {
        if expected[i]=="*" {continue}
        let old=std::mem::replace(&mut a[i],"changed".into());
        assert!(!matches_profile(&a,streams));
        a[i]=old;
    }
    a.push("--admission-mode".into());
    assert!(!matches_profile(&a,streams));
}

#[cfg(test)]
#[path = "../../benchmark_frame.rs"]
mod framing;

#[test]
fn framing_matches_split_writes() {
    let mut buf = [0xff; framing::CAP];
    for size in (0..=1052).rev() {
        let body: Vec<u8> = (0..size).map(|i| (i % 253) as u8).collect();
        let mut expected = (size as u32).to_be_bytes().to_vec();
        expected.extend_from_slice(&body);
        assert_eq!(framing::small_frame(&body, &mut buf).unwrap(), expected);
    }
    for size in [1053, 16384] {
        assert!(framing::small_frame(&vec![0; size], &mut buf).is_none());
    }
}

#[test]
fn fixed_frame_requires_valid_prefix_and_complete_body() {
    let mut bytes = [0; framing::CAP];
    let payload = [19u8; 1052];
    framing::small_frame(&payload, &mut bytes).unwrap();
    for filled in 0..framing::CAP {
        assert_eq!(framing::complete(&bytes, filled), Ok(false));
    }
    assert_eq!(framing::complete(&bytes, framing::CAP), Ok(true));
    assert!(framing::complete(&bytes, framing::CAP + 1).is_err());
    for length in [0u32, 1051, 1053, u32::MAX] {
        bytes[..4].copy_from_slice(&length.to_be_bytes());
        assert_eq!(framing::complete(&bytes, 3), Ok(false));
        assert!(framing::complete(&bytes, 4).is_err());
        assert!(framing::complete(&bytes, framing::CAP).is_err());
    }
}

#[test]
fn single_worker_services_all_twelve_tasks() {
    use nbsr_transport::p2a_benchmark::build_benchmark_runtime;
    assert!(build_benchmark_runtime(0).is_err());
    let rt = build_benchmark_runtime(1).unwrap();
    assert_eq!(rt.metrics().num_workers(), 1);
    rt.block_on(async {
        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(WIDTH));
        let mut tasks = tokio::task::JoinSet::new();
        for id in 0..WIDTH {
            let start = barrier.clone();
            tasks.spawn(async move {
                start.wait().await;
                tokio::task::yield_now().await;
                1u16 << id
            });
        }
        let mut seen = 0;
        while let Some(result) = tasks.join_next().await {
            seen |= result.unwrap();
        }
        assert_eq!(seen, (1u16 << WIDTH)-1);
    });
}

#[test]
fn single_worker_repeated_wakes_preserve_all_streams() {
    let rt = nbsr_transport::p2a_benchmark::build_benchmark_runtime(1).unwrap();
    rt.block_on(async {
        let mut tasks = tokio::task::JoinSet::new();
        for id in 0..WIDTH {
            tasks.spawn(async move {
                for _ in 0..64 {
                    tokio::task::yield_now().await;
                }
                1u16 << id
            });
        }
        let mut seen = 0;
        while let Some(result) = tasks.join_next().await {
            let bit = result.unwrap();
            assert_eq!(seen & bit, 0);
            seen |= bit;
        }
        assert_eq!(seen, (1u16 << WIDTH)-1);
    });
}

pub fn sched_row(elapsed: u64) -> [u64; 4] {
    use std::os::unix::fs::FileExt;
    thread_local! {
        static SCHED:std::fs::File=std::fs::File::open("/proc/thread-self/schedstat").expect("thread schedstat");
    }
    SCHED.with(|file|{
        let mut buf=[0u8;128];
        let len=file.read_at(&mut buf,0).expect("thread schedstat read");
        assert!(len>0 && len<buf.len() && buf[len-1]==b'\n');
        parse_row(elapsed,std::str::from_utf8(&buf[..len]).unwrap())
    })
}


// One observation per observed bucket on the same single-thread worker.
// Empty buckets and cross-bucket differences are never counted as zero wait.
thread_local! {
    static WAIT79:std::cell::RefCell<Vec<(u64,u64)>>=std::cell::RefCell::new(Vec::with_capacity(3201));
}
pub fn sample79(ns:u64) {
    WAIT79.with(|log| {
        let mut log=log.borrow_mut();
        if log.len()<3201 && log.last().is_none_or(|&(t,_)|ns/10_000_000>t/10_000_000) {
            log.push((ns,sched_row(ns)[2]));
        }
    });
}
fn pack79(log:&[(u64,u64)])->String {
    use std::fmt::Write;
    let mut code=String::with_capacity(log.len()*8);
    for (i,&(ns,wait)) in log.iter().enumerate(){
        let bucket=ns/10_000_000;
        let prior=if i==0 {0} else {1+log[i-1].0/10_000_000};
        if bucket>prior {write!(code,"ffff{:04x}",bucket-prior).unwrap();}
        let delta=if i==0 || bucket!=prior {65535} else {
            (wait.checked_sub(log[i-1].1).expect("scheduler wait regressed")/1000).min(65535)
        };
        write!(code,"{:04x}{:04x}",ns%10_000_000/1000,delta).unwrap();
    }
    code
}

fn compact147(code:&str)->String {
    const A:&[u8;64]=b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out=String::new();
    let (mut word,mut bits)=(0u32,0);
    for x in code.bytes() {
        word=word<<4 | (x as char).to_digit(16).unwrap();
        bits+=4;
        if bits>=6 {bits-=6;out.push(A[((word>>bits)&63)as usize]as char);}
    }
    if bits>0 {out.push(A[((word<<(6-bits))&63)as usize]as char);}
    out
}
#[test]
fn sphere_credit_setup_compact147(){
    assert_eq!(compact147("0003ffff"),"AAP__w");
    assert_eq!(compact147("000000000000"),"AAAAAAAA");
}
pub fn report79(slept:usize){
    WAIT79.with(|log|eprintln!("NBSR_CPU147 {} {}",slept,compact147(&pack79(&log.borrow()))));
}
#[test]
fn sphere_credit_setup_cpu79_no_filled_gaps(){
    assert_eq!(pack79(&[(3000,0),(10_009_000,50_100),(30_001_000,56_000),(40_002_000,60_000)]),
        "0003ffff00090032ffff00010001ffff00020004");
}
fn parse_row(elapsed: u64, sample: &str) -> [u64; 4] {
    let mut fields = sample.split_whitespace().map(|v| v.parse::<u64>().unwrap());
    let row = [elapsed, fields.next().unwrap(), fields.next().unwrap(), fields.next().unwrap()];
    assert!(fields.next().is_none());
    row
}

#[test]
fn layer78_sphere_credit_setup_fresh_counters() {
    let before=sched_row(0);
    // Schedstat is accounted at a scheduler tick or switch. Force a switch in this test only.
    std::thread::sleep(std::time::Duration::from_millis(2));
    let after=sched_row(1);
    assert_eq!(after[0],1);
    assert!(after[1]>before[1] && after[2]>=before[2] && after[3]>=before[3]);
}
#[test]
fn schedstat_fields_and_thread() {
    assert_eq!(parse_row(4,"9876543210 12 8 "), [4,9876543210,12,8]);
    let a = sched_row(0);
    let b = sched_row(1);
    assert!(a.iter().zip(b.iter()).all(|(x,y)| x<=y));
}

#[test]
#[should_panic]
fn schedstat_no_missing_counter() {
    parse_row(1,"2 3");
}

#[test]
fn sphere_credit_setup_ordered_response113() {
    let mut wire = [0u8; framing::CAP];
    framing::small_frame(&[19; 1052], &mut wire).unwrap();
    let mut buf = [0xff; framing::CAP];
    assert_eq!(framing::first113(&wire, &mut buf), Ok(true));
    assert_eq!(buf, [0xff; framing::CAP]);
    for n in 1..framing::CAP {
        buf.fill(0xff);
        assert_eq!(framing::first113(&wire[..n], &mut buf), Ok(false));
        buf[n..].copy_from_slice(&wire[n..]);
        assert_eq!(framing::complete(&buf, framing::CAP), Ok(true));
        assert_eq!(wire, buf);
    }
    assert!(framing::first113(&[], &mut buf).is_err());
    assert!(framing::first113(&[0; framing::CAP+1], &mut buf).is_err());
    wire[3] ^= 1;
    assert!(framing::first113(&wire, &mut buf).is_err());
    assert!(framing::first113(&wire[..4], &mut buf).is_err());
    assert_eq!(framing::first113(&wire[..3], &mut buf), Ok(false));
    buf[3] = wire[3];
    assert!(framing::complete(&buf, 4).is_err());
}

#[test]
fn client141_write_and_wake_all_streams() {
    let rt = nbsr_transport::p2a_benchmark::build_benchmark_runtime(1).unwrap();
    assert_eq!(rt.metrics().num_workers(), 1);
    rt.block_on(async {
        let mut tasks = tokio::task::JoinSet::new();
        for stream in 0..12u32 {
            let (tx, mut rx) = tokio::sync::mpsc::channel::<(u32, tokio::sync::oneshot::Sender<u32>)>(1);
            tasks.spawn(async move {
                for seq in 0..64 {
                    let (v, reply) = rx.recv().await.unwrap();
                    assert_eq!(v, stream * 64 + seq);
                    reply.send(v).unwrap();
                }
                0u16
            });
            tasks.spawn(async move {
                for seq in 0..64 {
                    let v = stream * 64 + seq;
                    let (reply, wait) = tokio::sync::oneshot::channel();
                    tx.send((v, reply)).await.unwrap();
                    assert_eq!(wait.await.unwrap(), v);
                }
                1u16 << stream
            });
        }
        let mut seen = 0;
        while let Some(x) = tasks.join_next().await { seen |= x.unwrap(); }
        assert_eq!(seen, 4095);
    });
}
