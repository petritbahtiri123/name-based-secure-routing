//! QUIC transport protocol implementation
//!
//! [QUIC](https://en.wikipedia.org/wiki/QUIC) is a modern transport protocol addressing
//! shortcomings of TCP, such as head-of-line blocking, poor security, slow handshakes, and
//! inefficient congestion control. This crate provides a portable userspace implementation. It
//! builds on top of quinn-proto, which implements protocol logic independent of any particular
//! runtime.
//!
//! The entry point of this crate is the [`Endpoint`].
//!
//! # About QUIC
//!
//! A QUIC connection is an association between two endpoints. The endpoint which initiates the
//! connection is termed the client, and the endpoint which accepts it is termed the server. A
//! single endpoint may function as both client and server for different connections, for example
//! in a peer-to-peer application. To communicate application data, each endpoint may open streams
//! up to a limit dictated by its peer. Typically, that limit is increased as old streams are
//! finished.
//!
//! Streams may be unidirectional or bidirectional, and are cheap to create and disposable. For
//! example, a traditionally datagram-oriented application could use a new stream for every
//! message it wants to send, no longer needing to worry about MTUs. Bidirectional streams behave
//! much like a traditional TCP connection, and are useful for sending messages that have an
//! immediate response, such as an HTTP request. Stream data is delivered reliably, and there is no
//! ordering enforced between data on different streams.
//!
//! By avoiding head-of-line blocking and providing unified congestion control across all streams
//! of a connection, QUIC is able to provide higher throughput and lower latency than one or
//! multiple TCP connections between the same two hosts, while providing more useful behavior than
//! raw UDP sockets.
//!
//! Quinn also exposes unreliable datagrams, which are a low-level primitive preferred when
//! automatic fragmentation and retransmission of certain data is not desired.
//!
//! QUIC uses encryption and identity verification built directly on TLS 1.3. Just as with a TLS
//! server, it is useful for a QUIC server to be identified by a certificate signed by a trusted
//! authority. If this is infeasible--for example, if servers are short-lived or not associated
//! with a domain name--then as with TLS, self-signed certificates can be used to provide
//! encryption alone.
#![warn(missing_docs)]
#![warn(unreachable_pub)]
#![warn(clippy::use_self)]

use std::sync::Arc;

mod connection;
mod endpoint;
mod incoming;
mod mutex;
mod recv_stream;
mod runtime;
mod send_stream;
mod work_limiter;

#[cfg(not(wasm_browser))]
pub(crate) use std::time::{Duration, Instant};
#[cfg(wasm_browser)]
pub(crate) use web_time::{Duration, Instant};

#[cfg(feature = "bloom")]
pub use proto::BloomTokenLog;
pub use proto::{
    AckFrequencyConfig, ApplicationClose, Chunk, ClientConfig, ClosedStream, ConfigError,
    ConnectError, ConnectionClose, ConnectionError, ConnectionId, ConnectionIdGenerator,
    ConnectionStats, Dir, EcnCodepoint, EndpointConfig, FrameStats, FrameType, IdleTimeout,
    MtuDiscoveryConfig, NoneTokenLog, NoneTokenStore, PathStats, ServerConfig, Side, StdSystemTime,
    StreamId, TimeSource, TokenLog, TokenMemoryCache, TokenReuseError, TokenStore, Transmit,
    TransportConfig, TransportErrorCode, UdpStats, ValidationTokenConfig, VarInt,
    VarIntBoundsExceeded, Written, congestion, crypto,
};
#[cfg(feature = "qlog")]
pub use proto::{QlogConfig, QlogStream};
#[cfg(any(feature = "rustls-aws-lc-rs", feature = "rustls-ring"))]
pub use rustls;
pub use udp;

pub use crate::connection::{
    AcceptBi, AcceptUni, Connecting, Connection, OpenBi, OpenUni, ReadDatagram, SendDatagram,
    SendDatagramError, ZeroRttAccepted,
};
pub use crate::endpoint::{Accept, Endpoint, EndpointStats};
#[cfg(feature = "nbsr-recv-trace")]
pub use crate::endpoint::nbsr_set_receive_trace;
pub use crate::incoming::{Incoming, IncomingFuture, RetryError};
pub use crate::recv_stream::{ReadError, ReadExactError, ReadToEndError, RecvStream, ResetError};
#[cfg(feature = "runtime-async-std")]
pub use crate::runtime::AsyncStdRuntime;
#[cfg(feature = "runtime-smol")]
pub use crate::runtime::SmolRuntime;
#[cfg(feature = "runtime-tokio")]
pub use crate::runtime::TokioRuntime;
pub use crate::runtime::{AsyncTimer, AsyncUdpSocket, Runtime, UdpPoller, default_runtime};
pub use crate::send_stream::{SendStream, StoppedError, WriteError};

#[cfg(test)]
mod tests;

#[derive(Debug)]
enum ConnectionEvent {
    Close {
        error_code: VarInt,
        reason: bytes::Bytes,
    },
    Proto(proto::ConnectionEvent,Option<(u64,u64,u64)>),
    Rebind(Arc<dyn AsyncUdpSocket>),
}

fn udp_transmit<'a>(t: &proto::Transmit, buffer: &'a [u8]) -> udp::Transmit<'a> {
    udp::Transmit {
        destination: t.destination,
        ecn: t.ecn.map(udp_ecn),
        contents: buffer,
        segment_size: t.segment_size,
        src_ip: t.src_ip,
    }
}

fn udp_ecn(ecn: proto::EcnCodepoint) -> udp::EcnCodepoint {
    match ecn {
        proto::EcnCodepoint::Ect0 => udp::EcnCodepoint::Ect0,
        proto::EcnCodepoint::Ect1 => udp::EcnCodepoint::Ect1,
        proto::EcnCodepoint::Ce => udp::EcnCodepoint::Ce,
    }
}

/// Maximum number of datagrams processed in send/recv calls to make before moving on to other processing
///
/// This helps ensure we don't starve anything when the CPU is slower than the link.
/// Value is selected by picking a low number which didn't degrade throughput in benchmarks.
const IO_LOOP_BOUND: usize = 160;

/// The maximum amount of time that should be spent in `recvmsg()` calls per endpoint iteration
///
/// 50us are chosen so that an endpoint iteration with a 50us sendmsg limit blocks
/// the runtime for a maximum of about 100us.
/// Going much lower does not yield any noticeable difference, since a single `recvmmsg`
/// batch of size 32 was observed to take 30us on some systems.
const RECV_TIME_BOUND: Duration = Duration::from_micros(50);

#[cfg(feature="nbsr-recv-errors")]
#[doc(hidden)]
pub mod recv_errors;

/// Bounded timings for the isolated single-thread benchmark.
#[doc(hidden)]
pub use proto::timing92;
pub mod timing78 {
    use std::{cell::RefCell, hash::{DefaultHasher,Hasher},time::Instant};
    #[derive(Default)]
    struct Trace {
        stats:[[u64;5];3],
        packets: Vec<[u64;3]>,
        frames:Vec<[u64;7]>,
        dropped: u64,
    }
    thread_local! {
        static LOG:RefCell<Trace>=RefCell::new(Trace::default());
        static ZERO:Instant=Instant::now();
    }
    pub fn now()->u64 { ZERO.with(|o|o.elapsed().as_nanos() as u64) }
    pub fn reset() {
        LOG.with(|t| *t.borrow_mut()=Trace{packets:Vec::with_capacity(80),frames:Vec::with_capacity(80),..Trace::default()});
    }
    pub fn cost(kind:usize,ns:u64) {
        LOG.with(|t| {
            let mut s=t.borrow_mut();
            let r=&mut s.stats[kind];
            r[0]+=1; r[1]+=ns; r[2]=r[2].max(ns);
            r[3]+=u64::from(ns>=100_000);
            r[4]+=u64::from(ns>=500_000);
        });
    }
    pub fn frame(seq:u64,ns:u64,worker_ns:u64) {
        if seq & 8191 != 0 || seq & ((1<<56)-1)==0 {return}
        LOG.with(|t| {
            let mut s=t.borrow_mut();
            if s.frames.len()<80 { let [rx,tx,_]=s.stats;
                s.frames.push([seq,ns,worker_ns,rx[0],rx[1],tx[0],tx[1]]); } else {s.dropped+=1;}
        });
    }
    pub fn packet(tx:u64, stamp:u64, data:&[u8]){
        if data.len()<1000 || u16::from_be_bytes([data[data.len()-2],data[data.len()-1]]) & 16383 != 0 {return}
        // Fingerprint only a sparse sample of ciphertext. Never retain packet bytes.
        let mut h=DefaultHasher::new();
        h.write(data);
        LOG.with(|t|{
            let mut s=t.borrow_mut();
            if s.packets.len()<80 {s.packets.push([tx,h.finish(),stamp]);} else {s.dropped+=1;}
        });
    }
    pub fn dump(){
        LOG.with(|t|{
            let s=t.borrow();
            eprintln!("NBSR_LAYER78 [{:?},{:?},{:?},{}]",s.stats,s.packets,s.frames.iter().map(|r|{
                let [tx,rx,w]=proto::timing92::edges(r[0]);
                [r[0],r[1],r[2],r[3],r[4],r[5],r[6],tx,rx,w]
            }).collect::<Vec<_>>(),s.dropped);
        });
    }
}


// Isolated server benchmark. Return to full capacity on a saturated read.
#[doc(hidden)]
pub fn receive_width158(cap: usize, full: bool) -> usize {
    if full { cap } else { cap.min(12) }
}

#[doc(hidden)]
pub fn server_tx_width184(supported: usize) -> usize {
    supported.min(2)
}

// Isolated benchmark server. Empty/short reads use fewer UDP slots.
// A full read expands the next batch, capped by the original socket limit.
#[doc(hidden)]
pub fn receive_width193(cap: usize, width: usize, received: usize) -> usize {
    if received < 4 {
        cap.min(4)
    } else {
        receive_width158(cap, received == width && width >= 12)
    }
}

// SPHERE server experiment. Finish every packet in the current read. On
// short multi-packet reads give the connection driver a turn before probing
// the socket again. Full reads retain adaptive expansion under pressure.
#[doc(hidden)]
pub fn yield_after_rx205(queued: bool, received: usize, width: usize) -> bool {
    queued && received >= 2 && received < width
}
