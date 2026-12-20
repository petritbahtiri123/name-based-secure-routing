//! Low-level protocol logic for the QUIC protoocol
//!
//! quinn-proto contains a fully deterministic implementation of QUIC protocol logic. It contains
//! no networking code and does not get any relevant timestamps from the operating system. Most
//! users may want to use the futures-based quinn API instead.
//!
//! The quinn-proto API might be of interest if you want to use it from a C or C++ project
//! through C bindings or if you want to use a different event loop than the one tokio provides.
//!
//! The most important types are `Endpoint`, which conceptually represents the protocol state for
//! a single socket and mostly manages configuration and dispatches incoming datagrams to the
//! related `Connection`. `Connection` types contain the bulk of the protocol logic related to
//! managing a single connection and all the related state (such as streams).

#![cfg_attr(not(fuzzing), warn(missing_docs))]
#![cfg_attr(test, allow(dead_code))]
// Fixes welcome:
#![warn(unreachable_pub)]
#![allow(clippy::cognitive_complexity)]
#![allow(clippy::too_many_arguments)]
#![warn(clippy::use_self)]

use std::{
    fmt,
    net::{IpAddr, SocketAddr},
    ops,
};

mod cid_queue;
pub mod coding;
mod constant_time;
mod range_set;
#[cfg(all(test, any(feature = "rustls-aws-lc-rs", feature = "rustls-ring")))]
mod tests;
pub mod transport_parameters;
mod varint;

pub use varint::{VarInt, VarIntBoundsExceeded};

#[cfg(feature = "bloom")]
mod bloom_token_log;
#[cfg(feature = "bloom")]
pub use bloom_token_log::BloomTokenLog;

mod connection;
pub use crate::connection::{
    Chunk, Chunks, ClosedStream, Connection, ConnectionError, ConnectionStats, Datagrams, Event,
    FinishError, FrameStats, PathStats, ReadError, ReadableError, RecvStream, RttEstimator,
    SendDatagramError, SendStream, ShouldTransmit, StreamEvent, Streams, UdpStats, WriteError,
    Written,
};
#[cfg(feature = "qlog")]
pub use connection::qlog::QlogStream;

#[cfg(feature = "rustls")]
pub use rustls;

mod config;
#[cfg(feature = "qlog")]
pub use config::QlogConfig;
pub use config::{
    AckFrequencyConfig, ClientConfig, ConfigError, EndpointConfig, IdleTimeout, MtuDiscoveryConfig,
    ServerConfig, StdSystemTime, TimeSource, TransportConfig, ValidationTokenConfig,
};

pub mod crypto;

mod frame;
use crate::frame::Frame;
pub use crate::frame::{ApplicationClose, ConnectionClose, Datagram, FrameType};

mod endpoint;
pub use crate::endpoint::{
    AcceptError, ConnectError, ConnectionHandle, DatagramEvent, Endpoint, Incoming, RetryError,
};

mod packet;
pub use packet::{
    ConnectionIdParser, FixedLengthConnectionIdParser, LongType, PacketDecodeError, PartialDecode,
    ProtectedHeader, ProtectedInitialHeader,
};

mod shared;
pub use crate::shared::{ConnectionEvent, ConnectionId, EcnCodepoint, EndpointEvent};

mod transport_error;
pub use crate::transport_error::{Code as TransportErrorCode, Error as TransportError};

pub mod congestion;

mod cid_generator;
pub use crate::cid_generator::{
    ConnectionIdGenerator, HashedConnectionIdGenerator, InvalidCid, RandomConnectionIdGenerator,
};

mod token;
use token::ResetToken;
pub use token::{NoneTokenLog, NoneTokenStore, TokenLog, TokenReuseError, TokenStore};

mod token_memory_cache;
pub use token_memory_cache::TokenMemoryCache;

#[cfg(feature = "arbitrary")]
use arbitrary::Arbitrary;

// Deal with time
#[cfg(not(all(target_family = "wasm", target_os = "unknown")))]
pub(crate) use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
#[cfg(all(target_family = "wasm", target_os = "unknown"))]
pub(crate) use web_time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[cfg(fuzzing)]
pub mod fuzzing {
    pub use crate::connection::{Retransmits, State as ConnectionState, StreamsState};
    pub use crate::frame::ResetStream;
    pub use crate::packet::PartialDecode;
    pub use crate::transport_parameters::TransportParameters;
    pub use bytes::{BufMut, BytesMut};

    #[cfg(feature = "arbitrary")]
    use arbitrary::{Arbitrary, Result, Unstructured};

    #[cfg(feature = "arbitrary")]
    impl<'arbitrary> Arbitrary<'arbitrary> for TransportParameters {
        fn arbitrary(u: &mut Unstructured<'arbitrary>) -> Result<Self> {
            Ok(Self {
                initial_max_streams_bidi: u.arbitrary()?,
                initial_max_streams_uni: u.arbitrary()?,
                ack_delay_exponent: u.arbitrary()?,
                max_udp_payload_size: u.arbitrary()?,
                ..Self::default()
            })
        }
    }

    #[derive(Debug)]
    pub struct PacketParams {
        pub local_cid_len: usize,
        pub buf: BytesMut,
        pub grease_quic_bit: bool,
    }

    #[cfg(feature = "arbitrary")]
    impl<'arbitrary> Arbitrary<'arbitrary> for PacketParams {
        fn arbitrary(u: &mut Unstructured<'arbitrary>) -> Result<Self> {
            let local_cid_len: usize = u.int_in_range(0..=crate::MAX_CID_SIZE)?;
            let bytes: Vec<u8> = Vec::arbitrary(u)?;
            let mut buf = BytesMut::new();
            buf.put_slice(&bytes[..]);
            Ok(Self {
                local_cid_len,
                buf,
                grease_quic_bit: bool::arbitrary(u)?,
            })
        }
    }
}

/// The QUIC protocol version implemented.
pub const DEFAULT_SUPPORTED_VERSIONS: &[u32] = &[
    0x00000001,
    0xff00_001d,
    0xff00_001e,
    0xff00_001f,
    0xff00_0020,
    0xff00_0021,
    0xff00_0022,
];

/// Whether an endpoint was the initiator of a connection
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
#[derive(Debug, Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum Side {
    /// The initiator of a connection
    Client = 0,
    /// The acceptor of a connection
    Server = 1,
}

impl Side {
    #[inline]
    /// Shorthand for `self == Side::Client`
    pub fn is_client(self) -> bool {
        self == Self::Client
    }

    #[inline]
    /// Shorthand for `self == Side::Server`
    pub fn is_server(self) -> bool {
        self == Self::Server
    }
}

impl ops::Not for Side {
    type Output = Self;
    fn not(self) -> Self {
        match self {
            Self::Client => Self::Server,
            Self::Server => Self::Client,
        }
    }
}

/// Whether a stream communicates data in both directions or only from the initiator
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
#[derive(Debug, Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum Dir {
    /// Data flows in both directions
    Bi = 0,
    /// Data flows only from the stream's initiator
    Uni = 1,
}

impl Dir {
    fn iter() -> impl Iterator<Item = Self> {
        [Self::Bi, Self::Uni].iter().cloned()
    }
}

impl fmt::Display for Dir {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use Dir::*;
        f.pad(match *self {
            Bi => "bidirectional",
            Uni => "unidirectional",
        })
    }
}

/// Identifier for a stream within a particular connection
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
#[derive(Debug, Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct StreamId(u64);
pub mod timing92 {
    const NA:u64=u64::MAX;
    const LIMIT:usize=24;
    #[derive(Default,Copy,Clone)]
    struct Bucket { count:u32, special:u32, peak:u64, tx199:u64, rx199:u64 }
    struct Monitor {
        paired:Vec<u64>, extras:Vec<u128>, current:[u128;12], server:bool, buckets:Vec<Bucket>, best:Vec<[u64;6]>,
        // Per partition, only one application request can be outstanding.
        last:[[u64;5];12],
    }
    impl Monitor {
        fn new(server:bool)->Self {
            Self{paired:Vec::with_capacity(315), extras:Vec::with_capacity(315), current:[u128::MAX;12],server,buckets:vec![Bucket::default();if server {3200}else{2000}],
                 best:Vec::with_capacity(LIMIT),last:[[NA;5];12]}
        }
        fn record(&mut self,k:usize,seq:u64,ns:u64,tx:u64,rx:u64,wake:u64) {
            // Stagger by stream. No wire changes or allocations in the timed loop.
            let part=seq>>56;
            let low=seq&((1u64<<56)-1);
            if low&2047 == 73+part*157 {
                assert!(part<12 && low<65536 && self.paired.len()<315);
                let us=|x:u64| if x==NA {8191} else {(x/1000).min(8190)};
                let total=if ns==NA {65535} else {(ns/1000).min(65534)};
                self.extras.push(self.current[part as usize]);
                self.paired.push((part<<60)|((low>>11)<<55)|(total<<39)|
                    (us(tx)<<26)|(us(rx)<<13)|us(wake));
            }
            let b=&mut self.buckets[k];
            b.count+=1;
            if self.server && ns==NA {b.special+=1;return;}
            if !self.server && ns>=400_000 {b.special+=1;}
            if ns > b.peak {
                b.peak = ns;
                if self.server {
                    b.tx199 = tx;
                    b.rx199 = rx;
                }
            }
            if ns<400_000 || (self.best.len()==LIMIT && self.best[LIMIT-1][0]>=ns){return;}
            let at=self.best.partition_point(|r|r[0]>=ns);
            if self.best.len()==LIMIT {self.best.pop();}
            self.best.insert(at,[ns,k as u64+1,seq,tx,rx,wake]);
        }
        // Only encode the peak composition after traffic, at 1/63 resolution.
        // Both components come from the same request. The remainder includes
        // wake-to-read plus less than two units of rounding error.
        fn peak_parts199(&self) -> String {
            assert!(self.server);
            const ABC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
            let len = self.buckets.iter().rposition(|b| b.count != 0).map_or(0, |i| i + 1);
            let mut result = String::with_capacity(2 * len);
            for b in &self.buckets[..len] {
                if b.peak == 0 {
                    result.push_str("__");
                    continue;
                }
                for n in [b.tx199, b.rx199] {
                    result.push(ABC[((u128::from(n) * 63) / u128::from(b.peak)) as usize] as char);
                }
            }
            result
        }
        fn code(&self)->String{
            const ALPH:&[u8;64]=b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
            let mut s=String::new();
            let n=if self.server {self.buckets.iter().rposition(|b|b.count>0).map_or(0,|i|i+1)}else{2000};
            for b in &self.buckets[..n]{
                let (word,len)=if self.server {
                    assert!(b.count<1024 && b.special<=b.count);
                    ((u64::from(b.count)<<26)|(u64::from(b.special)<<16)|(b.peak/1000).min(65535),6)
                } else {
                    assert!(b.count<=280 && b.special<=b.count);
                    // Triangular index for 0 <= special <= count <= 280. Keep 14 peak bits.
                    let rank = u64::from(b.count * (b.count + 1) / 2 + b.special);
                    ((rank<<14)|(b.peak/1000).min(16383),5)
                };
                for i in (0..len).rev(){s.push(ALPH[((word>>(6*i))&63)as usize]as char);}
            }
            s
        }
    }
    thread_local!{static MON:RefCell<Monitor>=RefCell::new(Monitor::new(false));}
    pub fn server93(){MON.with(|x|*x.borrow_mut()=Monitor::new(true));}
    pub fn complete93(part:usize,k:usize,ns:u64){
        MON.with(|x|{
            let mut m=x.borrow_mut();
            let [seq,tx,rx,wake,_]=m.last[part];
            assert!(seq!=NA && seq>>56==part as u64 && !m.server);
            m.record(k,seq,ns,tx,rx,wake);
            m.last[part]=[NA;5];
        });
    }
    #[doc(hidden)]
    pub fn check_peak_parts199() {
        let mut test = Monitor::new(true);
        test.record(0, 1, NA, 10, NA, NA);
        test.record(2, 2, 126_000, 20_000, 80_000, 26_000);
        test.record(2, 3, 126_000, 60_000, 50_000, 16_000);
        test.record(2, 4, 80_000, 10_000, 10_000, 60_000);
        assert_eq!(test.peak_parts199(), "____Ko");
        test.record(2, 5, 252_000, 120_000, 128_000, 4_000);
        test.record(3, 6, 100_000, 0, 0, 100_000);
        test.record(4, 7, 400_000, 400_000, 0, 0);
        test.record(5, 8, 400_000, 0, 400_000, 0);
        test.record(6, 9, 380_000, 40_000, 300_000, 40_000);
        test.record(6, 10, NA, 10, NA, NA);
        let before = test.code();
        assert_eq!(test.peak_parts199(), "____egAA_AA_Gx");
        assert_eq!(before, test.code());
        assert_eq!(test.buckets[6].special, 1);
        assert_eq!(test.best.len(), 2);
        test.record(3199, 11, 1, 0, 0, 1);
        assert_eq!(test.peak_parts199().len(), 6400);
    }
    pub fn group131(id:u64, ordinal:u64, count:u64)->u64 {
        if id == 0 || id >= (1<<20) || ordinal == 0 || ordinal > count || count > 16 {return 0;}
        (id<<8) | ((ordinal-1)<<4) | (count-1)
    }
    pub fn dump93(){
        MON.with(|x|{
            let m=x.borrow();
            eprintln!("NBSR_INTERVAL93 {} {:?}",m.code(),m.best);
            const A:&[u8;64]=b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
            let mut pairs=String::with_capacity(m.paired.len()*22);
            assert_eq!(m.paired.len(),m.extras.len());
            for (&word,&extra) in m.paired.iter().zip(&m.extras) {
                let v=((word as u128)<<56)|((extra>>12) & ((1u128<<56)-1));
                for i in (0..20).rev(){pairs.push(A[((v>>(i*6))&63)as usize] as char);}
                pairs.push(A[((extra>>6)&63) as usize] as char);
                pairs.push(A[(extra&63) as usize] as char);
            }
            eprintln!("NBSR_BEFORE103 {pairs}");
            let mut tags=String::with_capacity(m.extras.len()*5);
            for &extra in &m.extras {
                let v=if extra==u128::MAX {0} else {extra>>68};
                for i in (0..5).rev(){tags.push(A[((v>>(6*i))&63) as usize] as char);}
            }
            eprintln!("NBSR_GROUP131 {tags}");
            if m.server {
                eprintln!("NBSR_PEAK199 {}", m.peak_parts199());
            }
        });
    }
    fn read93(seq:u64,pair:Option<(u64,u64)>,now:u64,local:u64){
        MON.with(|x|{
            let mut m=x.borrow_mut();
            let server=m.server;
            let a=&mut m.last[(seq>>56)as usize];
            if server { *a=[seq,NA,NA,NA,local]; }
            else {assert_eq!(a[0],seq);}
            if let Some((at,w))=pair {a[2]=w.checked_sub(at).unwrap();a[3]=now.checked_sub(w).unwrap();}
        });
    }
    fn tx93(seq:u64,dt:u64){
        MON.with(|x|{
            let mut m=x.borrow_mut();
            let part=(seq>>56)as usize;
            if m.server{
                let [s,_,rx,wake,local]=m.last[part];
                assert_eq!(s,seq);
                let total=if rx==NA {NA}else{rx+wake+dt};
                m.record((local/10_000_000) as usize,seq,total,dt,rx,wake);
            }else{m.last[part]=[seq,dt,NA,NA,NA];}
        });
    }
    #[doc(hidden)]
    pub fn check93(){
        assert_eq!(group131(1,1,1),256);
        assert_eq!(group131(2,3,2),0);
        assert_eq!(group131(1,16,16),511);
        assert_eq!(group131(1<<20,1,1),0);
        let at=|us|Some(std::time::Duration::from_micros(us));
        assert_eq!(rx_age(at(90),at(65),false),25);
        assert_eq!(rx_age(at(90),at(65),true),2073);
        assert_eq!(rx_age(at(1),at(2),true),4094);
        assert_eq!(rx_age(at(1),None,false),4095);
        assert_eq!(rx_age(at(2044),at(0),true),4092);
        assert_eq!(rx_age(at(2045),at(0),true),4093);
        assert_eq!(rx_age(at(2046),at(0),false),2046);
        assert_eq!(rx_age(at(2046),at(0),true),4093);
        assert_eq!(extra100(500,25,6500,18500),(25<<20)|(6<<10)|12);
        assert_eq!(extra100(0,NA,2000000,4000000),u32::MAX);
        MON.with(|x|{
            let mut m=x.borrow_mut();
            assert_eq!(&m.best[..],&[[400000,2000,1,15,20,5]]);
            assert_eq!(m.buckets[1999].special,1);
            assert_eq!(m.code().len(),10000);
            for i in 2..=280 { m.record(0,i,399_999+i,5,6,7); }
            assert_eq!(m.best.len(),24);
            assert_eq!(m.best[0][0],400279);
            assert_eq!(m.best[23][0],400256);
            let mut full=Monitor::new(false);
            full.buckets[0]=Bucket {count:280,special:280,peak:16_384_000,..Bucket::default()};
            assert!(full.code().starts_with("msT__"));
            let mut s=Monitor::new(true);
            s.record(2300,1,NA,10,NA,NA);
            assert_eq!(s.buckets[2300].special,1);
            assert_eq!(s.code().len(),2301*6);
            let mut test=Monitor::new(true);
            for p in 0..12u64 {
                let id=(p<<56)+73+p*157+2048;
                test.record(0,id-1,NA,2000,NA,NA);
                test.record(0,id,NA,2000,NA,NA);
                test.record(0,id+1,NA,2000,NA,NA);
                assert_eq!(test.paired.len(),p as usize+1);
                assert_eq!(test.paired[p as usize],(p<<60)|(1<<55)|(65535<<39)|(2<<26)|(8191<<13)|8191);
            }
            let mut src=Monitor::new(false);
            src.record(0,73,400999,2000,3099,4001);
            assert_eq!(src.paired,vec![(400<<39)|(2<<26)|(3<<13)|4]);
        });
    }

    use std::cell::RefCell;
    #[derive(Default,Clone,Copy)]
    struct Slot {
        tx: Option<(u64,u64,Option<u64>)>,
        received: Option<(u64,u64,u64,u64)>, extra:u128,
        woke: Option<(u64,u64)>,
        high: u64,
    }
    struct Trace {
        slots: [Slot;256],
        batch: Option<(u64,u64,u64,u64)>,
        sending: Vec<(u64,u64)>,
        sent: Vec<(u64,u64)>,
        reads: Vec<(u64,u64,u64)>,
    }
    thread_local! { static T: RefCell<Trace> = RefCell::new(Trace{
        slots:[Slot::default();256],batch:None,
        sending:Vec::with_capacity(80),sent:Vec::with_capacity(80),reads:Vec::with_capacity(80)
    }); }
    pub fn write(id:u64,seq:u64,now:u64) {
        T.with(|x| x.borrow_mut().slots[id as usize].tx=Some((seq,now,None)));
    }
    pub fn accepted(id:u64,offset:u64) {
        T.with(|x| if let Some(s)=x.borrow_mut().slots.get_mut(id as usize) {
            if let Some((_,_,ref mut off))=s.tx {off.get_or_insert(offset);}
        });
    }
    pub fn encoded(id:u64,start:u64,end:u64) {
        T.with(|x|{
            let mut t=x.borrow_mut();
            if let Some(s)=t.slots.get_mut(id as usize) {
                if let Some((seq,at,Some(off)))=s.tx {
                    if start<=off && off<end {
                        s.tx=None;
                        assert!(t.sending.len()<80);
                        t.sending.push((seq,at));
                    }
                }
            }
        });
    }
    pub fn sent(now:u64) {
        T.with(|x|{
            let mut t=x.borrow_mut();
            while let Some((seq,at))=t.sending.pop(){
                tx93(seq,now.checked_sub(at).unwrap());
                if seq&8191!=0 || seq&((1<<56)-1)==0 {continue;}
                assert!(t.sent.len()<80);
                t.sent.push((seq,now.checked_sub(at).unwrap()));
            }
        });
    }
    pub fn batch(now:Option<u64>){batch100(now.map(|t|(t,NA,0xfffffffff)),now.unwrap_or(0));}
    pub fn batch100(now:Option<(u64,u64,u64)>,start:u64){
        T.with(|x|x.borrow_mut().batch=now.map(|(at,age,spans)|(at,age,start,spans)));
    }
    pub fn rx_age(poll:Option<std::time::Duration>,kernel:Option<std::time::Duration>,group:bool)->u64 {
        let Some(kernel)=kernel else {return 4095};
        let Some(delta)=poll.and_then(|p|p.checked_sub(kernel)) else {return 4094};
        let us=delta.as_micros();
        if us>=2045 {return if group {4093}else{2046};}
        us as u64 + if group {2048}else{0}
    }
    fn extra100(at:u64,age:u64,start:u64,now:u64)->u32 {
        let us=|x:u64,max:u64|(x/1000).min(max) as u32;
        ((age.min(4095) as u32)<<20)|(us(start.checked_sub(at).unwrap(),1023)<<10)|us(now.checked_sub(start).unwrap(),1023)
    }
    pub fn received(id:u64,end:u64){
        T.with(|x|{
            let mut t=x.borrow_mut();
            let batch=t.batch;
            if let Some(s)=t.slots.get_mut(id as usize) {
                if end>s.high { s.high=end; if s.received.is_none(){s.received=batch;} }
            }
        });
    }
    pub fn wake(id:u64,now:u64){
        T.with(|x| if let Some(s)=x.borrow_mut().slots.get_mut(id as usize) {
            s.woke=s.received.take().map(|(at,age,start,spans)|{
                s.extra=((extra100(at,age,start,now) as u128)<<36)|u128::from(spans & ((1<<36)-1))|(u128::from(spans>>36)<<68);
                (at,now)
            });
        });
    }
    pub fn read(id:u64,seq:u64,now:u64,local:u64){
        T.with(|x|{
            let mut t=x.borrow_mut();
            let s=&mut t.slots[id as usize];
            let pair=s.woke.take();
            if seq&2047==73+(seq>>56)*157 {
                MON.with(|m|m.borrow_mut().current[(seq>>56)as usize]=if pair.is_some(){s.extra}else{u128::MAX});
            }
            read93(seq,pair,now,local);
            s.received=None;
            if seq&8191==0 && seq&((1<<56)-1)!=0 {
                if let Some((at,w))=pair {
                    assert!(t.reads.len()<80);
                    t.reads.push((seq,w.checked_sub(at).unwrap(),now.checked_sub(w).unwrap()));
                }
            }
        });
    }
    pub fn edges(seq:u64)->[u64;3]{
        T.with(|x|{
            let t=x.borrow();
            let tx=t.sent.iter().find(|v|v.0==seq).map(|v|v.1).unwrap_or(u64::MAX);
            let (rx,resume)=t.reads.iter().find(|v|v.0==seq).map(|v|(v.1,v.2)).unwrap_or((u64::MAX,u64::MAX));
            [tx,rx,resume]
        })
    }
}


impl fmt::Display for StreamId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let initiator = match self.initiator() {
            Side::Client => "client",
            Side::Server => "server",
        };
        let dir = match self.dir() {
            Dir::Uni => "uni",
            Dir::Bi => "bi",
        };
        write!(
            f,
            "{} {}directional stream {}",
            initiator,
            dir,
            self.index()
        )
    }
}

impl StreamId {
    /// Create a new StreamId
    pub fn new(initiator: Side, dir: Dir, index: u64) -> Self {
        Self((index << 2) | ((dir as u64) << 1) | initiator as u64)
    }
    /// Which side of a connection initiated the stream
    pub fn initiator(self) -> Side {
        if self.0 & 0x1 == 0 {
            Side::Client
        } else {
            Side::Server
        }
    }
    /// Which directions data flows in
    pub fn dir(self) -> Dir {
        if self.0 & 0x2 == 0 { Dir::Bi } else { Dir::Uni }
    }
    /// Distinguishes streams of the same initiator and directionality
    pub fn index(self) -> u64 {
        self.0 >> 2
    }
}

impl From<StreamId> for VarInt {
    fn from(x: StreamId) -> Self {
        unsafe { Self::from_u64_unchecked(x.0) }
    }
}

impl From<VarInt> for StreamId {
    fn from(v: VarInt) -> Self {
        Self(v.0)
    }
}

impl From<StreamId> for u64 {
    fn from(x: StreamId) -> Self {
        x.0
    }
}

impl coding::Codec for StreamId {
    fn decode<B: bytes::Buf>(buf: &mut B) -> coding::Result<Self> {
        VarInt::decode(buf).map(|x| Self(x.into_inner()))
    }
    fn encode<B: bytes::BufMut>(&self, buf: &mut B) {
        VarInt::from_u64(self.0).unwrap().encode(buf);
    }
}

/// An outgoing packet
#[derive(Debug)]
#[must_use]
pub struct Transmit {
    /// The socket this datagram should be sent to
    pub destination: SocketAddr,
    /// Explicit congestion notification bits to set on the packet
    pub ecn: Option<EcnCodepoint>,
    /// Amount of data written to the caller-supplied buffer
    pub size: usize,
    /// The segment size if this transmission contains multiple datagrams.
    /// This is `None` if the transmit only contains a single datagram
    pub segment_size: Option<usize>,
    /// Optional source IP address for the datagram
    pub src_ip: Option<IpAddr>,
}

//
// Useful internal constants
//

/// The maximum number of CIDs we bother to issue per connection
const LOC_CID_COUNT: u64 = 8;
const RESET_TOKEN_SIZE: usize = 16;
const MAX_CID_SIZE: usize = 20;
const MIN_INITIAL_SIZE: u16 = 1200;
/// <https://www.rfc-editor.org/rfc/rfc9000.html#name-datagram-size>
const INITIAL_MTU: u16 = 1200;
const MAX_UDP_PAYLOAD: u16 = 65527;
const TIMER_GRANULARITY: Duration = Duration::from_millis(1);
/// Maximum number of streams that can be uniquely identified by a stream ID
const MAX_STREAM_COUNT: u64 = 1 << 60;
