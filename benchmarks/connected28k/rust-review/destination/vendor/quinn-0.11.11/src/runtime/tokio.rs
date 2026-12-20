use std::{
    future::Future,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Instant,
};

use tokio::{
    io::Interest,
    time::{Sleep, sleep_until},
};

use super::{AsyncTimer, AsyncUdpSocket, Runtime, UdpPollHelper};

/// A Quinn runtime for Tokio
#[derive(Debug)]
pub struct TokioRuntime;

use std::sync::{Mutex,atomic::{AtomicU64,Ordering}};
type Stamp103 = std::sync::OnceLock<(u64,Option<std::time::Duration>)>;
fn before103(wall:Option<std::time::Duration>,kernel:Option<std::time::Duration>)->u64{
    let (Some(w),Some(k))=(wall,kernel) else{return 4095};
    let Some(d)=w.checked_sub(k) else{return 4094};
    d.as_micros().min(4093) as u64
}
struct ReadWake102 {
    target: std::task::Waker,
    start: Instant,
    stamp: Arc<Stamp103>,
}
impl std::task::Wake for ReadWake102 {
    fn wake(self: Arc<Self>){self.wake_by_ref();}
    fn wake_by_ref(self:&Arc<Self>){
        let at=self.start.elapsed().as_nanos() as u64;
        let wall=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok();
        let _=self.stamp.set((at,wall));
        self.target.wake_by_ref();
    }
}
fn pack102(prior:Option<u64>,poll:u64,read:u64)->u32 {
    let wait=match prior {
        None=>4095,
        Some(t)=>poll.checked_sub(t).map(|v|(v/1000).min(4093)).unwrap_or(4094),
    };
    ((wait as u32)<<12)|((read/1000).min(4095) as u32)
}
impl TokioRuntime {
    #[doc(hidden)]
    pub fn check102(){
        struct Count(AtomicU64);
        impl std::task::Wake for Count {
            fn wake(self:Arc<Self>){self.0.fetch_add(1,Ordering::Relaxed);}
        }
        let c=Arc::new(Count(AtomicU64::new(0)));
        let stamp=Arc::new(Stamp103::new());
        let w=std::task::Waker::from(Arc::new(ReadWake102{target:c.clone().into(),start:Instant::now(),stamp:stamp.clone()}));
        w.wake_by_ref();
        let first=*stamp.get().unwrap();
        w.wake();
        assert!(first.1.is_some());
        let at=|us|Some(std::time::Duration::from_micros(us));
        assert_eq!(before103(at(605),at(5)),600);
        assert_eq!(before103(at(3),at(5)),4094);
        assert_eq!(before103(None,at(5)),4095);
        assert_eq!(before103(at(5000),at(5)),4093);
        assert_eq!(*stamp.get().unwrap(),first);
        assert_eq!(c.0.load(Ordering::Relaxed),2);
        assert_eq!(pack102(Some(5000),12000,3999),(7<<12)|3);
        assert_eq!(pack102(None,0,0),4095<<12);
        assert_eq!(pack102(Some(u64::MAX),0,0),4094<<12);
        assert_eq!(pack102(Some(0),5000000,5000000),(4093<<12)|4095);
    }
}
impl Runtime for TokioRuntime {
    fn new_timer(&self, t: Instant) -> Pin<Box<dyn AsyncTimer>> {
        Box::pin(sleep_until(t.into()))
    }

    fn spawn(&self, future: Pin<Box<dyn Future<Output = ()> + Send>>) {
        tokio::spawn(future);
    }

    fn wrap_udp_socket(&self, sock: std::net::UdpSocket) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        #[cfg(feature="nbsr-recv-errors")]
        let recv_errors = crate::recv_errors::attach_socket(&sock);
        Ok(Arc::new(UdpSocket {
            epoch102:Instant::now(), prior102:Mutex::new(None),
            #[cfg(feature="nbsr-recv-errors")]
            recv_errors,
            inner: udp::UdpSocketState::new((&sock).into())?,
            io: tokio::net::UdpSocket::from_std(sock)?,
        }))
    }

    fn now(&self) -> Instant {
        tokio::time::Instant::now().into_std()
    }
}

impl AsyncTimer for Sleep {
    fn reset(self: Pin<&mut Self>, t: Instant) {
        Self::reset(self, t.into())
    }
    fn poll(self: Pin<&mut Self>, cx: &mut Context) -> Poll<()> {
        Future::poll(self, cx)
    }
}

#[derive(Debug)]
struct UdpSocket {
    epoch102: Instant,
    prior102: Mutex<Option<Arc<Stamp103>>>,
    io: tokio::net::UdpSocket,
    inner: udp::UdpSocketState,
    #[cfg(feature="nbsr-recv-errors")]
    recv_errors: Option<crate::recv_errors::SocketHandle>,
}

impl AsyncUdpSocket for UdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn super::UdpPoller>> {
        Box::pin(UdpPollHelper::new(move || {
            let socket = self.clone();
            async move { socket.io.writable().await }
        }))
    }

    fn try_send(&self, transmit: &udp::Transmit) -> io::Result<()> {
        self.io.try_io(Interest::WRITABLE, || {
            self.inner.send((&self.io).into(), transmit)
        })
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            let poll=self.epoch102.elapsed().as_nanos() as u64;
            let previous=self.prior102.lock().unwrap().take();
            let observed=previous.as_ref().and_then(|s|s.get().copied());
            let prior=previous.as_ref().map(|_|observed.map_or(u64::MAX,|v|v.0));
            let wall=observed.and_then(|(t,w)|if t<=poll {w}else{None});
            // A fresh cell for each registration prevents a late wake crossing polls.
            let stamp=Arc::new(Stamp103::new());
            let w=std::task::Waker::from(Arc::new(ReadWake102{
                target:cx.waker().clone(),start:self.epoch102,stamp:stamp.clone()
            }));
            match self.io.poll_recv_ready(&mut Context::from_waker(&w)) {
                Poll::Pending=>{
                    *self.prior102.lock().unwrap()=Some(stamp);
                    return Poll::Pending;
                }
                Poll::Ready(r)=>r?,
            }
            if let Ok(res) = self.io.try_io(Interest::READABLE, || {
                let before=Instant::now();
                let result = self.inner.recv((&self.io).into(), bufs, meta);
                if let Ok(count)=&result {
                    let packed=pack102(prior,poll,before.elapsed().as_nanos() as u64);
                    for m in &mut meta[..*count]{m.spans102=((packed as u64)<<12)|before103(wall,m.kernel100);}
                }
                #[cfg(feature="nbsr-recv-errors")]
                if let Err(e)=&result {
                    if e.kind()!=io::ErrorKind::WouldBlock {
                        if let Some(capture)=&self.recv_errors {capture.observe(e);}
                    }
                }
                result
            }) {
                return Poll::Ready(Ok(res));
            }
        }
    }

    fn local_addr(&self) -> io::Result<std::net::SocketAddr> {
        self.io.local_addr()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_gso_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.gro_segments()
    }
}
