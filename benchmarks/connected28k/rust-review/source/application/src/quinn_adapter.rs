use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};

use bytes::Bytes;
use quinn::crypto::rustls::HandshakeData;
use quinn::{Connection, Endpoint, RecvStream, SendStream, VarInt};
use rustls::pki_types::CertificateDer;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::sync::{Mutex as AsyncMutex, Notify};
use tokio::time::timeout;
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::channel_binding::{EXPORTER_LABEL, EXPORTER_LENGTH, canonical_service_channel_context};
use crate::{
    ALPN, ChannelBinding, ClientEndpointConfig, ControlSession, CoreV02Envelope, EdgeIdentity,
    EdgeRole, PeerPolicy, ServerEndpointConfig, ServiceChannelContext, ServiceChannelExporterError,
    SessionReject, SharedControlSession, StreamCreditPreface, StreamCreditRefill, TransportError,
    decode_stream_credit_preface, encode_stream_credit_preface,
};

const DATAGRAM_BUFFER_BYTES: usize = 262_144;
// 23 fixed bytes + 9-byte u64 sequence + 3-byte length + 1200-byte payload.
const MAX_LOCAL_ENCODED_DATAGRAM_BYTES: usize = 1_235;
const MAX_BUFFERED_APPLICATION_BYTES_PER_STREAM: usize = 1_048_576;
const MAX_BUFFERED_APPLICATION_BYTES_PER_CHANNEL: usize = 8_388_608;
const STREAM_CREDIT_ACCEPT: u8 = 0;
const STREAM_CREDIT_REJECT: u8 = 1;
const MAX_ENCODED_STREAM_CREDIT_PREFACE_BYTES: usize = crate::MAX_STREAM_CREDIT_PREFACE_BYTES + 8;
const STREAM_CREDIT_REFILL_MAGIC: [u8; 4] = *b"NSCR";
const STREAM_CREDIT_REFILL_VERSION: u8 = 1;
const STREAM_CREDIT_REFILL_REQUEST: u8 = 1;
const STREAM_CREDIT_REFILL_GRANT: u8 = 2;
const STREAM_CREDIT_REFILL_FRAME_BYTES: usize = 30;

fn encode_stream_credit_refill_control(
    kind: u8,
    refill: StreamCreditRefill,
) -> Result<[u8; STREAM_CREDIT_REFILL_FRAME_BYTES], TransportError> {
    if !matches!(
        kind,
        STREAM_CREDIT_REFILL_REQUEST | STREAM_CREDIT_REFILL_GRANT
    ) || refill.epoch == 0
    {
        return Err(TransportError::ControlFrameInvalid);
    }
    let mut wire = [0_u8; STREAM_CREDIT_REFILL_FRAME_BYTES];
    wire[..4].copy_from_slice(&STREAM_CREDIT_REFILL_MAGIC);
    wire[4] = STREAM_CREDIT_REFILL_VERSION;
    wire[5] = kind;
    wire[6..22].copy_from_slice(&refill.channel_id);
    wire[22..].copy_from_slice(&refill.epoch.to_be_bytes());
    Ok(wire)
}

fn decode_stream_credit_refill_control(
    wire: &[u8],
    expected_kind: u8,
) -> Result<StreamCreditRefill, TransportError> {
    if wire.len() != STREAM_CREDIT_REFILL_FRAME_BYTES
        || wire[..4] != STREAM_CREDIT_REFILL_MAGIC
        || wire[4] != STREAM_CREDIT_REFILL_VERSION
        || wire[5] != expected_kind
    {
        return Err(TransportError::ControlFrameInvalid);
    }
    let epoch = u64::from_be_bytes(
        wire[22..]
            .try_into()
            .map_err(|_| TransportError::ControlFrameInvalid)?,
    );
    if epoch == 0 {
        return Err(TransportError::ControlFrameInvalid);
    }
    let channel_id = wire[6..22]
        .try_into()
        .map_err(|_| TransportError::ControlFrameInvalid)?;
    Ok(StreamCreditRefill { channel_id, epoch })
}

fn live_exporter_context(
    context: &ServiceChannelContext<'_>,
) -> Result<Vec<u8>, ServiceChannelExporterError> {
    canonical_service_channel_context(context)
}

pub(crate) fn configure_datagram_buffers(transport: &mut quinn::TransportConfig) {
    transport.datagram_receive_buffer_size(Some(DATAGRAM_BUFFER_BYTES));
    transport.datagram_send_buffer_size(DATAGRAM_BUFFER_BYTES);
}

pub struct TransportListener {
    endpoint: Endpoint,
    policy: PeerPolicy,
    #[cfg(feature = "benchmark-harness")]
    udp_receive_buffer_bytes: usize,
}

impl TransportListener {
    pub fn bind(
        config: ServerEndpointConfig,
        bind_address: SocketAddr,
    ) -> Result<Self, TransportError> {
        let socket = crate::udp_socket::bind_receive_socket(bind_address)
            .map_err(|_| TransportError::BindFailed)?;
        #[cfg(feature = "benchmark-harness")]
        let udp_receive_buffer_bytes = socket2::SockRef::from(&socket)
            .recv_buffer_size()
            .map_err(|_| TransportError::BindFailed)?;
        let endpoint = Endpoint::new(
            quinn::EndpointConfig::default(),
            Some(config.quinn),
            socket,
            quinn::default_runtime().ok_or(TransportError::BindFailed)?,
        )
        .map_err(|_| TransportError::BindFailed)?;
        Ok(Self {
            endpoint,
            policy: config.policy,
            #[cfg(feature = "benchmark-harness")]
            udp_receive_buffer_bytes,
        })
    }

    #[cfg(feature = "benchmark-harness")]
    pub fn udp_receive_buffer_bytes(&self) -> usize {
        self.udp_receive_buffer_bytes
    }

    pub fn local_addr(&self) -> Result<SocketAddr, TransportError> {
        self.endpoint
            .local_addr()
            .map_err(|_| TransportError::BindFailed)
    }

    pub async fn accept_one(&self) -> Result<AuthenticatedConnection, TransportError> {
        let incoming = timeout(self.policy.handshake_timeout(), self.endpoint.accept())
            .await
            .map_err(|_| TransportError::HandshakeTimeout)?
            .ok_or(TransportError::PeerUnavailable)?;
        let connection = timeout(self.policy.handshake_timeout(), incoming)
            .await
            .map_err(|_| TransportError::HandshakeTimeout)?
            .map_err(|_| TransportError::HandshakeFailed)?;
        authenticate_connection(
            connection,
            self.endpoint.clone(),
            &self.policy,
            EndpointOwnership::SharedListener,
        )
    }

    pub async fn close(self) -> Result<(), TransportError> {
        self.endpoint.close(VarInt::from_u32(0), b"");
        timeout(self.policy.handshake_timeout(), self.endpoint.wait_idle())
            .await
            .map_err(|_| TransportError::CloseTimeout)
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum ControlReceiveOperation {
    Envelope([usize; 4]),
    Refill(u8),
}

pub struct ControlStream {
    send: SendStream,
    receive: RecvStream,
    receive_operation: Option<ControlReceiveOperation>,
    receive_prefix: Vec<u8>,
    receive_body: Vec<u8>,
    receive_body_read: usize,
}

pub struct ApplicationStream {
    id: u64,
    shared: Arc<SharedApplicationStream>,
}

pub struct ApplicationStreamPermit {
    binding_capability: ConnectionBindingCapability,
    channel_id: [u8; 16],
    stream_id: u64,
}

impl ApplicationStreamPermit {
    pub(crate) fn new(
        binding_capability: ConnectionBindingCapability,
        channel_id: [u8; 16],
        stream_id: u64,
    ) -> Self {
        Self {
            binding_capability,
            channel_id,
            stream_id,
        }
    }
}

struct ApplicationStreamParts {
    send: SendStream,
    receive: RecvStream,
}

struct SharedApplicationStream {
    cancelled: AtomicBool,
    inner: AsyncMutex<ApplicationStreamParts>,
    notify: Notify,
    channel_quota: Mutex<Option<Arc<ChannelByteQuota>>>,
    application_write_started: AtomicBool,
    owned_send: Mutex<Weak<Mutex<owned_send::OwnedSendState>>>,
    payload_receive: Mutex<PayloadReceiveState>,
    inbound_bytes: HeldChannelBytes,
    outbound_bytes: HeldChannelBytes,
    #[cfg(all(test, feature = "benchmark-harness"))]
    benchmark_body_length_checkpoint: std::sync::atomic::AtomicUsize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PayloadReceiveOperation {
    Payload,
    Echo,
}

#[derive(Default)]
struct PayloadReceiveState {
    operation: Option<PayloadReceiveOperation>,
    payload: Vec<u8>,
    reservations: Vec<ChannelByteReservation>,
    failed: bool,
}

impl PayloadReceiveState {
    fn accepts(&self, operation: PayloadReceiveOperation) -> bool {
        self.operation.is_none_or(|active| active == operation)
    }

    fn discard(&mut self) {
        *self = Self {
            failed: true,
            ..Self::default()
        };
    }
}

#[derive(Default)]
struct ChannelByteQuota {
    buffered: Mutex<usize>,
}

struct ChannelByteReservation {
    quota: Arc<ChannelByteQuota>,
    bytes: usize,
}

#[derive(Default)]
struct HeldChannelBytes {
    reservations: Mutex<Vec<ChannelByteReservation>>,
}

impl HeldChannelBytes {
    fn retain(&self, reservation: ChannelByteReservation) {
        self.reservations
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .push(reservation);
    }

    fn retain_all(&self, reservations: Vec<ChannelByteReservation>) {
        self.reservations
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .extend(reservations);
    }

    fn release(&self) {
        self.reservations
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clear();
    }
}

impl ChannelByteQuota {
    fn reserve(self: &Arc<Self>, bytes: usize) -> Result<ChannelByteReservation, TransportError> {
        let mut buffered = self
            .buffered
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let next = buffered
            .checked_add(bytes)
            .ok_or(TransportError::ApplicationPayloadTooLarge)?;
        if next > MAX_BUFFERED_APPLICATION_BYTES_PER_CHANNEL {
            return Err(TransportError::ApplicationPayloadTooLarge);
        }
        *buffered = next;
        Ok(ChannelByteReservation {
            quota: Arc::clone(self),
            bytes,
        })
    }
}

impl Drop for ChannelByteReservation {
    fn drop(&mut self) {
        let mut buffered = self
            .quota
            .buffered
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        *buffered = buffered.saturating_sub(self.bytes);
    }
}

type TrackedStream = Weak<SharedApplicationStream>;
type TrackedChannelStreams = HashMap<u64, TrackedStream>;

// Created before the async stream-lock guard, so cancellation drops that lock
// before resetting the stream. It owns no payload and never starts background work.
struct BorrowedSendCancellation<'a> {
    shared: &'a SharedApplicationStream,
    armed: bool,
}

impl Drop for BorrowedSendCancellation<'_> {
    fn drop(&mut self) {
        if self.armed || self.shared.cancelled.load(Ordering::Acquire) {
            self.shared.force_reset();
        }
    }
}

impl SharedApplicationStream {
    fn force_reset(&self) {
        self.cancelled.store(true, Ordering::Release);
        if let Some(state) = self
            .owned_send
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .upgrade()
        {
            state.lock().unwrap_or_else(|e| e.into_inner()).abort();
        }
        // Independent of the async stream lock: revocation also releases a
        // cancelled receive future's retained bytes without another API call.
        self.payload_receive
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .discard();
        self.inbound_bytes.release();
        self.outbound_bytes.release();
        self.notify.notify_waiters();
        if let Ok(mut inner) = self.inner.try_lock() {
            reset_parts(&mut inner);
        }
    }
}

struct TrackedApplicationStreams {
    by_channel: Mutex<HashMap<[u8; 16], TrackedChannelStreams>>,
    channel_quotas: Mutex<HashMap<[u8; 16], Weak<ChannelByteQuota>>>,
}

pub(crate) struct CreditedAdmissionCleanup {
    session: SharedControlSession,
    channel_id: [u8; 16],
    stream_id: u64,
    armed: bool,
}

impl CreditedAdmissionCleanup {
    pub(crate) fn new(session: SharedControlSession, channel_id: [u8; 16], stream_id: u64) -> Self {
        Self {
            session,
            channel_id,
            stream_id,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for CreditedAdmissionCleanup {
    fn drop(&mut self) {
        if self.armed {
            self.session
                .release_credited_stream_terminal(self.channel_id, self.stream_id);
        }
    }
}

impl TrackedApplicationStreams {
    fn new() -> Self {
        Self {
            by_channel: Mutex::new(HashMap::new()),
            channel_quotas: Mutex::new(HashMap::new()),
        }
    }

    fn track(&self, channel_id: [u8; 16], stream: &ApplicationStream) {
        let quota = {
            let mut quotas = self
                .channel_quotas
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            quotas.retain(|_, quota| quota.strong_count() != 0);
            if let Some(quota) = quotas.get(&channel_id).and_then(Weak::upgrade) {
                quota
            } else {
                let quota = Arc::new(ChannelByteQuota::default());
                quotas.insert(channel_id, Arc::downgrade(&quota));
                quota
            }
        };
        *stream
            .shared
            .channel_quota
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = Some(quota);
        let mut by_channel = self
            .by_channel
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let streams = by_channel.entry(channel_id).or_default();
        streams.retain(|_, stream| stream.strong_count() != 0);
        streams.insert(stream.id, Arc::downgrade(&stream.shared));
    }

    fn reset_channel(&self, channel_id: &[u8; 16]) {
        let streams = self
            .by_channel
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .remove(channel_id)
            .unwrap_or_default();
        for stream in streams.into_values().filter_map(|stream| stream.upgrade()) {
            stream.force_reset();
        }
    }

    fn reset_all(&self) {
        let streams = std::mem::take(
            &mut *self
                .by_channel
                .lock()
                .unwrap_or_else(|error| error.into_inner()),
        );
        for stream in streams
            .into_values()
            .flat_map(HashMap::into_values)
            .filter_map(|stream| stream.upgrade())
        {
            stream.force_reset();
        }
    }
}

fn application_stream(send: SendStream, receive: RecvStream) -> ApplicationStream {
    let id = VarInt::from(send.id()).into_inner();
    crate::diagnostics::global().created(crate::diagnostics::DiagnosticOwner::QuicStream);
    ApplicationStream {
        id,
        shared: Arc::new(SharedApplicationStream {
            cancelled: AtomicBool::new(false),
            inner: AsyncMutex::new(ApplicationStreamParts { send, receive }),
            notify: Notify::new(),
            channel_quota: Mutex::new(None),
            application_write_started: AtomicBool::new(false),
            owned_send: Mutex::new(Weak::new()),
            payload_receive: Mutex::new(PayloadReceiveState::default()),
            inbound_bytes: HeldChannelBytes::default(),
            outbound_bytes: HeldChannelBytes::default(),
            #[cfg(all(test, feature = "benchmark-harness"))]
            benchmark_body_length_checkpoint: std::sync::atomic::AtomicUsize::new(0),
        }),
    }
}

async fn reject_credited_stream(send: &mut SendStream, receive: &mut RecvStream) {
    if send.write_all(&[STREAM_CREDIT_REJECT]).await.is_ok() {
        let _ = send.finish();
    } else {
        let _ = send.reset(VarInt::from_u32(1));
    }
    let _ = receive.stop(VarInt::from_u32(1));
}

fn quic_varint_value(prefix: &[u8]) -> Option<u64> {
    match prefix {
        [first] => Some(u64::from(first & 0x3f)),
        [first, second] => Some(u64::from(
            u16::from_be_bytes([first & 0x3f, *second]) & 0x3fff,
        )),
        [first, second, third, fourth] => Some(u64::from(
            u32::from_be_bytes([first & 0x3f, *second, *third, *fourth]) & 0x3fff_ffff,
        )),
        [first, second, third, fourth, fifth, sixth, seventh, eighth] => {
            Some(u64::from_be_bytes([
                first & 0x3f,
                *second,
                *third,
                *fourth,
                *fifth,
                *sixth,
                *seventh,
                *eighth,
            ]))
        }
        _ => None,
    }
}

async fn read_bounded_stream_credit_wire<R: AsyncRead + Unpin>(
    receive: &mut R,
) -> Result<([u8; MAX_ENCODED_STREAM_CREDIT_PREFACE_BYTES], usize), TransportError> {
    let mut wire = [0_u8; MAX_ENCODED_STREAM_CREDIT_PREFACE_BYTES];
    receive
        .read_exact(&mut wire[..1])
        .await
        .map_err(|_| TransportError::ApplicationStreamRejected)?;
    let prefix_length = 1_usize << (wire[0] >> 6);
    receive
        .read_exact(&mut wire[1..prefix_length])
        .await
        .map_err(|_| TransportError::ApplicationStreamRejected)?;
    let body_length: usize = quic_varint_value(&wire[..prefix_length])
        .and_then(|value| value.try_into().ok())
        .filter(|length| (1..=crate::MAX_STREAM_CREDIT_PREFACE_BYTES).contains(length))
        .ok_or(TransportError::ApplicationStreamRejected)?;
    let encoded_length = prefix_length + body_length;
    receive
        .read_exact(&mut wire[prefix_length..encoded_length])
        .await
        .map_err(|_| TransportError::ApplicationStreamRejected)?;
    Ok((wire, encoded_length))
}

async fn read_credited_stream_preface(
    receive: &mut RecvStream,
    context: crate::StreamCreditContext,
) -> Result<StreamCreditPreface, TransportError> {
    let (wire, encoded_length) = read_bounded_stream_credit_wire(receive).await?;
    decode_stream_credit_preface(&wire[..encoded_length], context)
        .map_err(|_| TransportError::ApplicationStreamRejected)
}

impl Drop for ApplicationStream {
    fn drop(&mut self) {
        crate::diagnostics::global().completed(crate::diagnostics::DiagnosticOwner::QuicStream);
    }
}

fn reset_parts(parts: &mut ApplicationStreamParts) {
    let code = VarInt::from_u32(1);
    let _ = parts.send.reset(code);
    let _ = parts.receive.stop(code);
}

async fn read_live_payload(
    receive: &mut RecvStream,
    quota: Option<Arc<ChannelByteQuota>>,
    state: &Mutex<PayloadReceiveState>,
    cancelled: &AtomicBool,
    operation: PayloadReceiveOperation,
) -> Result<(Vec<u8>, Vec<ChannelByteReservation>), TransportError> {
    {
        let state = state.lock().unwrap_or_else(|error| error.into_inner());
        if state.failed || !state.accepts(operation) {
            return Err(TransportError::ApplicationStreamFailed);
        }
    }
    let mut chunk = [0_u8; 16_384];
    loop {
        // Quinn read is cancel-safe. Commit progress synchronously after each
        // read; never hold this short state lock across an await.
        let read = receive.read(&mut chunk).await;
        let mut state = state.lock().unwrap_or_else(|error| error.into_inner());
        if cancelled.load(Ordering::Acquire) || state.failed {
            state.discard();
            return Err(TransportError::ApplicationStreamFailed);
        }
        let read = match read {
            Ok(Some(read)) => read,
            Ok(None) => {
                state.operation = None;
                return Ok((
                    std::mem::take(&mut state.payload),
                    std::mem::take(&mut state.reservations),
                ));
            }
            Err(_) => {
                state.discard();
                return Err(TransportError::ApplicationStreamFailed);
            }
        };
        if state.payload.len().saturating_add(read) > MAX_BUFFERED_APPLICATION_BYTES_PER_STREAM {
            state.discard();
            return Err(TransportError::ApplicationPayloadTooLarge);
        }
        if let Some(quota) = quota.as_ref() {
            match quota.reserve(read) {
                Ok(reservation) => state.reservations.push(reservation),
                Err(error) => {
                    state.discard();
                    return Err(error);
                }
            }
        }
        state.payload.extend_from_slice(&chunk[..read]);
        if read != 0 {
            state.operation = Some(operation);
        }
    }
}

impl ApplicationStream {
    pub fn id(&self) -> u64 {
        self.id
    }

    async fn exchange_credited_preface(&self, wire: &[u8]) -> Result<u8, TransportError> {
        let notified = self.shared.notify.notified();
        tokio::pin!(notified);
        let mut inner = self.shared.inner.lock().await;
        if self.shared.cancelled.load(Ordering::Acquire) {
            reset_parts(&mut inner);
            return Err(TransportError::ApplicationStreamRejected);
        }
        tokio::select! {
            _ = &mut notified => {
                reset_parts(&mut inner);
                return Err(TransportError::ApplicationStreamRejected);
            }
            result = inner.send.write_all(wire) => {
                result.map_err(|_| TransportError::ApplicationStreamFailed)?;
            }
        }
        let mut response = [0_u8; 1];
        tokio::select! {
            _ = &mut notified => {
                reset_parts(&mut inner);
                return Err(TransportError::ApplicationStreamRejected);
            }
            result = inner.receive.read_exact(&mut response) => {
                result.map_err(|_| TransportError::ApplicationStreamRejected)?;
            }
        }
        if self.shared.cancelled.load(Ordering::Acquire) {
            reset_parts(&mut inner);
            return Err(TransportError::ApplicationStreamRejected);
        }
        Ok(response[0])
    }

    async fn write_credited_accept(&self) -> Result<(), TransportError> {
        let notified = self.shared.notify.notified();
        tokio::pin!(notified);
        let mut inner = self.shared.inner.lock().await;
        if self.shared.cancelled.load(Ordering::Acquire) {
            reset_parts(&mut inner);
            return Err(TransportError::ApplicationStreamRejected);
        }
        tokio::select! {
            _ = &mut notified => {
                reset_parts(&mut inner);
                Err(TransportError::ApplicationStreamRejected)
            }
            result = inner.send.write_all(&[STREAM_CREDIT_ACCEPT]) => {
                result.map_err(|_| TransportError::ApplicationStreamFailed)
            }
        }
    }

    async fn write_credited_reject(&self) {
        let mut inner = self.shared.inner.lock().await;
        if inner.send.write_all(&[STREAM_CREDIT_REJECT]).await.is_ok() {
            let _ = inner.send.finish();
        } else {
            let _ = inner.send.reset(VarInt::from_u32(1));
        }
        let _ = inner.receive.stop(VarInt::from_u32(1));
    }

    /// P2A benchmark framing over an already admitted Application Stream.
    /// This is deliberately unavailable in normal production builds.
    /// Channel revocation interrupts blocked I/O and rejects further frames.
    /// Caller cancellation is not resumable: abandon this stream and invalidate
    /// the benchmark repeat, since part of the length/body may have been written.
    #[cfg(feature = "benchmark-harness")]
    pub async fn benchmark_write_frame(&mut self, wire: &[u8]) -> Result<(), TransportError> {
        let length =
            u32::try_from(wire.len()).map_err(|_| TransportError::ApplicationPayloadTooLarge)?;
        // Ordinary cancellation retains the existing benchmark abandonment
        // contract. Revocation must finish reset after this future unlocks inner,
        // including when the caller drops it without repolling the notification.
        let _revocation_cleanup = BorrowedSendCancellation {
            shared: &self.shared,
            armed: false,
        };
        let notified = self.shared.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let mut inner = self.shared.inner.lock().await;
        if self.shared.cancelled.load(Ordering::Acquire) {
            return Err(TransportError::ApplicationStreamRejected);
        }
        self.shared
            .application_write_started
            .store(true, Ordering::Release);
        let result = tokio::select! {
            _ = &mut notified => Err(TransportError::ApplicationStreamRejected),
            result = async {
                let mut buf = [0u8; crate::benchmark_frame::CAP];
                if let Some(frame) = crate::benchmark_frame::small_frame(wire, &mut buf) {
                    return inner.send.write_all(frame).await
                        .map_err(|_| TransportError::ApplicationStreamFailed);
                }
                inner.send.write_all(&length.to_be_bytes()).await
                    .map_err(|_| TransportError::ApplicationStreamFailed)?;
                inner.send.write_all(wire).await
                    .map_err(|_| TransportError::ApplicationStreamFailed)
            } => result,
        };
        if self.shared.cancelled.load(Ordering::Acquire) {
            return Err(TransportError::ApplicationStreamRejected);
        }
        result
    }

    /// Reads one P2A benchmark frame without closing or replacing the stream.
    /// Channel revocation interrupts blocked I/O and rejects further frames.
    /// Caller cancellation is not resumable: abandon this stream and invalidate
    /// the benchmark repeat, since a partial length/body may have been consumed.
    #[cfg(feature = "benchmark-harness")]
    pub async fn benchmark_read_frame(&mut self) -> Result<Vec<u8>, TransportError> {
        self.benchmark_read_frame_inner(None).await
    }
    #[cfg(feature = "benchmark-harness")]
    pub async fn benchmark_read_frame_observed(&mut self, observer: &mut crate::benchmark_read_observer::ReadObserver) -> Result<Vec<u8>, TransportError> {
        let start=observer.now();
        let result=self.benchmark_read_frame_inner(Some(observer)).await;
        let elapsed=observer.now().checked_sub(start).expect("observer clock regressed");
        observer.residual_ns=if observer.phases.iter().all(|p|p.covered==1) {elapsed.checked_sub(observer.phases.iter().map(|p|p.elapsed_ns).sum()).expect("phase duration exceeded read")}else{0};
        result
    }
    #[cfg(feature = "benchmark-harness")]
    async fn benchmark_read_frame_inner(&mut self, mut observer: Option<&mut crate::benchmark_read_observer::ReadObserver>) -> Result<Vec<u8>, TransportError> {
        let _revocation_cleanup = BorrowedSendCancellation {
            shared: &self.shared,
            armed: false,
        };
        let notified = self.shared.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let mut inner = crate::benchmark_read_observer::phase(&mut observer,0,self.shared.inner.lock()).await;
        if self.shared.cancelled.load(Ordering::Acquire) {
            return Err(TransportError::ApplicationStreamRejected);
        }
        {
            let state = self
                .shared
                .payload_receive
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            if state.failed || state.operation.is_some() {
                return Err(TransportError::ApplicationStreamFailed);
            }
        }
        let result = tokio::select! {
            _ = &mut notified => Err(TransportError::ApplicationStreamRejected),
            result = async {
                let mut length = [0_u8; 4];
                crate::benchmark_read_observer::phase(&mut observer,1,inner.receive.read_exact(&mut length)).await
                    .map_err(|_| TransportError::ApplicationStreamFailed)?;
                let length = u32::from_be_bytes(length) as usize;
                if length > MAX_BUFFERED_APPLICATION_BYTES_PER_STREAM {
                    return Err(TransportError::ApplicationPayloadTooLarge);
                }
                let mut wire = vec![0_u8; length];
                // A test can prove a Pending poll reached body I/O, rather than
                // assuming the length arrived from elapsed time.
                #[cfg(test)]
                self.shared.benchmark_body_length_checkpoint.store(length, Ordering::Release);
                crate::benchmark_read_observer::phase(&mut observer,2,inner.receive.read_exact(&mut wire)).await
                    .map_err(|_| TransportError::ApplicationStreamFailed)?;
                Ok(wire)
            } => result,
        };
        if self.shared.cancelled.load(Ordering::Acquire) {
            return Err(TransportError::ApplicationStreamRejected);
        }
        result
    }

    /// Dedicated SPHERE benchmark only. Any error or cancellation abandons
    /// the stream. A fixed upper bound prevents consuming the next valid frame.
    #[cfg(feature = "benchmark-harness")]
    pub async fn benchmark_read_1k<'a>(
        &mut self,
        frame: &'a mut [u8; crate::benchmark_frame::CAP],
    ) -> Result<&'a [u8], TransportError> {
        self.read_fixed113(frame, false).await?;
        Ok(&frame[4..])
    }

    #[cfg(feature = "benchmark-harness")]
    pub async fn benchmark_response113(
        &mut self, frame: &mut [u8; crate::benchmark_frame::CAP],
    ) -> Result<Option<bytes::Bytes>, TransportError> {
        self.read_fixed113(frame, true).await
    }

    #[cfg(feature = "benchmark-harness")]
    async fn read_fixed113(
        &mut self, frame: &mut [u8; crate::benchmark_frame::CAP], ordered_chunk: bool,
    ) -> Result<Option<bytes::Bytes>, TransportError> {
        const _: () = assert!(crate::benchmark_frame::CAP - 4 <= MAX_BUFFERED_APPLICATION_BYTES_PER_STREAM);
        let _revocation_cleanup = BorrowedSendCancellation {
            shared: &self.shared,
            armed: false,
        };
        let notified = self.shared.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let mut inner = self.shared.inner.lock().await;
        if self.shared.cancelled.load(Ordering::Acquire) {
            return Err(TransportError::ApplicationStreamRejected);
        }
        {
            let state = self
                .shared
                .payload_receive
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            if state.failed || state.operation.is_some() {
                return Err(TransportError::ApplicationStreamFailed);
            }
        }
        let result = tokio::select! {
            _ = &mut notified => Err(TransportError::ApplicationStreamRejected),
            result = async {
                let mut filled = 0;
                if ordered_chunk {
                    let chunk = inner.receive.read_chunk(frame.len(), true).await
                        .map_err(|_| TransportError::ApplicationStreamFailed)?
                        .ok_or(TransportError::ApplicationStreamFailed)?;
                    if crate::benchmark_frame::first113(&chunk.bytes, frame)
                        .map_err(|_| TransportError::ApplicationStreamFailed)? {
                        return Ok(Some(chunk.bytes));
                    }
                    filled = chunk.bytes.len();
                }
                loop {
                    let n = inner.receive.read(&mut frame[filled..]).await
                        .map_err(|_| TransportError::ApplicationStreamFailed)?
                        .filter(|&n| n > 0).ok_or(TransportError::ApplicationStreamFailed)?;
                    filled += n;
                    if crate::benchmark_frame::complete(frame, filled)
                        .map_err(|_| TransportError::ApplicationStreamFailed)? {
                        break Ok(None);
                    }
                }
            } => result,
        };
        if self.shared.cancelled.load(Ordering::Acquire) {
            return Err(TransportError::ApplicationStreamRejected);
        }
        result
    }

    /// Sends a borrowed payload and finishes this send direction.
    ///
    /// Cancellation before any payload byte is accepted leaves the stream usable
    /// and releases this call's reservation. Once any byte is accepted, cancelling
    /// this future resets only this stream and rejects later payload operations;
    /// the borrowed payload cannot be resumed. Use `begin_owned_send` when pause
    /// and resume are intended. Successful completion preserves normal FIN and
    /// retains quota until explicit release, revocation, or stream Drop. Success
    /// means transport acceptance, not peer ACK or application processing.
    pub async fn send_payload(&mut self, payload: &[u8]) -> Result<(), TransportError> {
        if payload.len() > MAX_BUFFERED_APPLICATION_BYTES_PER_STREAM {
            return Err(TransportError::ApplicationPayloadTooLarge);
        }
        if self.shared.cancelled.load(Ordering::Acquire) {
            return Err(TransportError::ApplicationStreamRejected);
        }
        let quota = self
            .shared
            .channel_quota
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        let reservation = quota
            .as_ref()
            .map(|quota| quota.reserve(payload.len()))
            .transpose()?;
        let mut cancellation = BorrowedSendCancellation {
            shared: &self.shared,
            armed: false,
        };
        let notified = self.shared.notify.notified();
        tokio::pin!(notified);
        // Register before acquiring the lock/checking cancellation, including
        // a revocation between the flag check and polling the write.
        notified.as_mut().enable();
        let mut inner = self.shared.inner.lock().await;
        let mut offset = 0;
        while offset < payload.len() {
            if self.shared.cancelled.load(Ordering::Acquire) {
                cancellation.armed = true;
                return Err(TransportError::ApplicationStreamRejected);
            }
            let written = tokio::select! {
                _ = &mut notified => {
                    cancellation.armed = true;
                    return Err(TransportError::ApplicationStreamRejected);
                }
                result = inner.send.write(&payload[offset..]) => result,
            };
            match written {
                Ok(count) if count != 0 => {
                    // No await between accepted progress and arming cleanup.
                    cancellation.armed = true;
                    self.shared
                        .application_write_started
                        .store(true, Ordering::Release);
                    offset += count;
                }
                _ => {
                    cancellation.armed = true;
                    return Err(TransportError::ApplicationStreamFailed);
                }
            }
        }
        if self.shared.cancelled.load(Ordering::Acquire) {
            cancellation.armed = true;
            return Err(TransportError::ApplicationStreamRejected);
        }
        // Empty payloads also finish, without a cancellable gap in this block.
        cancellation.armed = true;
        self.shared
            .application_write_started
            .store(true, Ordering::Release);
        inner
            .send
            .finish()
            .map_err(|_| TransportError::ApplicationStreamFailed)?;
        if let Some(reservation) = reservation {
            self.shared.outbound_bytes.retain(reservation);
        }
        // Revocation can release outbound ownership before our transfer. A
        // post-transfer check cleans up that ordering instead of resurrecting it.
        if self.shared.cancelled.load(Ordering::Acquire) {
            return Err(TransportError::ApplicationStreamRejected);
        }
        cancellation.armed = false;
        Ok(())
    }

    /// Waits until the peer acknowledges every byte queued before the
    /// send-side FIN. Callers that close the whole QUIC connection immediately
    /// after a final response use this to avoid discarding that response.
    /// Channel cancellation interrupts the wait with `ApplicationStreamRejected`.
    /// Cancelling this future alone leaves the stream usable.
    pub async fn wait_for_send_ack(&self) -> Result<(), TransportError> {
        // Unlock before retrying a revocation reset on future Drop. Ordinary
        // cancellation remains resumable because this guard is never armed.
        let _revocation_cleanup = BorrowedSendCancellation {
            shared: &self.shared,
            armed: false,
        };
        let notified = self.shared.notify.notified();
        tokio::pin!(notified);
        // Register before waiting for the mutex, so revocation cannot be lost
        // between acquiring the lock, checking the flag, and polling stopped().
        notified.as_mut().enable();
        let mut inner = self.shared.inner.lock().await;
        if self.shared.cancelled.load(Ordering::Acquire) {
            reset_parts(&mut inner);
            return Err(TransportError::ApplicationStreamRejected);
        }
        let result = tokio::select! {
            _ = &mut notified => {
                reset_parts(&mut inner);
                return Err(TransportError::ApplicationStreamRejected);
            }
            result = inner.send.stopped() => result,
        };
        if self.shared.cancelled.load(Ordering::Acquire) {
            reset_parts(&mut inner);
            return Err(TransportError::ApplicationStreamRejected);
        }
        match result {
            Ok(None) => Ok(()),
            Ok(Some(_)) | Err(_) => Err(TransportError::ApplicationStreamFailed),
        }
    }

    /// Reads through FIN, retaining partial bytes and their quota across caller cancellation.
    /// Resume on this stream with the same receive operation. A different operation
    /// returns `ApplicationStreamFailed` without discarding progress. Terminal read
    /// errors discard progress and make further payload reads fail closed.
    pub async fn receive_payload(&mut self) -> Result<Vec<u8>, TransportError> {
        // Unlock before retrying a revocation reset on future Drop. Ordinary
        // cancellation remains resumable because this guard is never armed.
        let _revocation_cleanup = BorrowedSendCancellation {
            shared: &self.shared,
            armed: false,
        };
        let notified = self.shared.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let mut inner = self.shared.inner.lock().await;
        if self.shared.cancelled.load(Ordering::Acquire) {
            reset_parts(&mut inner);
            return Err(TransportError::ApplicationStreamRejected);
        }
        if !self
            .shared
            .payload_receive
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .accepts(PayloadReceiveOperation::Payload)
        {
            return Err(TransportError::ApplicationStreamFailed);
        }
        let quota = self
            .shared
            .channel_quota
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        tokio::select! {
            _ = &mut notified => {
                reset_parts(&mut inner);
                Err(TransportError::ApplicationStreamRejected)
            }
            result = read_live_payload(&mut inner.receive, quota, &self.shared.payload_receive, &self.shared.cancelled, PayloadReceiveOperation::Payload) => {
                let (payload, reservations) = result.map_err(|error| match error {
                    TransportError::ApplicationStreamFailed => {
                        TransportError::ApplicationStreamRejected
                    }
                    error => error,
                })?;
                self.shared.inbound_bytes.retain_all(reservations);
                // If revocation released completed reservations before this handoff,
                // release the just-transferred ownership too.
                if self.shared.cancelled.load(Ordering::Acquire) {
                    self.shared.inbound_bytes.release();
                    reset_parts(&mut inner);
                    return Err(TransportError::ApplicationStreamRejected);
                }
                Ok(payload)
            }
        }
    }

    /// Releases this stream's successfully returned inbound and outbound
    /// payload reservations. Payload bytes remain owned by the caller, but no
    /// longer count as transport-buffered after this explicit handoff.
    pub fn release_buffered_payloads(&self) {
        self.shared.inbound_bytes.release();
        self.shared.outbound_bytes.release();
    }

    /// Performs one request/response exchange: send the request through FIN, then
    /// receive the response through FIN. This method is not a resumable operation.
    ///
    /// Cancellation follows the phase that is active: before any request byte is
    /// accepted, the stream remains reusable; during a partially accepted request,
    /// [`Self::send_payload`] resets the stream. During response reception,
    /// [`Self::receive_payload`] retains partial response bytes and quota.
    ///
    /// Do not restart this whole method after request FIN. A retry that reaches
    /// the finished send direction fails and resets the stream, discarding any
    /// retained response; preflight rejection is not a supported resume path. It does
    /// not retransmit the request on that finished send direction. If sending is
    /// known to have completed, resume only [`Self::receive_payload`]. Callers that
    /// need that phase certainty should await send and receive separately, keeping
    /// their original absolute deadline; use [`Self::begin_owned_send`] when the
    /// send itself must support pause/resume. A timeout of this composite alone
    /// does not tell the caller which phase was active.
    ///
    /// Successful request and response reservations remain charged until explicit
    /// [`Self::release_buffered_payloads`], revocation, or stream Drop. Completion
    /// is not an application-level processing acknowledgment.
    pub async fn send_and_receive(&mut self, payload: &[u8]) -> Result<Vec<u8>, TransportError> {
        self.send_payload(payload).await?;
        self.receive_payload().await
    }

    async fn reject(self) -> Result<(), TransportError> {
        self.shared.cancelled.store(true, Ordering::Release);
        self.shared
            .payload_receive
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .discard();
        self.shared.notify.notify_waiters();
        let mut inner = self.shared.inner.lock().await;
        let code = VarInt::from_u32(1);
        inner
            .send
            .reset(code)
            .map_err(|_| TransportError::ApplicationStreamFailed)?;
        inner
            .receive
            .stop(code)
            .map_err(|_| TransportError::ApplicationStreamFailed)
    }

    /// Echoes one payload. Cancellation during reception retains progress for
    /// another `echo_once` call; switching to `receive_payload` is rejected.
    /// Once the complete request leaves receive state, cancellation or response
    /// failure resets only this stream, even before the first response byte. That
    /// response phase is not resumable. Successful FIN preserves normal closure
    /// and retains both quota directions until release, revocation, or stream Drop.
    pub async fn echo_once(&mut self) -> Result<Vec<u8>, TransportError> {
        // Declare before inner so cancellation unlocks before terminal reset.
        // Keep unarmed while read_live_payload retains resumable receive state.
        let mut cancellation = BorrowedSendCancellation {
            shared: &self.shared,
            armed: false,
        };
        let notified = self.shared.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let mut inner = self.shared.inner.lock().await;
        if self.shared.cancelled.load(Ordering::Acquire) {
            reset_parts(&mut inner);
            return Err(TransportError::ApplicationStreamRejected);
        }
        if !self
            .shared
            .payload_receive
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .accepts(PayloadReceiveOperation::Echo)
        {
            return Err(TransportError::ApplicationStreamFailed);
        }
        let quota = self
            .shared
            .channel_quota
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        let (payload, inbound_reservations) = match tokio::select! {
            _ = &mut notified => {
                reset_parts(&mut inner);
                return Err(TransportError::ApplicationStreamRejected);
            }
            result = read_live_payload(&mut inner.receive, quota.clone(), &self.shared.payload_receive, &self.shared.cancelled, PayloadReceiveOperation::Echo) => result,
        } {
            Ok(payload) => payload,
            Err(_) => {
                let code = VarInt::from_u32(2);
                let _ = inner.send.reset(code);
                let _ = inner.receive.stop(code);
                return Err(TransportError::ApplicationPayloadTooLarge);
            }
        };
        // The request and its reservations now live only in this future. There
        // is no await between taking them and making response failure terminal.
        cancellation.armed = true;
        if self.shared.cancelled.load(Ordering::Acquire) {
            return Err(TransportError::ApplicationStreamRejected);
        }
        self.shared
            .application_write_started
            .store(true, Ordering::Release);
        let outbound_reservation = quota
            .as_ref()
            .map(|quota| quota.reserve(payload.len()))
            .transpose()?;
        tokio::select! {
            _ = &mut notified => {
                reset_parts(&mut inner);
                return Err(TransportError::ApplicationStreamRejected);
            }
            result = inner.send.write_all(&payload) => {
                result.map_err(|_| TransportError::ApplicationStreamFailed)?;
            }
        }
        if self.shared.cancelled.load(Ordering::Acquire) {
            return Err(TransportError::ApplicationStreamRejected);
        }
        inner
            .send
            .finish()
            .map_err(|_| TransportError::ApplicationStreamFailed)?;
        self.shared.inbound_bytes.retain_all(inbound_reservations);
        if let Some(reservation) = outbound_reservation {
            self.shared.outbound_bytes.retain(reservation);
        }
        if self.shared.cancelled.load(Ordering::Acquire) {
            self.shared.inbound_bytes.release();
            self.shared.outbound_bytes.release();
            reset_parts(&mut inner);
            return Err(TransportError::ApplicationStreamRejected);
        }
        cancellation.armed = false;
        Ok(payload)
    }
}

impl ControlStream {
    // Read progress belongs to the stream, not to a cancellable receive future.
    // Each cancel-safe read is followed immediately by its synchronous state update.
    async fn receive_frame(
        &mut self,
        operation: ControlReceiveOperation,
        min: usize,
        max: usize,
        invalid_length: TransportError,
    ) -> Result<Vec<u8>, TransportError> {
        if self
            .receive_operation
            .is_some_and(|active| active != operation)
        {
            return Err(TransportError::ControlStreamFailed);
        }
        if self.receive_prefix.is_empty() {
            let byte = self
                .receive
                .read_u8()
                .await
                .map_err(|_| TransportError::ControlStreamFailed)?;
            self.receive_operation = Some(operation);
            self.receive_prefix.push(byte);
        }
        let width = 1usize << (self.receive_prefix[0] >> 6);
        while self.receive_prefix.len() < width {
            let byte = self
                .receive
                .read_u8()
                .await
                .map_err(|_| TransportError::ControlStreamFailed)?;
            self.receive_prefix.push(byte);
        }
        let length = decode_frame_length(&self.receive_prefix)?;
        if length < min || length > max {
            return Err(invalid_length);
        }
        self.receive_body.resize(length, 0);
        while self.receive_body_read < length {
            let count = self
                .receive
                .read(&mut self.receive_body[self.receive_body_read..])
                .await
                .map_err(|_| TransportError::ControlStreamFailed)?
                .ok_or(TransportError::ControlStreamFailed)?;
            self.receive_body_read += count;
        }
        self.receive_operation = None;
        self.receive_prefix.clear();
        self.receive_body_read = 0;
        Ok(std::mem::take(&mut self.receive_body))
    }

    pub async fn send_envelope(
        &mut self,
        envelope: &crate::CoreV02Envelope,
    ) -> Result<(), TransportError> {
        let wire = envelope.encode();
        let prefix = encode_frame_length(wire.len())?;
        self.send
            .write_all(&prefix)
            .await
            .map_err(|_| TransportError::ControlStreamFailed)?;
        self.send
            .write_all(&wire)
            .await
            .map_err(|_| TransportError::ControlStreamFailed)
    }

    /// Receive one envelope. Cancellation retains bounded partial-frame progress;
    /// resume with the same receive method and all limits, or drop the control stream.
    /// After the first consumed byte, a different method or limits returns
    /// `ControlStreamFailed` without consuming progress; the original call may resume.
    /// Framing/transport errors require abandoning the stream, not retrying from
    /// a new frame boundary. Cancelling before any bytes leaves no pending operation.
    pub async fn receive_envelope(
        &mut self,
        limits: crate::CoreV02Limits,
    ) -> Result<crate::CoreV02Envelope, TransportError> {
        let wire = self
            .receive_frame(
                ControlReceiveOperation::Envelope([
                    limits.max_frame_bytes,
                    limits.max_depth,
                    limits.max_map_pairs,
                    limits.max_array_items,
                ]),
                1,
                limits.max_frame_bytes.min(65_536),
                TransportError::ControlFrameTooLarge,
            )
            .await?;
        crate::decode_control_envelope(&wire, limits).map_err(TransportError::ControlRejected)
    }

    pub async fn send_stream_credit_refill_request(
        &mut self,
        refill: StreamCreditRefill,
    ) -> Result<(), TransportError> {
        self.send_stream_credit_refill(STREAM_CREDIT_REFILL_REQUEST, refill)
            .await
    }

    /// Receive one refill request. Cancellation retains partial-frame progress;
    /// resume with this method, or drop the control stream. After bytes are consumed,
    /// another receive method returns `ControlStreamFailed` without consuming progress.
    /// The original method may resume; framing/transport errors require abandonment.
    pub async fn receive_stream_credit_refill_request(
        &mut self,
    ) -> Result<StreamCreditRefill, TransportError> {
        self.receive_stream_credit_refill(STREAM_CREDIT_REFILL_REQUEST)
            .await
    }

    pub async fn send_stream_credit_refill_grant(
        &mut self,
        refill: StreamCreditRefill,
    ) -> Result<(), TransportError> {
        self.send_stream_credit_refill(STREAM_CREDIT_REFILL_GRANT, refill)
            .await
    }

    /// Receive one refill grant. Cancellation retains partial-frame progress;
    /// resume with this method, or drop the control stream. After bytes are consumed,
    /// another receive method returns `ControlStreamFailed` without consuming progress.
    /// The original method may resume; framing/transport errors require abandonment.
    pub async fn receive_stream_credit_refill_grant(
        &mut self,
    ) -> Result<StreamCreditRefill, TransportError> {
        self.receive_stream_credit_refill(STREAM_CREDIT_REFILL_GRANT)
            .await
    }

    async fn send_stream_credit_refill(
        &mut self,
        kind: u8,
        refill: StreamCreditRefill,
    ) -> Result<(), TransportError> {
        let wire = encode_stream_credit_refill_control(kind, refill)?;
        let prefix = encode_frame_length(wire.len())?;
        self.send
            .write_all(&prefix)
            .await
            .map_err(|_| TransportError::ControlStreamFailed)?;
        self.send
            .write_all(&wire)
            .await
            .map_err(|_| TransportError::ControlStreamFailed)
    }

    async fn receive_stream_credit_refill(
        &mut self,
        expected_kind: u8,
    ) -> Result<StreamCreditRefill, TransportError> {
        let wire = self
            .receive_frame(
                ControlReceiveOperation::Refill(expected_kind),
                STREAM_CREDIT_REFILL_FRAME_BYTES,
                STREAM_CREDIT_REFILL_FRAME_BYTES,
                TransportError::ControlFrameInvalid,
            )
            .await?;
        decode_stream_credit_refill_control(&wire, expected_kind)
    }
}

fn encode_frame_length(length: usize) -> Result<Vec<u8>, TransportError> {
    if !(1..=65_536).contains(&length) {
        return Err(TransportError::ControlFrameTooLarge);
    }
    let length = length as u64;
    if length <= 63 {
        Ok(vec![length as u8])
    } else if length <= 16_383 {
        Ok(((0x4000 | length as u16).to_be_bytes()).to_vec())
    } else {
        Ok(((0x8000_0000 | length as u32).to_be_bytes()).to_vec())
    }
}

fn decode_frame_length(bytes: &[u8]) -> Result<usize, TransportError> {
    let width = 1usize << (bytes[0] >> 6);
    let value = bytes[1..]
        .iter()
        .fold(usize::from(bytes[0] & 0x3f), |value, byte| {
            (value << 8) | usize::from(*byte)
        });
    if (width == 1 && value > 63)
        || (width == 2 && !(64..=16_383).contains(&value))
        || (width == 4 && !(16_384..=1_073_741_823).contains(&value))
        || width == 8
    {
        return Err(TransportError::ControlFrameInvalid);
    }
    Ok(value)
}

pub async fn connect(
    config: ClientEndpointConfig,
    remote: SocketAddr,
) -> Result<AuthenticatedConnection, TransportError> {
    connect_at(
        config,
        remote,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
    )
    .await
}

/// Explicit local IPv4 placement for opt-in Connector conformance trials.
/// This selects a socket, not a peer identity or registration authority. The
/// caller must pin the trial endpoints; TLS and session admission are unchanged.
/// Port zero requests an ephemeral port. Wildcard, multicast, broadcast and
/// reserved class-E local addresses are rejected before opening a socket.
#[cfg(feature = "connector-conformance")]
pub async fn connector_connect_from(
    config: ClientEndpointConfig,
    remote: SocketAddr,
    local: std::net::SocketAddrV4,
) -> Result<AuthenticatedConnection, TransportError> {
    let ip = local.ip();
    if ip.octets()[0] == 0 || ip.is_multicast() || ip.octets()[0] >= 240 {
        return Err(TransportError::BindFailed);
    }
    connect_at(config, remote, SocketAddr::V4(local)).await
}

/// Explicit local socket placement for benchmark harnesses only. Authentication
/// still uses the configured peer identity, never this socket's IP address.
#[cfg(feature = "benchmark-harness")]
pub async fn benchmark_connect_from(
    config: ClientEndpointConfig,
    remote: SocketAddr,
    local: std::net::SocketAddrV4,
) -> Result<AuthenticatedConnection, TransportError> {
    let local =
        crate::benchmark_bind::validate_client(local).map_err(|_| TransportError::BindFailed)?;
    connect_at(config, remote, SocketAddr::V4(local)).await
}

async fn connect_at(
    config: ClientEndpointConfig,
    remote: SocketAddr,
    local: SocketAddr,
) -> Result<AuthenticatedConnection, TransportError> {
    let mut endpoint = Endpoint::client(local).map_err(|_| TransportError::BindFailed)?;
    endpoint.set_default_client_config(config.quinn);

    let connecting = endpoint
        .connect(remote, config.policy.expected_peer().as_str())
        .map_err(|_| TransportError::ConnectFailed)?;
    let connection = timeout(config.policy.handshake_timeout(), connecting)
        .await
        .map_err(|_| TransportError::HandshakeTimeout)?
        .map_err(|_| TransportError::HandshakeFailed)?;
    authenticate_connection(
        connection,
        endpoint,
        &config.policy,
        EndpointOwnership::Owned,
    )
}

#[derive(Clone, Copy)]
enum EndpointOwnership {
    Owned,
    SharedListener,
}

pub struct AuthenticatedConnection {
    endpoint: Endpoint,
    endpoint_ownership: EndpointOwnership,
    connection: Connection,
    authenticated_peer: EdgeIdentity,
    authenticated_peer_role: EdgeRole,
    binding_capability: ConnectionBindingCapability,
    local_role: EdgeRole,
    negotiated_alpn: Vec<u8>,
    close_timeout: std::time::Duration,
    control_stream_claimed: AtomicBool,
    tracked_streams: Arc<TrackedApplicationStreams>,
}

struct ConnectionBindingMarker;

/// Opaque exact-connection capability minted once after Quinn authentication.
///
/// A session clone keeps the allocation alive, so another live connection
/// cannot acquire the same allocation identity even if names and roles match.
#[derive(Clone)]
pub(crate) struct ConnectionBindingCapability(Arc<ConnectionBindingMarker>);

impl ConnectionBindingCapability {
    fn new() -> Self {
        Self(Arc::new(ConnectionBindingMarker))
    }

    pub(crate) fn matches(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

#[cfg(feature = "benchmark-harness")]
fn benchmark_close_reason_category(reason: Option<&quinn::ConnectionError>) -> &'static str {
    match reason {
        None => "not_closed",
        Some(quinn::ConnectionError::TimedOut) => "timed_out",
        Some(quinn::ConnectionError::ApplicationClosed(_)) => "application_closed",
        Some(quinn::ConnectionError::ConnectionClosed(_)) => "connection_closed",
        Some(quinn::ConnectionError::TransportError(_)) => "transport_error",
        Some(quinn::ConnectionError::Reset) => "reset",
        Some(quinn::ConnectionError::LocallyClosed) => "locally_closed",
        Some(quinn::ConnectionError::VersionMismatch) => "version_mismatch",
        Some(quinn::ConnectionError::CidsExhausted) => "cids_exhausted",
    }
}

impl AuthenticatedConnection {
    #[cfg(feature = "benchmark-recv-errors")]
    pub fn benchmark_path_sample(&self) -> [u64; 5] {
        let path = self.connection.stats().path;
        [path.rtt.as_nanos() as u64, path.sent_packets, path.lost_packets,
         path.congestion_events, path.cwnd]
    }

    /// Failure-only benchmark diagnosis; never exposes peer-supplied reason text.
    #[cfg(feature = "benchmark-harness")]
    #[must_use]
    pub fn benchmark_close_reason_category(&self) -> &'static str {
        benchmark_close_reason_category(self.connection.close_reason().as_ref())
    }

    /// Keep a benchmark source alive until its peer finishes and closes cleanly.
    /// The lifecycle destination closes only after waiting for response ACKs.
    /// This observes that benchmark contract; it is not a general delivery proof.
    #[cfg(feature = "benchmark-harness")]
    pub async fn benchmark_wait_for_peer_close(&self) -> Result<(), TransportError> {
        match timeout(self.close_timeout, self.connection.closed()).await {
            Ok(quinn::ConnectionError::ApplicationClosed(reason))
                if reason.error_code == VarInt::from_u32(0) =>
            {
                Ok(())
            }
            Err(_) => {
                eprintln!(
                    "{{\"schema\":\"nbsr-benchmark-peer-close-v1\",\"close_reason\":\"wait_deadline\"}}"
                );
                Err(TransportError::CloseTimeout)
            }
            Ok(reason) => {
                // Retain the cause before close() consumes the connection. Only
                // fixed categories are logged; peer-supplied text is excluded.
                eprintln!(
                    "{{\"schema\":\"nbsr-benchmark-peer-close-v1\",\"close_reason\":\"{}\"}}",
                    benchmark_close_reason_category(Some(&reason))
                );
                if matches!(reason, quinn::ConnectionError::TimedOut) {
                    Err(TransportError::CloseTimeout)
                } else {
                    Err(TransportError::ApplicationStreamFailed)
                }
            }
        }
    }

    pub fn authenticated_peer(&self) -> &EdgeIdentity {
        &self.authenticated_peer
    }

    pub fn negotiated_alpn(&self) -> &[u8] {
        &self.negotiated_alpn
    }

    pub(crate) fn binding_capability(&self) -> ConnectionBindingCapability {
        self.binding_capability.clone()
    }

    pub(crate) fn local_role(&self) -> EdgeRole {
        self.local_role
    }

    pub fn export_channel_binding(
        &self,
        context: &ServiceChannelContext<'_>,
    ) -> Result<ChannelBinding, ServiceChannelExporterError> {
        // rustls applies RFC 8446 Hash(context) internally. Passing the
        // already-hashed context here would hash it a second time.
        let exporter_context = live_exporter_context(context)?;
        let mut output = [0_u8; EXPORTER_LENGTH];
        self.connection
            .export_keying_material(&mut output, EXPORTER_LABEL, &exporter_context)
            .map_err(|_| ServiceChannelExporterError::LiveExportFailed)?;
        Ok(ChannelBinding::from_exporter(context.channel_id, output))
    }

    pub fn bind_channel(
        &self,
        session: &mut ControlSession,
        channel_id: [u8; 16],
    ) -> Result<(), SessionReject> {
        if !session.matches_connection(&self.binding_capability) {
            return Err(SessionReject::ConnectionMismatch);
        }
        let request = session.channel_binding_request(channel_id)?;
        let matches_session = match (self.local_role, self.authenticated_peer_role) {
            (EdgeRole::Source, EdgeRole::Destination) => {
                self.authenticated_peer.as_str() == request.destination_edge_id
            }
            (EdgeRole::Destination, EdgeRole::Source) => {
                self.authenticated_peer.as_str() == request.source_edge_id
            }
            _ => false,
        };
        if !matches_session {
            return Err(SessionReject::ConnectionMismatch);
        }
        let binding = self
            .export_channel_binding(&request.context())
            .map_err(|_| SessionReject::ChannelBindingFailed)?;
        session.install_channel_binding(channel_id, binding)
    }

    pub fn udp_payload_capacity(
        &self,
        session: &ControlSession,
        channel_id: [u8; 16],
    ) -> Result<usize, crate::DatagramReject> {
        if !session.matches_connection(&self.binding_capability) {
            return Err(crate::DatagramReject::ConnectionMismatch);
        }
        if self.connection.close_reason().is_some() {
            return Err(crate::DatagramReject::TransportFailed);
        }
        let peer_maximum = self
            .connection
            .max_datagram_size()
            .ok_or(crate::DatagramReject::PeerMaximum)?;
        session.udp_payload_capacity(channel_id, peer_maximum)
    }

    pub fn send_udp_datagram(
        &self,
        session: &mut ControlSession,
        channel_id: [u8; 16],
        payload: &[u8],
        monotonic_milliseconds: u64,
    ) -> Result<(), crate::DatagramReject> {
        if !session.matches_connection(&self.binding_capability) {
            return Err(crate::DatagramReject::ConnectionMismatch);
        }
        if self.connection.close_reason().is_some() {
            return Err(crate::DatagramReject::TransportFailed);
        }
        let peer_maximum = self
            .connection
            .max_datagram_size()
            .ok_or(crate::DatagramReject::PeerMaximum)?;
        let encoded =
            session.send_udp_datagram(channel_id, payload, peer_maximum, monotonic_milliseconds)?;
        self.connection
            .send_datagram(Bytes::from(encoded))
            .map_err(|error| match error {
                quinn::SendDatagramError::TooLarge => crate::DatagramReject::PeerMaximum,
                quinn::SendDatagramError::UnsupportedByPeer
                | quinn::SendDatagramError::Disabled
                | quinn::SendDatagramError::ConnectionLost(_) => {
                    crate::DatagramReject::TransportFailed
                }
            })
    }

    pub async fn receive_udp_datagram(
        &self,
        session: &mut ControlSession,
        monotonic_milliseconds: u64,
    ) -> Result<crate::DatagramReceive, crate::DatagramReject> {
        if !session.matches_connection(&self.binding_capability) {
            return Err(crate::DatagramReject::ConnectionMismatch);
        }
        let frame = self.read_inbound_datagram().await?;
        session.receive_udp_datagram(frame, monotonic_milliseconds)
    }

    async fn read_inbound_datagram(&self) -> Result<crate::DatagramFrame, crate::DatagramReject> {
        let wire = self
            .connection
            .read_datagram()
            .await
            .map_err(|_| crate::DatagramReject::TransportFailed)?;
        decode_inbound_datagram(&wire)
    }

    pub fn pop_udp_datagram(
        &self,
        session: &mut ControlSession,
        channel_id: [u8; 16],
    ) -> Result<Option<Vec<u8>>, crate::DatagramReject> {
        if !session.matches_connection(&self.binding_capability) {
            return Err(crate::DatagramReject::ConnectionMismatch);
        }
        session.pop_udp_datagram(channel_id)
    }

    pub fn preflight_same_edge_resume(
        &self,
        manager: &mut crate::SameEdgeResumeManager,
        handle: &crate::ResumeHandle,
        session: &mut ControlSession,
    ) -> Result<crate::ResumePreflight, crate::ResumeReject> {
        self.require_live_resume_connection(session, None)?;
        manager.preflight_same_edge(handle, session)
    }

    pub fn accept_route_open_for_resume(
        &self,
        manager: &mut crate::SameEdgeResumeManager,
        preflight: &crate::ResumePreflight,
        session: &mut ControlSession,
        envelope: &CoreV02Envelope,
    ) -> Result<crate::ActiveChannel, crate::ResumeAdmissionReject> {
        self.require_live_resume_connection(session, None)
            .map_err(crate::ResumeAdmissionReject::Resume)?;
        manager
            .prepare_resume_admission(preflight, session)
            .map_err(crate::ResumeAdmissionReject::Resume)?;
        let channel = session
            .accept_route_open(envelope)
            .map_err(crate::ResumeAdmissionReject::Session)?;
        manager.commit_resume_admission(preflight, channel.channel_id);
        Ok(channel)
    }

    pub fn consume_same_edge_resume(
        &self,
        manager: &mut crate::SameEdgeResumeManager,
        preflight: &crate::ResumePreflight,
        session: &mut ControlSession,
        new_channel_id: [u8; 16],
    ) -> Result<crate::ResumeCorrelation, crate::ResumeReject> {
        let owns_admission = manager.owns_resume_admission(preflight, new_channel_id);
        let result = self
            .require_live_resume_connection(session, Some(new_channel_id))
            .and_then(|_| manager.consume(preflight, session, new_channel_id));
        if result.is_err() && owns_admission {
            manager.retire_failed_admission(preflight);
            session.rollback_resume_admission(new_channel_id)?;
        }
        result
    }

    fn require_live_resume_connection(
        &self,
        session: &mut ControlSession,
        channel_id: Option<[u8; 16]>,
    ) -> Result<(), crate::ResumeReject> {
        if !session.matches_connection(&self.binding_capability) {
            session.audit_resume_session_reject(
                channel_id,
                crate::AuditReason::FreshAuthorizationRequired,
            )?;
            return Err(crate::ResumeReject::FreshAuthorizationRequired);
        }
        if self.connection.close_reason().is_some() {
            session.audit_resume_session_reject(channel_id, crate::AuditReason::InvalidState)?;
            return Err(crate::ResumeReject::Ineligible);
        }
        Ok(())
    }

    /// Close this connection without closing unrelated listener connections.
    ///
    /// Outbound connections own their endpoint and wait for its bounded drain.
    /// Accepted connections return after initiating local close; their listener
    /// retains the endpoint while Quinn drains asynchronously. Use
    /// `TransportListener::close` for bounded, endpoint-wide shutdown and drain.
    /// Local close alone does not guarantee delivery to the peer application.
    pub async fn close(self) -> Result<(), TransportError> {
        self.connection.close(VarInt::from_u32(0), b"");
        match self.endpoint_ownership {
            EndpointOwnership::Owned => timeout(self.close_timeout, self.endpoint.wait_idle())
                .await
                .map_err(|_| TransportError::CloseTimeout),
            EndpointOwnership::SharedListener => Ok(()),
        }
    }

    /// Claim the connection's sole control stream and open it.
    ///
    /// # Cancellation
    /// The first poll permanently claims the control stream, even if the future
    /// is subsequently cancelled or fails. Later open or accept calls fail closed.
    /// Retain the original future to pause the operation; close the connection
    /// when abandoning control-stream establishment. Dropping an unpolled future
    /// does not claim the stream.
    pub async fn open_control_stream(&self) -> Result<ControlStream, TransportError> {
        self.claim_control_stream()?;
        let (send, receive) = self
            .connection
            .open_bi()
            .await
            .map_err(|_| TransportError::ControlStreamFailed)?;
        Ok(ControlStream {
            send,
            receive,
            receive_operation: None,
            receive_prefix: Vec::new(),
            receive_body: Vec::new(),
            receive_body_read: 0,
        })
    }

    /// Claim the connection's sole control stream and accept it.
    ///
    /// # Cancellation
    /// The first poll permanently claims the control stream, even if the future
    /// is subsequently cancelled or fails. Later open or accept calls fail closed.
    /// Retain the original future to pause the operation; close the connection
    /// when abandoning control-stream establishment. Dropping an unpolled future
    /// does not claim the stream.
    pub async fn accept_control_stream(&self) -> Result<ControlStream, TransportError> {
        self.claim_control_stream()?;
        let (send, receive) = self
            .connection
            .accept_bi()
            .await
            .map_err(|_| TransportError::ControlStreamFailed)?;
        Ok(ControlStream {
            send,
            receive,
            receive_operation: None,
            receive_prefix: Vec::new(),
            receive_body: Vec::new(),
            receive_body_read: 0,
        })
    }

    fn claim_control_stream(&self) -> Result<(), TransportError> {
        self.control_stream_claimed
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| ())
            .map_err(|_| TransportError::ControlStreamFailed)
    }

    async fn open_application_stream(&self) -> Result<ApplicationStream, TransportError> {
        let (send, receive) = self
            .connection
            .open_bi()
            .await
            .map_err(|_| TransportError::ApplicationStreamFailed)?;
        Ok(application_stream(send, receive))
    }

    /// Opens a credited stream and waits for the peer's same-stream acceptance.
    ///
    /// Apply a caller-owned deadline to the entire operation. Before Quinn grants
    /// a stream, this waits for transport credit without a tracked stream to
    /// receive channel-revocation notifications. Channel authority is checked
    /// again when allocating the credit after that wait.
    ///
    /// Dropping the future releases any ordinary live admission it allocated;
    /// consumed credit and replay history remain consumed. A new attempt uses a
    /// new stream, not a restart of the abandoned admission.
    pub async fn open_credited_session_stream(
        &self,
        session: &SharedControlSession,
        channel_id: [u8; 16],
    ) -> Result<ApplicationStream, TransportError> {
        if !session.inspect(|session| session.matches_connection(&self.binding_capability)) {
            return Err(TransportError::ApplicationStreamRejected);
        }
        let (send, receive) = self
            .connection
            .open_bi()
            .await
            .map_err(|_| TransportError::ApplicationStreamFailed)?;
        let stream = application_stream(send, receive);
        let stream_id = stream.id();
        let preface = match session.update(|session| {
            let preface = session.allocate_credited_stream(channel_id, stream_id)?;
            self.tracked_streams.track(channel_id, &stream);
            Ok::<_, SessionReject>(preface)
        }) {
            Ok(preface) => preface,
            Err(_) => {
                stream.shared.force_reset();
                return Err(TransportError::ApplicationStreamRejected);
            }
        };
        let mut cleanup = CreditedAdmissionCleanup::new(session.clone(), channel_id, stream_id);
        let wire = match encode_stream_credit_preface(&preface) {
            Ok(wire) => wire,
            Err(_) => {
                stream.shared.force_reset();
                return Err(TransportError::ApplicationStreamRejected);
            }
        };
        let response = match stream.exchange_credited_preface(&wire).await {
            Ok(response) => response,
            Err(error) => {
                stream.shared.force_reset();
                return Err(error);
            }
        };
        if response != STREAM_CREDIT_ACCEPT
            || session
                .inspect(|session| session.application_stream_permit(channel_id, stream_id))
                .is_err()
        {
            stream.shared.force_reset();
            return Err(TransportError::ApplicationStreamRejected);
        }
        cleanup.disarm();
        Ok(stream)
    }

    /// Accepts and validates a credited stream before returning it to the caller.
    ///
    /// Apply a caller-owned deadline to the entire operation. Waiting for an
    /// incoming stream or its complete preface precedes stream tracking, so
    /// channel revocation alone does not wake those waits. Once the peer makes
    /// progress, admission rechecks channel authority and fails closed.
    /// Dropping the future abandons this attempt and releases any ordinary live
    /// admission it allocated; consumed credit and replay history are retained.
    pub async fn accept_credited_session_stream(
        &self,
        session: &SharedControlSession,
        channel_id: [u8; 16],
    ) -> Result<ApplicationStream, TransportError> {
        self.accept_credited_session_stream_guarded(session, channel_id, || Ok(()))
            .await
    }

    /// Additional destination authority checked after receiving the complete preface.
    /// The guard is acquired under the session lock and retained through credit and
    /// stream commit. It must not await or reenter this session; drop precedes I/O.
    /// Existing Core authorization is mandatory and cannot be replaced by the guard.
    pub async fn accept_credited_session_stream_guarded<G>(
        &self,
        session: &SharedControlSession,
        channel_id: [u8; 16],
        acquire: impl FnOnce() -> Result<G, SessionReject>,
    ) -> Result<ApplicationStream, TransportError> {
        let (mut send, mut receive) = self
            .connection
            .accept_bi()
            .await
            .map_err(|_| TransportError::ApplicationStreamFailed)?;
        let stream_id = VarInt::from(send.id()).into_inner();
        if !session.inspect(|session| session.matches_connection(&self.binding_capability)) {
            reject_credited_stream(&mut send, &mut receive).await;
            return Err(TransportError::ApplicationStreamRejected);
        }
        let context = match session
            .inspect(|session| session.credited_stream_context(channel_id, stream_id))
        {
            Ok(context) => context,
            Err(_) => {
                reject_credited_stream(&mut send, &mut receive).await;
                return Err(TransportError::ApplicationStreamRejected);
            }
        };
        let preface = match read_credited_stream_preface(&mut receive, context).await {
            Ok(preface) => preface,
            Err(_) => {
                reject_credited_stream(&mut send, &mut receive).await;
                return Err(TransportError::ApplicationStreamRejected);
            }
        };
        let stream = application_stream(send, receive);
        if session
            .update(|session| {
                let _authority_guard = acquire()?;
                session.authorize_credited_stream(preface, stream_id)?;
                self.tracked_streams.track(channel_id, &stream);
                Ok::<_, SessionReject>(())
            })
            .is_err()
        {
            stream.write_credited_reject().await;
            return Err(TransportError::ApplicationStreamRejected);
        }
        let mut cleanup = CreditedAdmissionCleanup::new(session.clone(), channel_id, stream_id);
        if let Err(error) = stream.write_credited_accept().await {
            stream.shared.force_reset();
            return Err(error);
        }
        cleanup.disarm();
        Ok(stream)
    }

    pub async fn open_session_stream(
        &self,
        permit: &ApplicationStreamPermit,
    ) -> Result<ApplicationStream, TransportError> {
        if !self.binding_capability.matches(&permit.binding_capability) {
            return Err(TransportError::ApplicationStreamRejected);
        }
        #[cfg(feature = "benchmark-harness")]
        let profile_open = std::time::Instant::now();
        let opened = self.open_application_stream().await;
        #[cfg(feature = "benchmark-harness")]
        crate::lifecycle_profile::global().record_ns(
            crate::lifecycle_profile::LifecyclePhase::QuinnOpenBi,
            profile_open.elapsed().as_nanos() as u64,
            opened.is_ok(),
        );
        let stream = opened?;
        #[cfg(feature = "benchmark-harness")]
        let profile_setup = std::time::Instant::now();
        if stream.id != permit.stream_id {
            let _ = stream.reject().await;
            return Err(TransportError::ApplicationStreamRejected);
        }
        self.tracked_streams.track(permit.channel_id, &stream);
        #[cfg(feature = "benchmark-harness")]
        crate::lifecycle_profile::global().record_ns(
            crate::lifecycle_profile::LifecyclePhase::SourceApplicationSetup,
            profile_setup.elapsed().as_nanos() as u64,
            true,
        );
        Ok(stream)
    }

    pub async fn accept_session_stream(
        &self,
        session: &mut ControlSession,
        channel_id: [u8; 16],
    ) -> Result<ApplicationStream, TransportError> {
        #[cfg(feature = "benchmark-harness")]
        let profile_accept = std::time::Instant::now();
        let accepted = self.connection.accept_bi().await;
        #[cfg(feature = "benchmark-harness")]
        crate::lifecycle_profile::global().record_ns(
            crate::lifecycle_profile::LifecyclePhase::QuinnAcceptBi,
            profile_accept.elapsed().as_nanos() as u64,
            accepted.is_ok(),
        );
        let (send, receive) = accepted.map_err(|_| TransportError::ApplicationStreamFailed)?;
        let stream = application_stream(send, receive);
        if session
            .authorize_application_stream(channel_id, stream.id())
            .is_err()
        {
            let _ = stream.reject().await;
            return Err(TransportError::ApplicationStreamRejected);
        }
        self.tracked_streams.track(channel_id, &stream);
        Ok(stream)
    }

    pub async fn reject_next_application_stream(&self) -> Result<u64, TransportError> {
        let (send, receive) = self
            .connection
            .accept_bi()
            .await
            .map_err(|_| TransportError::ApplicationStreamFailed)?;
        let stream = application_stream(send, receive);
        let id = stream.id();
        stream.reject().await?;
        Ok(id)
    }

    pub async fn enforce_channel_drain(
        &self,
        session: &mut ControlSession,
        channel_id: [u8; 16],
        monotonic_now: u64,
    ) -> Result<crate::DrainEnforcement, SessionReject> {
        if !session.matches_connection(&self.binding_capability) {
            return Err(SessionReject::ConnectionMismatch);
        }
        let result = session.enforce_channel_drain(channel_id, monotonic_now)?;
        if matches!(result, crate::DrainEnforcement::Enforced { .. }) {
            self.tracked_streams.reset_channel(&channel_id);
        }
        Ok(result)
    }

    pub fn accept_route_revoke(
        &self,
        session: &mut ControlSession,
        channel_id: [u8; 16],
        envelope: &CoreV02Envelope,
    ) -> Result<(), SessionReject> {
        if !session.matches_connection(&self.binding_capability) {
            return Err(SessionReject::ConnectionMismatch);
        }
        session.accept_route_revoke(channel_id, envelope)?;
        self.tracked_streams.reset_channel(&channel_id);
        Ok(())
    }

    pub fn accept_route_close(
        &self,
        session: &mut ControlSession,
        channel_id: [u8; 16],
        envelope: &CoreV02Envelope,
    ) -> Result<(), SessionReject> {
        if !session.matches_connection(&self.binding_capability) {
            return Err(SessionReject::ConnectionMismatch);
        }
        session.accept_route_close(channel_id, envelope)?;
        self.tracked_streams.reset_channel(&channel_id);
        Ok(())
    }

    pub async fn enforce_session_drain(
        &self,
        session: &mut ControlSession,
        monotonic_now: u64,
    ) -> Result<crate::SessionDrainEnforcement, SessionReject> {
        if !session.matches_connection(&self.binding_capability) {
            return Err(SessionReject::ConnectionMismatch);
        }
        let mut audit_integrity = crate::AuditIntegrity::Recorded;
        for channel_id in session.due_draining_channels(monotonic_now) {
            let channel_result = session.enforce_channel_drain(channel_id, monotonic_now)?;
            if matches!(channel_result, crate::DrainEnforcement::Enforced { .. }) {
                self.tracked_streams.reset_channel(&channel_id);
            }
            if matches!(
                channel_result,
                crate::DrainEnforcement::Enforced {
                    audit_integrity: crate::AuditIntegrity::Failed,
                }
            ) {
                audit_integrity = crate::AuditIntegrity::Failed;
            }
        }
        match session.enforce_session_drain(monotonic_now)? {
            crate::DrainEnforcement::Pending => {
                Ok(crate::SessionDrainEnforcement::Pending { audit_integrity })
            }
            crate::DrainEnforcement::Enforced {
                audit_integrity: session_audit_integrity,
            } => {
                if session_audit_integrity == crate::AuditIntegrity::Failed {
                    audit_integrity = crate::AuditIntegrity::Failed;
                }
                self.tracked_streams.reset_all();
                self.connection
                    .close(VarInt::from_u32(1), b"session drain deadline");
                Ok(crate::SessionDrainEnforcement::Enforced { audit_integrity })
            }
        }
    }
}

fn decode_inbound_datagram(wire: &[u8]) -> Result<crate::DatagramFrame, crate::DatagramReject> {
    crate::decode_datagram_frame(wire, MAX_LOCAL_ENCODED_DATAGRAM_BYTES)
}

fn authenticate_connection(
    connection: Connection,
    endpoint: Endpoint,
    policy: &PeerPolicy,
    endpoint_ownership: EndpointOwnership,
) -> Result<AuthenticatedConnection, TransportError> {
    let handshake = connection
        .handshake_data()
        .ok_or(TransportError::HandshakeFailed)?
        .downcast::<HandshakeData>()
        .map_err(|_| TransportError::HandshakeFailed)?;
    let negotiated_alpn = handshake.protocol.ok_or(TransportError::AlpnMismatch)?;
    if negotiated_alpn.as_slice() != ALPN {
        connection.close(VarInt::from_u32(0), b"");
        return Err(TransportError::AlpnMismatch);
    }

    let identity = connection
        .peer_identity()
        .ok_or(TransportError::PeerIdentityUnavailable)?
        .downcast::<Vec<CertificateDer<'static>>>()
        .map_err(|_| TransportError::PeerIdentityUnavailable)?;
    let leaf = identity
        .first()
        .ok_or(TransportError::PeerIdentityUnavailable)?;
    let (_, certificate) = X509Certificate::from_der(leaf.as_ref())
        .map_err(|_| TransportError::PeerIdentityUnavailable)?;
    let san = certificate
        .subject_alternative_name()
        .map_err(|_| TransportError::PeerIdentityUnavailable)?
        .ok_or(TransportError::PeerIdentityUnavailable)?;
    let dns_names = san
        .value
        .general_names
        .iter()
        .filter_map(|name| match name {
            GeneralName::DNSName(name) => Some(*name),
            _ => None,
        })
        .collect::<Vec<_>>();

    if dns_names.as_slice() != [policy.expected_peer().as_str()] {
        connection.close(VarInt::from_u32(0), b"");
        return Err(TransportError::PeerIdentityMismatch);
    }

    crate::diagnostics::global().created(crate::diagnostics::DiagnosticOwner::QuicConnection);
    Ok(AuthenticatedConnection {
        endpoint,
        endpoint_ownership,
        connection,
        authenticated_peer: policy.expected_peer().clone(),
        authenticated_peer_role: policy.expected_peer_role(),
        binding_capability: ConnectionBindingCapability::new(),
        local_role: policy.local_role(),
        negotiated_alpn,
        close_timeout: policy.handshake_timeout(),
        control_stream_claimed: AtomicBool::new(false),
        tracked_streams: Arc::new(TrackedApplicationStreams::new()),
    })
}

impl Drop for AuthenticatedConnection {
    fn drop(&mut self) {
        crate::diagnostics::global().completed(crate::diagnostics::DiagnosticOwner::QuicConnection);
    }
}

#[cfg(all(test, feature = "benchmark-harness"))]
mod benchmark_close_reason_tests {
    use super::*;

    #[test]
    fn benchmark_close_reason_distinguishes_timeout_without_peer_text() {
        assert_eq!(benchmark_close_reason_category(None), "not_closed");
        assert_eq!(
            benchmark_close_reason_category(Some(&quinn::ConnectionError::TimedOut)),
            "timed_out"
        );
        assert_eq!(
            benchmark_close_reason_category(Some(&quinn::ConnectionError::LocallyClosed)),
            "locally_closed"
        );
        assert_eq!(
            benchmark_close_reason_category(Some(&quinn::ConnectionError::Reset)),
            "reset"
        );
    }
}

#[cfg(test)]
mod stream_credit_adapter_tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    use super::{
        STREAM_CREDIT_REFILL_GRANT, STREAM_CREDIT_REFILL_REQUEST,
        decode_stream_credit_refill_control, encode_stream_credit_refill_control,
        read_bounded_stream_credit_wire,
    };
    use crate::{
        StreamCreditContext, StreamCreditRefill, StreamCreditReject, decode_stream_credit_preface,
    };

    #[test]
    fn refill_control_vectors_pin_exact_bounded_request_and_grant_bytes() {
        let refill = StreamCreditRefill {
            channel_id: (0x40..0x50).collect::<Vec<_>>().try_into().unwrap(),
            epoch: 2,
        };
        let request = [
            0x4e, 0x53, 0x43, 0x52, 0x01, 0x01, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
            0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x02,
        ];
        let mut grant = request;
        grant[5] = 0x02;
        assert_eq!(
            encode_stream_credit_refill_control(STREAM_CREDIT_REFILL_REQUEST, refill).unwrap(),
            request
        );
        assert_eq!(
            encode_stream_credit_refill_control(STREAM_CREDIT_REFILL_GRANT, refill).unwrap(),
            grant
        );
        assert_eq!(
            decode_stream_credit_refill_control(&request, STREAM_CREDIT_REFILL_REQUEST).unwrap(),
            refill
        );
        assert_eq!(
            decode_stream_credit_refill_control(&grant, STREAM_CREDIT_REFILL_GRANT).unwrap(),
            refill
        );
        for malformed in [&request[..29], &[0_u8; 30], &grant] {
            assert_eq!(
                decode_stream_credit_refill_control(malformed, STREAM_CREDIT_REFILL_REQUEST),
                Err(crate::TransportError::ControlFrameInvalid)
            );
        }
    }

    async fn read_wire(
        wire: &[u8],
    ) -> Result<([u8; super::MAX_ENCODED_STREAM_CREDIT_PREFACE_BYTES], usize), crate::TransportError>
    {
        let (mut send, mut receive) = duplex(256);
        send.write_all(wire).await.unwrap();
        drop(send);
        read_bounded_stream_credit_wire(&mut receive).await
    }

    #[tokio::test]
    async fn bounded_reader_rejects_zero_oversized_and_truncated_prefices() {
        assert!(read_wire(&[0x00]).await.is_err());
        assert!(read_wire(&[0x40, 0x81]).await.is_err());
        assert!(read_wire(&[0x02, 0xbf]).await.is_err());
    }

    #[tokio::test]
    async fn bounded_reader_preserves_unsupported_profile_for_typed_decode_rejection() {
        let unsupported = [
            0x1d, 0xa6, 0x00, 0x02, 0x01, 0x50, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
            0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x02, 0x01, 0x03, 0x01, 0x04, 0x00,
            0x05, 0x04,
        ];
        let (wire, encoded_length) = read_wire(&unsupported).await.unwrap();
        assert_eq!(&wire[..encoded_length], &unsupported);
        assert_eq!(
            decode_stream_credit_preface(
                &wire[..encoded_length],
                StreamCreditContext {
                    session_id: [0x01; 16],
                    authenticated_session_id: [0x01; 16],
                    channel_id: (0x10..0x20).collect::<Vec<_>>().try_into().unwrap(),
                    channel_generation: 1,
                    quic_stream_id: 4,
                },
            ),
            Err(StreamCreditReject::ProfileUnsupported)
        );
    }

    #[tokio::test]
    async fn bounded_reader_stops_at_preface_when_payload_is_already_queued() {
        let valid_preface = [
            0x1d, 0xa6, 0x00, 0x01, 0x01, 0x50, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
            0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x02, 0x01, 0x03, 0x01, 0x04, 0x00,
            0x05, 0x04,
        ];
        let payload = b"payload-before-accept";
        let (mut send, mut receive) = duplex(256);
        send.write_all(&valid_preface).await.unwrap();
        send.write_all(payload).await.unwrap();

        let (wire, encoded_length) = read_bounded_stream_credit_wire(&mut receive).await.unwrap();
        assert_eq!(&wire[..encoded_length], &valid_preface);
        let mut still_quarantined = [0_u8; 21];
        receive.read_exact(&mut still_quarantined).await.unwrap();
        assert_eq!(&still_quarantined, payload);
    }
}

#[cfg(test)]
mod datagram_adapter_tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn live_exporter_supplies_canonical_context_for_rustls_to_hash_once() {
        let context = ServiceChannelContext {
            session_id: [0x01; 16],
            source_edge_id: "source.edge",
            destination_edge_id: "destination.edge",
            channel_id: [0x02; 16],
            route_id: [0x03; 16],
            route_grant_digest: [0x04; 32],
            service_id: "service.example",
            transport: "tcp",
            port: 443,
            policy_hash: [0x05; 32],
            client_nonce: [0x06; 32],
            edge_nonce: [0x07; 32],
        };
        let expected = crate::canonical_service_channel_context(&context).unwrap();

        assert_eq!(live_exporter_context(&context).unwrap(), expected);
    }

    #[test]
    fn live_channel_quota_rejects_bytes_beyond_eight_mib() {
        let quota = Arc::new(ChannelByteQuota::default());
        let first = quota.reserve(8 * 1_048_576).expect("eight MiB admitted");
        assert!(matches!(
            quota.reserve(1),
            Err(TransportError::ApplicationPayloadTooLarge)
        ));
        drop(first);
        assert!(quota.reserve(1).is_ok());
    }

    #[test]
    fn live_channel_quota_remains_held_until_explicit_payload_release() {
        let quota = Arc::new(ChannelByteQuota::default());
        let inbound = HeldChannelBytes::default();
        for _ in 0..8 {
            inbound.retain(quota.reserve(1_048_576).expect("one MiB admitted"));
        }
        assert!(matches!(
            quota.reserve(1),
            Err(TransportError::ApplicationPayloadTooLarge)
        ));
        inbound.release();

        let outbound = HeldChannelBytes::default();
        for _ in 0..8 {
            outbound.retain(quota.reserve(1_048_576).expect("one MiB admitted"));
        }
        assert!(matches!(
            quota.reserve(1),
            Err(TransportError::ApplicationPayloadTooLarge)
        ));
        outbound.release();
        assert!(quota.reserve(1_048_576).is_ok());
    }

    #[allow(dead_code)]
    mod support {
        include!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/support/mod.rs"));
    }

    #[test]
    fn inbound_decode_uses_the_exact_local_profile_maximum() {
        let wire = crate::encode_datagram_frame(
            [0xa1; 16],
            u64::MAX,
            &[0x5a; crate::MAX_DATAGRAM_PAYLOAD],
            usize::MAX,
        )
        .unwrap();
        assert_eq!(wire.len(), 1_235);
        assert_eq!(
            decode_inbound_datagram(&wire).unwrap().payload().len(),
            crate::MAX_DATAGRAM_PAYLOAD
        );

        let mut too_large = wire;
        too_large.push(0);
        assert_eq!(
            decode_inbound_datagram(&too_large),
            Err(crate::DatagramReject::PeerMaximum)
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn raw_rejects_malformed_and_replay_without_harming_siblings() {
        let pki = support::TestPki::generate_for("source.edge", "destination.edge");
        let source_policy = PeerPolicy::new(
            EdgeRole::Source,
            EdgeRole::Destination,
            EdgeIdentity::from_dns_name("destination.edge").unwrap(),
            Duration::from_secs(2),
            Duration::from_secs(10),
        )
        .unwrap();
        let destination_policy = PeerPolicy::new(
            EdgeRole::Destination,
            EdgeRole::Source,
            EdgeIdentity::from_dns_name("source.edge").unwrap(),
            Duration::from_secs(2),
            Duration::from_secs(10),
        )
        .unwrap();
        let source_config =
            crate::build_client_config(source_policy, pki.source_material()).unwrap();
        let destination_config =
            crate::build_server_config(destination_policy, pki.destination_material()).unwrap();
        let listener = TransportListener::bind(
            destination_config,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        )
        .unwrap();
        let address = listener.local_addr().unwrap();
        let (source, destination) =
            tokio::join!(connect(source_config, address), listener.accept_one());
        let source = source.unwrap();
        let destination = destination.unwrap();

        assert!(source.connection.max_datagram_size().is_some());
        assert!(destination.connection.max_datagram_size().is_some());

        let channel_a = [0xa1; 16];
        let channel_b = [0xb2; 16];
        let valid_a = crate::encode_datagram_frame(channel_a, 1, b"target", usize::MAX).unwrap();
        let mut malformed_a = valid_a.clone();
        malformed_a.splice(22..23, [0x18, 0x01]);
        source
            .connection
            .send_datagram(Bytes::from(malformed_a))
            .unwrap();
        assert_eq!(
            destination.read_inbound_datagram().await,
            Err(crate::DatagramReject::InvalidFrame)
        );

        let mut gate_a = crate::DatagramGate::new(channel_a);
        source
            .connection
            .send_datagram(Bytes::from(valid_a.clone()))
            .unwrap();
        let first_a = destination.read_inbound_datagram().await.unwrap();
        assert_eq!(
            gate_a.receive(first_a, 0, |_| Ok(())),
            Ok(crate::DatagramReceive::Queued)
        );
        source
            .connection
            .send_datagram(Bytes::from(valid_a))
            .unwrap();
        let replay_a = destination.read_inbound_datagram().await.unwrap();
        assert_eq!(
            gate_a.receive(replay_a, 0, |_| Ok(())),
            Err(crate::DatagramReject::Replay)
        );

        let mut gate_b = crate::DatagramGate::new(channel_b);
        let valid_b = crate::encode_datagram_frame(channel_b, 1, b"sibling", usize::MAX).unwrap();
        source
            .connection
            .send_datagram(Bytes::from(valid_b))
            .unwrap();
        let frame_b = destination.read_inbound_datagram().await.unwrap();
        assert_eq!(
            gate_b.receive(frame_b, 0, |_| Ok(())),
            Ok(crate::DatagramReceive::Queued)
        );
        assert_eq!(gate_b.pop(|_| Ok(())), Ok(Some(b"sibling".to_vec())));

        let mut held_streams = Vec::new();
        for _ in 0..64 {
            let (mut send, receive) =
                tokio::time::timeout(Duration::from_secs(1), source.connection.open_bi())
                    .await
                    .expect("transport admits 64 simultaneously open application streams")
                    .unwrap();
            // Quinn opens streams lazily on first use; materialize the stream
            // before waiting for the peer's accept_bi future.
            send.write_all(&[0]).await.unwrap();
            let accepted =
                tokio::time::timeout(Duration::from_secs(1), destination.connection.accept_bi())
                    .await
                    .expect("peer observes each held application stream")
                    .unwrap();
            held_streams.push(((send, receive), accepted));
        }
        drop(held_streams);

        let quota = Arc::new(ChannelByteQuota::default());
        let held = HeldChannelBytes::default();
        for _ in 0..8 {
            let (mut send, _) = source.connection.open_bi().await.unwrap();
            let sender = tokio::spawn(async move {
                send.write_all(&vec![0x5a; 1_048_576]).await.unwrap();
                send.finish().unwrap();
            });
            let (_, mut receive) = destination.connection.accept_bi().await.unwrap();
            let received = read_live_payload(
                &mut receive,
                Some(Arc::clone(&quota)),
                &Mutex::new(PayloadReceiveState::default()),
                &AtomicBool::new(false),
                PayloadReceiveOperation::Payload,
            )
            .await;
            sender.await.unwrap();
            let (payload, reservations) = received.expect("one MiB returned");
            assert_eq!(payload.len(), 1_048_576);
            held.retain_all(reservations);
        }

        let (mut rejected_send, _) = source.connection.open_bi().await.unwrap();
        let rejected_sender = tokio::spawn(async move {
            rejected_send
                .write_all(&vec![0x5a; 1_048_576])
                .await
                .unwrap();
            rejected_send.finish().unwrap();
        });
        let (_, mut rejected_receive) = destination.connection.accept_bi().await.unwrap();
        let rejected = read_live_payload(
            &mut rejected_receive,
            Some(Arc::clone(&quota)),
            &Mutex::new(PayloadReceiveState::default()),
            &AtomicBool::new(false),
            PayloadReceiveOperation::Payload,
        )
        .await;
        let _ = rejected_receive.stop(VarInt::from_u32(2));
        let _ = rejected_sender.await;
        assert!(matches!(
            rejected,
            Err(TransportError::ApplicationPayloadTooLarge)
        ));

        held.release();
        let (mut released_send, _) = source.connection.open_bi().await.unwrap();
        let released_sender = tokio::spawn(async move {
            released_send
                .write_all(&vec![0x5a; 1_048_576])
                .await
                .unwrap();
            released_send.finish().unwrap();
        });
        let (_, mut released_receive) = destination.connection.accept_bi().await.unwrap();
        let released = read_live_payload(
            &mut released_receive,
            Some(Arc::clone(&quota)),
            &Mutex::new(PayloadReceiveState::default()),
            &AtomicBool::new(false),
            PayloadReceiveOperation::Payload,
        )
        .await;
        released_sender.await.unwrap();
        assert_eq!(released.expect("quota released").0.len(), 1_048_576);

        let (mut source_send, mut source_receive) = source.connection.open_bi().await.unwrap();
        source_send.write_all(b"tcp-sibling").await.unwrap();
        source_send.finish().unwrap();
        let (mut destination_send, mut destination_receive) =
            destination.connection.accept_bi().await.unwrap();
        let received = destination_receive.read_to_end(64).await.unwrap();
        assert_eq!(received, b"tcp-sibling");
        destination_send.write_all(&received).await.unwrap();
        destination_send.finish().unwrap();
        assert_eq!(
            source_receive.read_to_end(64).await.unwrap(),
            b"tcp-sibling"
        );

        source.close().await.unwrap();
        destination.close().await.unwrap();
        listener.close().await.unwrap();
    }
}

#[cfg(test)]
#[path = "control_read_tests.rs"]
mod control_read_tests;

#[path = "owned_send.rs"]
mod owned_send;
pub use owned_send::OwnedSendOperation;
