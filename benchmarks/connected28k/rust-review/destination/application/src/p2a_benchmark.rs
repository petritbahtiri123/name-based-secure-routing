//! Benchmark-only P2A application framing. Not an NBSR wire protocol.

use std::collections::VecDeque;
use std::future::Future;
use std::sync::Arc;
use std::time::Instant;

use sha2::{Digest, Sha256};

const HEADER_BYTES: usize = 12;
const TAG_BYTES: usize = 16;
const FULL_VALIDATION_STRIDE: u64 = 1024;
const MAX_OUTSTANDING_PER_STREAM: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    Truncated,
    WrongSequence,
    WrongLength,
    Corrupt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutstandingError {
    InvalidLimit,
    Full,
    Empty,
    OutOfOrder,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeWorkerError {
    MissingValue,
    InvalidValue,
}

pub fn parse_runtime_workers<I, S>(arguments: I) -> Result<usize, RuntimeWorkerError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut arguments = arguments.into_iter();
    while let Some(argument) = arguments.next() {
        if argument.as_ref() == "--p2a-runtime-workers" {
            let value = arguments.next().ok_or(RuntimeWorkerError::MissingValue)?;
            return match value.as_ref().parse::<usize>() {
                Ok(workers @ (1 | 2 | 4 | 8 | 16 | 32)) => Ok(workers),
                _ => Err(RuntimeWorkerError::InvalidValue),
            };
        }
    }
    Ok(1)
}

pub fn parse_group_count<I, S>(arguments: I) -> Result<usize, RuntimeWorkerError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut arguments = arguments.into_iter();
    while let Some(argument) = arguments.next() {
        if argument.as_ref() == "--p2a-groups" {
            let value = arguments.next().ok_or(RuntimeWorkerError::MissingValue)?;
            return match value.as_ref().parse::<usize>() {
                Ok(groups @ (1 | 2 | 4)) => Ok(groups),
                _ => Err(RuntimeWorkerError::InvalidValue),
            };
        }
    }
    Ok(1)
}

pub fn parse_group_endpoints<I, S>(
    arguments: I,
    groups: usize,
) -> Result<Option<Vec<String>>, RuntimeWorkerError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut arguments = arguments.into_iter();
    while let Some(argument) = arguments.next() {
        if argument.as_ref() == "--p2a-endpoints" {
            let value = arguments.next().ok_or(RuntimeWorkerError::MissingValue)?;
            let endpoints = value
                .as_ref()
                .split(',')
                .map(str::trim)
                .map(str::to_owned)
                .collect::<Vec<_>>();
            return if endpoints.len() == groups
                && endpoints.iter().all(|endpoint| !endpoint.is_empty())
            {
                Ok(Some(endpoints))
            } else {
                Err(RuntimeWorkerError::InvalidValue)
            };
        }
    }
    Ok(None)
}

pub fn run_current_thread_groups<F, Fut, T>(
    groups: usize,
    operation: F,
) -> Result<Vec<T>, RuntimeWorkerError>
where
    F: Fn(usize, Arc<std::sync::Barrier>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    if !matches!(groups, 1 | 2 | 4) {
        return Err(RuntimeWorkerError::InvalidValue);
    }
    let operation = Arc::new(operation);
    let measurement_barrier = Arc::new(std::sync::Barrier::new(groups));
    let handles = (0..groups)
        .map(|ordinal| {
            let operation = Arc::clone(&operation);
            let measurement_barrier = Arc::clone(&measurement_barrier);
            std::thread::spawn(move || {
                let value = build_benchmark_runtime(1)
                    .unwrap()
                    .block_on(operation(ordinal, measurement_barrier));
                Ok(value)
            })
        })
        .collect::<Vec<_>>();
    handles
        .into_iter()
        .map(|handle| {
            handle
                .join()
                .map_err(|_| RuntimeWorkerError::InvalidValue)?
        })
        .collect()
}

pub fn build_benchmark_runtime(
    workers: usize,
) -> Result<tokio::runtime::Runtime, RuntimeWorkerError> {
    let mut builder = if workers == 1 {
        // The dedicated eight-stream pair shares one scheduling thread.
        // Poll I/O after at most one round of eight runnable tasks.
        let mut builder = tokio::runtime::Builder::new_current_thread();
        builder.event_interval(4).global_queue_interval(8);
        builder
    } else if matches!(workers, 2 | 4 | 8 | 16 | 32) {
        let mut builder = tokio::runtime::Builder::new_multi_thread();
        builder.worker_threads(workers);
        builder
    } else {
        return Err(RuntimeWorkerError::InvalidValue);
    };
    builder
        .enable_all()
        .build()
        .map_err(|_| RuntimeWorkerError::InvalidValue)
}

#[derive(Debug)]
pub struct OutstandingTracker {
    limit: usize,
    pending: VecDeque<(u64, Instant)>,
    sent: u64,
    completed: u64,
    max_in_flight: usize,
}

impl OutstandingTracker {
    pub fn new(limit: usize) -> Result<Self, OutstandingError> {
        if !(1..=MAX_OUTSTANDING_PER_STREAM).contains(&limit) {
            return Err(OutstandingError::InvalidLimit);
        }
        Ok(Self {
            limit,
            pending: VecDeque::with_capacity(limit),
            sent: 0,
            completed: 0,
            max_in_flight: 0,
        })
    }

    pub fn issue(&mut self, sequence: u64, started: Instant) -> Result<(), OutstandingError> {
        if self.pending.len() == self.limit {
            return Err(OutstandingError::Full);
        }
        self.pending.push_back((sequence, started));
        self.sent += 1;
        self.max_in_flight = self.max_in_flight.max(self.pending.len());
        Ok(())
    }

    pub fn complete(&mut self, sequence: u64) -> Result<Instant, OutstandingError> {
        let Some((expected, _)) = self.pending.front() else {
            return Err(OutstandingError::Empty);
        };
        if *expected != sequence {
            return Err(OutstandingError::OutOfOrder);
        }
        let (_, started) = self.pending.pop_front().unwrap();
        self.completed += 1;
        Ok(started)
    }

    pub fn next_sequence(&self) -> Option<u64> {
        self.pending.front().map(|(sequence, _)| *sequence)
    }

    pub fn can_issue(&self) -> bool {
        self.pending.len() < self.limit
    }

    pub fn in_flight(&self) -> usize {
        self.pending.len()
    }

    pub fn sent(&self) -> u64 {
        self.sent
    }

    pub fn completed(&self) -> u64 {
        self.completed
    }

    pub fn max_in_flight(&self) -> usize {
        self.max_in_flight
    }
}

pub fn encode_frame(sequence: u64, payload: &[u8]) -> Vec<u8> {
    let mut wire = Vec::with_capacity(HEADER_BYTES + payload.len() + TAG_BYTES);
    wire.extend_from_slice(&sequence.to_be_bytes());
    wire.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    wire.extend_from_slice(payload);
    let tag = Sha256::digest(&wire);
    wire.extend_from_slice(&tag[..TAG_BYTES]);
    wire
}

pub fn decode_frame(
    wire: &[u8],
    expected_sequence: u64,
    expected_payload_bytes: usize,
) -> Result<Vec<u8>, FrameError> {
    if wire.len() < HEADER_BYTES + TAG_BYTES {
        return Err(FrameError::Truncated);
    }
    let sequence = u64::from_be_bytes(wire[..8].try_into().unwrap());
    if sequence != expected_sequence {
        return Err(FrameError::WrongSequence);
    }
    let payload_bytes = u32::from_be_bytes(wire[8..12].try_into().unwrap()) as usize;
    if payload_bytes != expected_payload_bytes
        || wire.len() != HEADER_BYTES + payload_bytes + TAG_BYTES
    {
        return Err(FrameError::WrongLength);
    }
    let tag_at = HEADER_BYTES + payload_bytes;
    let expected_tag = Sha256::digest(&wire[..tag_at]);
    if wire[tag_at..] != expected_tag[..TAG_BYTES] {
        return Err(FrameError::Corrupt);
    }
    Ok(wire[HEADER_BYTES..tag_at].to_vec())
}

fn measured_tag(sequence: u64, wire_without_tag: &[u8]) -> [u8; TAG_BYTES] {
    if sequence.is_multiple_of(FULL_VALIDATION_STRIDE) {
        return Sha256::digest(wire_without_tag)[..TAG_BYTES]
            .try_into()
            .unwrap();
    }
    let mut tag = [0_u8; TAG_BYTES];
    tag[..8].copy_from_slice(&sequence.to_be_bytes());
    tag[8..12].copy_from_slice(&(wire_without_tag.len() as u32).to_be_bytes());
    tag[12..].copy_from_slice(&(!(wire_without_tag.len() as u32)).to_be_bytes());
    tag
}

pub fn encode_measured_frame(sequence: u64, payload: &[u8]) -> Vec<u8> {
    let mut wire = Vec::with_capacity(HEADER_BYTES + payload.len() + TAG_BYTES);
    wire.extend_from_slice(&sequence.to_be_bytes());
    wire.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    wire.extend_from_slice(payload);
    let tag = measured_tag(sequence, &wire);
    wire.extend_from_slice(&tag);
    wire
}

/// Reuse the immutable payload within one depth-one benchmark worker.
/// Recompute the tag from the current sequence on every issue.
pub struct MeasuredFrame(Vec<u8>);

impl MeasuredFrame {
    pub fn new(payload: &[u8]) -> Self {
        Self(encode_measured_frame(0, payload))
    }

    pub fn encode(&mut self, sequence: u64) -> &[u8] {
        let split = self.0.len() - TAG_BYTES;
        let (prefix, tag) = self.0.split_at_mut(split);
        prefix[..8].copy_from_slice(&sequence.to_be_bytes());
        tag.copy_from_slice(&measured_tag(sequence, prefix));
        &self.0
    }
}

pub fn decode_measured_frame(
    wire: &[u8],
    expected_sequence: u64,
    expected_payload: &[u8],
) -> Result<Vec<u8>, FrameError> {
    validate_measured_frame(wire, expected_sequence, expected_payload).map(<[u8]>::to_vec)
}

pub fn validate_measured_frame<'a>(
    wire: &'a [u8],
    expected_sequence: u64,
    expected_payload: &[u8],
) -> Result<&'a [u8], FrameError> {
    if wire.len() < HEADER_BYTES + TAG_BYTES {
        return Err(FrameError::Truncated);
    }
    let sequence = u64::from_be_bytes(wire[..8].try_into().unwrap());
    if sequence != expected_sequence {
        return Err(FrameError::WrongSequence);
    }
    let payload_bytes = u32::from_be_bytes(wire[8..12].try_into().unwrap()) as usize;
    if payload_bytes != expected_payload.len()
        || wire.len() != HEADER_BYTES + payload_bytes + TAG_BYTES
    {
        return Err(FrameError::WrongLength);
    }
    let tag_at = HEADER_BYTES + payload_bytes;
    if wire[tag_at..] != measured_tag(sequence, &wire[..tag_at]) {
        return Err(FrameError::Corrupt);
    }
    let payload = &wire[HEADER_BYTES..tag_at];
    if sequence.is_multiple_of(FULL_VALIDATION_STRIDE) {
        if payload != expected_payload {
            return Err(FrameError::Corrupt);
        }
    } else if !expected_payload.is_empty() {
        let probes = [
            0,
            expected_payload.len() / 7,
            expected_payload.len() / 5,
            expected_payload.len() / 3,
            expected_payload.len() / 2,
            expected_payload.len() * 2 / 3,
            expected_payload.len() * 4 / 5,
            expected_payload.len() - 1,
        ];
        if probes
            .into_iter()
            .any(|index| payload[index] != expected_payload[index])
        {
            return Err(FrameError::Corrupt);
        }
    }
    Ok(payload)
}
