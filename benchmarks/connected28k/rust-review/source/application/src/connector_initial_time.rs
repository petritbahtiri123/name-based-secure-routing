//! R1.5 signed bootstrap-time verifier under explicitly supplied development trust.
//! No commissioning, entropy source, NTS, registration permit or readiness API.
#![cfg(test)]

use crate::{
    clock::{Observation, TimeWindow},
    codec::{self, Result, Value as V},
    signature,
};

/// The caller must independently authenticate this role through M1.
/// These fields cannot be learned from the response being verified.
#[derive(Clone, PartialEq, Eq)]
pub struct SuppliedInitialTimeTrust {
    pub cid: [u8; 32],
    pub scope_digest: [u8; 32],
    pub kid: Vec<u8>,
    pub public_key: [u8; 32],
    pub not_before: u64,
    pub expires_at: u64,
    pub max_drift_ppb: u64,
}

pub struct InitialTimeAttempt {
    trust: SuppliedInitialTimeTrust,
    boot_nonce: [u8; 32],
    challenge: [u8; 32],
    sent_us: u64,
    last_us: u64,
    closed: bool,
}

/// A verified, retained measurement. Reads cannot reset its original timestamp,
/// change its drift policy, or recover from failed clock confidence.
pub struct VerifiedInitialTime {
    observation: Observation,
    trust: SuppliedInitialTimeTrust,
    last_us: u64,
    failed: bool,
}

impl VerifiedInitialTime {
    /// Preserve subsecond confidence when replacing a signed measurement.
    #[allow(dead_code)] // Used by the isolated native provider, not every standalone test target.
    pub(crate) fn lower_bound_us(
        &mut self,
        expected: &SuppliedInitialTimeTrust,
        now_us: u64,
    ) -> Result<u64> {
        self.interval_for(expected, now_us)?;
        self.observation
            .bounds(now_us, self.trust.max_drift_ppb)
            .map(|(lo, _)| lo)
    }

    #[allow(dead_code)] // Used by the composed authority target, not the standalone clock target.
    pub fn interval_for(
        &mut self,
        expected: &SuppliedInitialTimeTrust,
        now_us: u64,
    ) -> Result<TimeWindow> {
        if &self.trust != expected {
            self.failed = true;
            return Err("initial-time commissioned role mismatch");
        }
        self.interval(now_us)
    }

    pub fn interval(&mut self, now_us: u64) -> Result<TimeWindow> {
        if self.failed || now_us < self.last_us {
            self.failed = true;
            return Err("retained initial-time confidence lost");
        }
        self.last_us = now_us;
        let result = self
            .observation
            .interval(now_us, self.trust.max_drift_ppb)
            .and_then(|window| {
                if window.earliest < self.trust.not_before || window.latest >= self.trust.expires_at
                {
                    Err("retained initial-time role outside validity")
                } else {
                    Ok(window)
                }
            });
        if result.is_err() {
            self.failed = true;
        }
        result
    }
}

impl InitialTimeAttempt {
    /// Nonces are injected for deterministic tests; runtime needs fresh independent entropy.
    pub fn new(
        trust: SuppliedInitialTimeTrust,
        expected_cid: [u8; 32],
        expected_scope: [u8; 32],
        boot_nonce: [u8; 32],
        challenge: [u8; 32],
        sent_us: u64,
    ) -> Result<Self> {
        if trust.cid != expected_cid
            || trust.scope_digest != expected_scope
            || !(1..=64).contains(&trust.kid.len())
            || trust.not_before >= trust.expires_at
            || trust.expires_at > 253_402_300_799
            || !(1..1_000_000_000).contains(&trust.max_drift_ppb)
            || boot_nonce == challenge
        {
            return Err("invalid supplied initial-time trust or attempt");
        }
        Ok(Self {
            trust,
            boot_nonce,
            challenge,
            sent_us,
            last_us: sent_us,
            closed: false,
        })
    }

    pub fn accept(
        &mut self,
        wire: &[u8],
        payload: &[u8],
        received_us: u64,
        read_latency_us: u64,
    ) -> Result<TimeWindow> {
        self.accept_measurement(wire, payload, received_us, read_latency_us)?
            .interval(received_us)
    }

    pub fn accept_measurement(
        &mut self,
        wire: &[u8],
        payload: &[u8],
        received_us: u64,
        read_latency_us: u64,
    ) -> Result<VerifiedInitialTime> {
        if self.closed {
            return Err("initial-time attempt closed");
        }
        if received_us < self.last_us || received_us - self.sent_us > 1_000_000 {
            self.closed = true;
            return Err("initial-time deadline or monotonic rollback");
        }
        // Invalid responses cannot reset the deadline or hide a later clock rollback.
        self.last_us = received_us;
        let checked =
            signature::verify_exact(wire, payload, &self.trust.kid, &self.trust.public_key)?;
        let decoded = codec::decode_value(checked.payload())?;
        let fields = codec::map(&decoded)?;
        if fields.len() != 7
            || fields.keys().copied().ne(0..7)
            || codec::get(fields, 0)? != &V::Text("NBSR-Connector-Initial-Time-review1".into())
            || codec::uint(codec::get(fields, 1)?)? != 1
            || codec::bytes(codec::get(fields, 2)?, 32, false)? != self.trust.cid
            || codec::bytes(codec::get(fields, 3)?, 32, false)? != self.boot_nonce
            || codec::bytes(codec::get(fields, 4)?, 32, false)? != self.challenge
        {
            return Err("initial-time schema or attempt binding");
        }
        let earliest = codec::uint(codec::get(fields, 5)?)?;
        let latest = codec::uint(codec::get(fields, 6)?)?;
        if earliest > latest {
            return Err("inverted signed time interval");
        }
        let elapsed = received_us - self.sent_us;
        let extension = elapsed
            .checked_mul(1_000_000_000)
            .ok_or("initial-time arithmetic overflow")?
            .div_ceil(1_000_000_000 - self.trust.max_drift_ppb)
            .checked_add(read_latency_us)
            .ok_or("initial-time arithmetic overflow")?;
        let observation = Observation {
            earliest_us: earliest,
            latest_us: latest
                .checked_add(extension)
                .ok_or("initial-time arithmetic overflow")?,
            monotonic_us: received_us,
            read_latency_us: 0,
        };
        let time = observation.interval(received_us, self.trust.max_drift_ppb)?;
        if time.earliest < self.trust.not_before || time.latest >= self.trust.expires_at {
            return Err("initial-time role outside validity");
        }
        self.closed = true;
        Ok(VerifiedInitialTime {
            observation,
            trust: self.trust.clone(),
            last_us: received_us,
            failed: false,
        })
    }
}
