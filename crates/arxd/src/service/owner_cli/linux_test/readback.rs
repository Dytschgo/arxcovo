//! Recovery-owner readback of the current release transaction (F-3 spec §3 "Recovery owner").
//!
//! The independent recovery owner signs a fresh request outside arxd with the stage-pinned
//! recovery key: a nonzero 32-byte challenge and a short expiry pair under its own domain. The
//! service answers only for its current transaction, from fixed bounded read-only queries, and
//! echoes the challenge so a stale or redirected reply cannot be mistaken for this one. The
//! request names no path, SQL or mutation.
#![forbid(unsafe_code)]

use super::{ClockReading, Error, LIMIT, NonzeroHex, Request, parse_object};
use ring::signature::{ED25519, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;

const DOMAIN: &[u8] = b"arxcovo/linux-test/recovery-readback/v1\0";
const VERSION: u8 = 1;
/// Longest accepted validity window of one readback request, on either clock.
pub const WINDOW_MS: u64 = 60_000;

/// One signed readback request. Its signature is checked against the live pinned key only.
pub struct ReadbackRequest {
    payload: Box<RawValue>,
    signature: NonzeroHex<64>,
    challenge: NonzeroHex<32>,
    expires: ClockReading,
}

impl ReadbackRequest {
    pub(super) fn new(payload: Box<RawValue>, signature: NonzeroHex<64>) -> Result<Self, Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct WirePayload {
            purpose: String,
            version: u8,
            challenge: NonzeroHex<32>,
            expires_utc_ms: u64,
            expires_monotonic_ms: u64,
        }

        let wire: WirePayload = parse_object(payload.get().as_bytes())?;
        if wire.purpose != "readback"
            || wire.version != VERSION
            || wire.expires_utc_ms == 0
            || wire.expires_monotonic_ms == 0
        {
            return Err(Error::Invalid);
        }
        Ok(Self {
            payload,
            signature,
            challenge: wire.challenge,
            expires: ClockReading {
                utc_ms: wire.expires_utc_ms,
                monotonic_ms: wire.expires_monotonic_ms,
            },
        })
    }

    /// Parse the readback envelope (`verb`, `payload`, `signature`) without trusting it.
    ///
    /// # Errors
    ///
    /// Refuses any other verb or an invalid, oversized or ambiguous envelope.
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        match Request::decode(bytes)? {
            Request::Readback { request } => Ok(request),
            _ => Err(Error::Invalid),
        }
    }

    pub(super) fn raw_payload(&self) -> &RawValue {
        &self.payload
    }

    pub(super) fn signature(&self) -> NonzeroHex<64> {
        self.signature
    }

    /// The challenge the reply must echo.
    #[must_use]
    pub fn challenge(&self) -> NonzeroHex<32> {
        self.challenge
    }

    /// Both expiries, for the caller's single-use challenge bookkeeping.
    #[must_use]
    pub fn expires(&self) -> ClockReading {
        self.expires
    }

    /// Bytes the recovery owner signs: the readback domain and the exact payload object.
    ///
    /// # Errors
    ///
    /// Refuses an oversized or incorrectly delimited payload.
    pub fn signing_bytes(payload: &[u8]) -> Result<Vec<u8>, Error> {
        if payload.len() > LIMIT || !payload.starts_with(b"{") || !payload.ends_with(b"}") {
            return Err(Error::Invalid);
        }
        Ok([DOMAIN, payload].concat())
    }

    /// Verify the exact payload against the pinned recovery key and require a fresh, short
    /// window on both clocks (expiry strictly after `now` and at most [`WINDOW_MS`] away).
    ///
    /// # Errors
    ///
    /// Refuses a wrong key or signature, an expired request or an over-long window.
    pub fn verify(&self, pinned_public_key: &[u8; 32], now: ClockReading) -> Result<(), Error> {
        let message = Self::signing_bytes(self.payload.get().as_bytes())?;
        UnparsedPublicKey::new(&ED25519, pinned_public_key)
            .verify(&message, self.signature.as_bytes())
            .map_err(|_| Error::Invalid)?;
        let fresh = |expires: u64, now: u64| expires > now && expires - now <= WINDOW_MS;
        if !fresh(self.expires.utc_ms, now.utc_ms)
            || !fresh(self.expires.monotonic_ms, now.monotonic_ms)
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
}

/// Durable stage of the current transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadbackPhase {
    /// No preparation was spent for the current transaction.
    None,
    /// The preparation is spent; no receipt pair is bound to it.
    Reserved,
    /// The receipt pair is bound; no activation intent exists.
    Qualified,
    Intent,
    Committed,
    Published,
    InversePending,
    InverseDrained,
    Restored,
    Unconfirmed,
}

/// The bounded reply: everything the recovery owner needs to sign over or reconcile.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Readback {
    pub challenge: NonzeroHex<32>,
    pub transaction_id: NonzeroHex<16>,
    pub phase: ReadbackPhase,
    pub candidate_digest: Option<NonzeroHex<32>>,
    pub service_invocation_id: Option<NonzeroHex<16>>,
    pub host_boot_id: Option<NonzeroHex<16>>,
    pub lh02_receipt_id: Option<NonzeroHex<16>>,
    pub lh03_receipt_id: Option<NonzeroHex<16>>,
    pub receipts_expire_utc_ms: Option<u64>,
    pub receipts_expire_monotonic_ms: Option<u64>,
    /// SHA-256 of the committed final activation's exact signed payload.
    pub activation_digest: Option<NonzeroHex<32>>,
}
