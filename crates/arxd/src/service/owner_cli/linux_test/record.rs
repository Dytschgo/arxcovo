//! Exact-byte signatures for the private final release and its inverse.
#![forbid(unsafe_code)]

use super::{Error, LIMIT, Request, lowercase_hex, parse_object, present};
use ring::signature::{ED25519, UnparsedPublicKey};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use serde_json::value::RawValue;
use std::str::FromStr;

const VERSION: u8 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    Activate,
    Revoke,
}

impl<'de> Deserialize<'de> for Purpose {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match String::deserialize(deserializer)?.as_str() {
            "activate" => Ok(Self::Activate),
            "revoke" => Ok(Self::Revoke),
            _ => Err(de::Error::custom("invalid signed purpose")),
        }
    }
}

impl Purpose {
    /// Construct the bytes to be signed with the transaction-pinned Ed25519 key.
    /// The payload is the exact UTF-8 JSON object, from its opening brace to
    /// its closing brace, including all internal whitespace.
    ///
    /// # Errors
    ///
    /// Refuses an empty, unbounded or incorrectly delimited payload.
    pub fn signing_bytes(self, payload: &[u8]) -> Result<Vec<u8>, Error> {
        if payload.len() > LIMIT || !payload.starts_with(b"{") || !payload.ends_with(b"}") {
            return Err(Error::Invalid);
        }
        let domain: &[u8] = match self {
            Self::Activate => b"arxcovo/linux-test/final-activation/v1\0",
            Self::Revoke => b"arxcovo/linux-test/inverse-revocation/v1\0",
        };
        let mut message = Vec::with_capacity(domain.len() + payload.len());
        message.extend_from_slice(domain);
        message.extend_from_slice(payload);
        Ok(message)
    }
}

/// A fixed byte string encoded as exact-width lowercase hexadecimal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NonzeroHex<const N: usize>([u8; N]);

impl<const N: usize> NonzeroHex<N> {
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; N] {
        &self.0
    }

    /// The bytes as a field, or `None` for the all-zero value.
    #[must_use]
    pub fn from_bytes(bytes: [u8; N]) -> Option<Self> {
        bytes.iter().any(|byte| *byte != 0).then_some(Self(bytes))
    }
}

impl<const N: usize> FromStr for NonzeroHex<N> {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.len() != N.saturating_mul(2) || !lowercase_hex(value.as_bytes()) {
            return Err(Error::Invalid);
        }
        let mut bytes = [0; N];
        hex::decode_to_slice(value, &mut bytes).map_err(|_| Error::Invalid)?;
        if bytes.iter().all(|byte| *byte == 0) {
            return Err(Error::Invalid);
        }
        Ok(Self(bytes))
    }
}

impl<const N: usize> Serialize for NonzeroHex<N> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex::encode(self.0))
    }
}

impl<'de, const N: usize> Deserialize<'de> for NonzeroHex<N> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = std::borrow::Cow::<str>::deserialize(deserializer)?;
        text.parse()
            .map_err(|_| de::Error::custom("invalid fixed hex field"))
    }
}

/// UTC is Unix epoch milliseconds. Both clocks come from the live supervisor. Monotonic milliseconds
/// are measured against Linux `CLOCK_MONOTONIC` for the pinned host boot.
#[derive(Clone, Copy)]
pub struct ClockReading {
    pub utc_ms: u64,
    pub monotonic_ms: u64,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bindings {
    pub transaction_id: NonzeroHex<16>,
    pub deployment_id: NonzeroHex<16>,
    pub candidate_digest: NonzeroHex<32>,
    pub policy_clearance_digest: NonzeroHex<32>,
    pub running_elf_digest: NonzeroHex<32>,
    pub host_boot_id: NonzeroHex<16>,
    pub service_invocation_id: NonzeroHex<16>,
    pub principal: String,
    pub uid: u32,
    pub gid: u32,
    pub lh02_receipt_id: NonzeroHex<16>,
    pub lh03_receipt_id: NonzeroHex<16>,
    pub expires_utc_ms: u64,
    pub expires_monotonic_ms: u64,
    pub release_nonce: NonzeroHex<32>,
}

impl Bindings {
    fn validate_identity(&self) -> Result<(), Error> {
        if !crate::service::config::valid_principal(&self.principal)
            || matches!(self.uid, 0 | u32::MAX)
            || matches!(self.gid, 0 | u32::MAX)
            || self.expires_utc_ms == 0
            || self.expires_monotonic_ms == 0
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
}

fn decode_payload(payload: &[u8]) -> Result<ReleaseRecord, Error> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct WirePayload {
        purpose: Purpose,
        version: u8,
        #[serde(deserialize_with = "binding_object")]
        bindings: Bindings,
        #[serde(default, deserialize_with = "present")]
        activation_digest: Option<NonzeroHex<32>>,
    }

    let wire: WirePayload = parse_object(payload)?;
    if wire.version != VERSION {
        return Err(Error::Invalid);
    }
    wire.bindings.validate_identity()?;
    match (wire.purpose, wire.activation_digest) {
        (Purpose::Activate, None) => Ok(ReleaseRecord::Activate {
            version: wire.version,
            bindings: wire.bindings,
        }),
        (Purpose::Revoke, Some(activation_digest)) => Ok(ReleaseRecord::Revoke {
            version: wire.version,
            bindings: wire.bindings,
            activation_digest,
        }),
        _ => Err(Error::Invalid),
    }
}

fn binding_object<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Bindings, D::Error> {
    let raw = Box::<RawValue>::deserialize(deserializer)?;
    parse_object(raw.get().as_bytes()).map_err(|_| de::Error::custom("invalid release binding"))
}

#[derive(Serialize)]
#[serde(tag = "purpose", rename_all = "lowercase")]
pub enum ReleaseRecord {
    Activate {
        version: u8,
        bindings: Bindings,
    },
    Revoke {
        version: u8,
        bindings: Bindings,
        /// SHA-256 of the accepted final activation's exact signed payload.
        activation_digest: NonzeroHex<32>,
    },
}

/// Retains the exact payload bytes and its parsed fields. A signed record
/// uses the same object on stdin and on the wire: verb, payload, signature.
/// The signature is 128 lowercase hexadecimal digits.
pub struct SignedRecord {
    payload: Box<RawValue>,
    signature: NonzeroHex<64>,
    record: ReleaseRecord,
}

impl SignedRecord {
    pub(super) fn new(payload: Box<RawValue>, signature: NonzeroHex<64>) -> Result<Self, Error> {
        let record = decode_payload(payload.get().as_bytes())?;
        Ok(Self {
            payload,
            signature,
            record,
        })
    }

    pub(super) fn purpose(&self) -> Purpose {
        match self.record {
            ReleaseRecord::Activate { .. } => Purpose::Activate,
            ReleaseRecord::Revoke { .. } => Purpose::Revoke,
        }
    }

    pub(super) fn raw_payload(&self) -> &RawValue {
        &self.payload
    }

    pub(super) fn signature(&self) -> NonzeroHex<64> {
        self.signature
    }

    /// Parse the envelope without treating its contents as trusted.
    ///
    /// # Errors
    ///
    /// Refuses an invalid, oversized or ambiguous envelope.
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        match Request::decode(bytes)? {
            Request::Activate { record } | Request::Revoke { record } => Ok(record),
            Request::Qualify | Request::Readback { .. } => Err(Error::Invalid),
        }
    }

    /// Verify the exact payload against the independently pinned public key.
    /// The supervisor must still match the returned fields against live
    /// evidence, enforce one-use state and recheck both clocks at delivery.
    ///
    /// # Errors
    ///
    /// Refuses an invalid signature, schema, purpose, version or expiry.
    pub fn verify(
        &self,
        purpose: Purpose,
        pinned_public_key: &[u8; 32],
        now: ClockReading,
    ) -> Result<&ReleaseRecord, Error> {
        if self.purpose() != purpose {
            return Err(Error::Invalid);
        }
        let payload = self.payload();
        let message = purpose.signing_bytes(payload)?;
        UnparsedPublicKey::new(&ED25519, pinned_public_key)
            .verify(&message, self.signature.as_bytes())
            .map_err(|_| Error::Invalid)?;

        let bindings = match &self.record {
            ReleaseRecord::Activate { bindings, .. } | ReleaseRecord::Revoke { bindings, .. } => {
                bindings
            }
        };
        if now.utc_ms >= bindings.expires_utc_ms
            || now.monotonic_ms >= bindings.expires_monotonic_ms
        {
            return Err(Error::Invalid);
        }
        Ok(&self.record)
    }

    /// Exact signed payload for the accepting journal's activation digest.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        self.payload.get().as_bytes()
    }
}
