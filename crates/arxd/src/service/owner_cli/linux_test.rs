//! Private ARXQ client and shared Linux TEST control framing.
#![forbid(unsafe_code)]

mod readback;
mod record;
pub use readback::{Readback, ReadbackPhase, ReadbackRequest};
pub use record::{Bindings, ClockReading, NonzeroHex, Purpose, ReleaseRecord, SignedRecord};

use serde::{Deserialize, Deserializer, Serialize, de};
use serde_json::value::RawValue;
use std::{ffi::OsString, io::Read, time::Duration};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const LIMIT: usize = 16 * 1024;
pub const PREAMBLE_LEN: usize = 70;
pub const ACK: &[u8; 3] = b"OK\n";
/// Protected manifest cutoff for a tracked Linux TEST qualification job.
pub const QUALIFY_CUTOFF: Duration = Duration::from_secs(45);
/// Bounded drain and durable-settlement allowance for private control verbs.
pub const RECOVERY_ALLOWANCE: Duration = Duration::from_secs(15);
/// Maximum pre-reply wait for qualification (`QUALIFY_CUTOFF` + `RECOVERY_ALLOWANCE`).
pub const QUALIFY_COMPLETION_TIMEOUT: Duration = QUALIFY_CUTOFF.saturating_add(RECOVERY_ALLOWANCE);
const TIMEOUT: Duration = crate::local::AUTH_TIMEOUT;
const PREFIX: &[u8; 5] = b"ARXQ ";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Transport,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Verb {
    Qualify,
    Activate,
    Revoke,
    Readback,
}

impl<'de> Deserialize<'de> for Verb {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let token = String::deserialize(deserializer)?;
        Self::from_token(&token).ok_or_else(|| de::Error::custom("invalid control verb"))
    }
}

impl Verb {
    /// Protected upper bound on awaiting the first reply byte after request
    /// delivery. Qualification receives its manifest cutoff plus recovery
    /// allowance; activation and revocation receive the bounded recovery
    /// allowance.
    #[must_use]
    pub const fn completion_timeout(self) -> Duration {
        match self {
            Self::Qualify => QUALIFY_COMPLETION_TIMEOUT,
            Self::Activate | Self::Revoke | Self::Readback => RECOVERY_ALLOWANCE,
        }
    }

    fn parse(args: &[OsString]) -> Option<Self> {
        let [service, linux_test, verb] = args else {
            return None;
        };
        if service != "service" || linux_test != "linux-test" {
            return None;
        }
        Self::from_token(verb.to_str()?)
    }

    fn from_token(token: &str) -> Option<Self> {
        match token {
            "qualify" => Some(Self::Qualify),
            "activate" => Some(Self::Activate),
            "revoke" => Some(Self::Revoke),
            "readback" => Some(Self::Readback),
            _ => None,
        }
    }

    fn read_input(self, input: impl Read) -> Result<Vec<u8>, Error> {
        let limit = if self == Self::Qualify { 0 } else { LIMIT };
        let mut bytes = Vec::new();
        input
            .take((limit + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| Error::Invalid)?;
        if bytes.len() > limit {
            return Err(Error::Invalid);
        }
        Ok(bytes)
    }

    fn request(self, input: impl Read) -> Result<Request, Error> {
        let bytes = self.read_input(input)?;
        if self == Self::Qualify {
            return Ok(Request::Qualify);
        }
        let request = Request::decode(&bytes)?;
        if request.verb() != self {
            return Err(Error::Invalid);
        }
        Ok(request)
    }
}

pub enum Request {
    Qualify,
    Activate { record: SignedRecord },
    Revoke { record: SignedRecord },
    Readback { request: ReadbackRequest },
}

impl Request {
    #[must_use]
    pub fn verb(&self) -> Verb {
        match self {
            Self::Qualify => Verb::Qualify,
            Self::Activate { .. } => Verb::Activate,
            Self::Revoke { .. } => Verb::Revoke,
            Self::Readback { .. } => Verb::Readback,
        }
    }

    /// Read exactly one request, terminated by the sender's write half-close.
    ///
    /// # Errors
    ///
    /// Refuses an invalid frame or a stream that fails to finish within five seconds.
    pub async fn read(stream: &mut (impl AsyncRead + Unpin)) -> Result<Self, Error> {
        Self::decode(&read_frame(stream).await?)
    }

    #[cfg(all(test, windows))]
    pub(crate) async fn read_without_eof_for_windows_pipe(
        stream: &mut (impl AsyncRead + Unpin),
    ) -> Result<Self, Error> {
        let bytes = tokio::time::timeout(TIMEOUT, async {
            let length = stream.read_u32().await.map_err(|_| Error::Transport)? as usize;
            if !(1..=LIMIT).contains(&length) {
                return Err(Error::Invalid);
            }
            let mut bytes = vec![0; length];
            stream
                .read_exact(&mut bytes)
                .await
                .map_err(|_| Error::Transport)?;
            Ok(bytes)
        })
        .await
        .map_err(|_| Error::Transport)??;
        Self::decode(&bytes)
    }

    fn decode(bytes: &[u8]) -> Result<Self, Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct WireRequest {
            verb: Verb,
            #[serde(default, deserialize_with = "present")]
            payload: Option<Box<RawValue>>,
            #[serde(default, deserialize_with = "present")]
            signature: Option<NonzeroHex<64>>,
        }

        let request: WireRequest = parse_object(bytes)?;
        match (request.verb, request.payload, request.signature) {
            (Verb::Qualify, None, None) => Ok(Self::Qualify),
            (Verb::Activate | Verb::Revoke, Some(payload), Some(signature)) => {
                let record = SignedRecord::new(payload, signature)?;
                match (request.verb, record.purpose()) {
                    (Verb::Activate, Purpose::Activate) => Ok(Self::Activate { record }),
                    (Verb::Revoke, Purpose::Revoke) => Ok(Self::Revoke { record }),
                    _ => Err(Error::Invalid),
                }
            }
            (Verb::Readback, Some(payload), Some(signature)) => Ok(Self::Readback {
                request: ReadbackRequest::new(payload, signature)?,
            }),
            _ => Err(Error::Invalid),
        }
    }

    fn encode(&self) -> Result<Vec<u8>, Error> {
        #[derive(Serialize)]
        struct WireRequest<'a> {
            verb: Verb,
            #[serde(skip_serializing_if = "Option::is_none")]
            payload: Option<&'a RawValue>,
            #[serde(skip_serializing_if = "Option::is_none")]
            signature: Option<NonzeroHex<64>>,
        }

        let (payload, signature) = match self {
            Self::Qualify => (None, None),
            Self::Activate { record } | Self::Revoke { record } => {
                (Some(record.raw_payload()), Some(record.signature()))
            }
            Self::Readback { request } => (Some(request.raw_payload()), Some(request.signature())),
        };
        encode_frame(&WireRequest {
            verb: self.verb(),
            payload,
            signature,
        })
    }
}

fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    Qualified,
    Active,
    Revoked,
    Read,
    Refused,
    Unconfirmed,
}

/// Only the shipping check after a successful join can attest P3. No free-form fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum QualifyEvidence {
    OpenUnavailable {},
    OpenFailed {},
    JoinFailed {},
    JoinExpired {},
    PublicationGateRefused {
        provisional_to_p3_ms: u16,
        issuer_ready_to_p3_ms: u16,
        join_to_p3_ms: u16,
    },
}

impl QualifyEvidence {
    fn outcome(self) -> Outcome {
        match self {
            Self::OpenUnavailable {} => Outcome::Refused,
            _ => Outcome::Unconfirmed,
        }
    }

    fn valid(self) -> bool {
        match self {
            Self::PublicationGateRefused {
                provisional_to_p3_ms,
                issuer_ready_to_p3_ms,
                join_to_p3_ms,
            } => {
                join_to_p3_ms <= issuer_ready_to_p3_ms
                    && issuer_ready_to_p3_ms <= provisional_to_p3_ms
                    && provisional_to_p3_ms < 10_000
            }
            _ => true,
        }
    }

    pub(crate) async fn send(self, stream: &mut (impl AsyncWrite + Unpin)) -> Result<(), Error> {
        if !self.valid() {
            return Outcome::Unconfirmed.send(Verb::Qualify, stream).await;
        }
        let reply = Reply {
            outcome: self.outcome(),
            readback: None,
            evidence: Some(self),
        };
        write_frame(stream, &encode_frame(&reply)?).await
    }
}

impl std::fmt::Display for QualifyEvidence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OpenUnavailable {} => f.write_str("phase=open reason=open_unavailable"),
            Self::OpenFailed {} => f.write_str("phase=open reason=open_failed"),
            Self::JoinFailed {} => f.write_str("phase=join reason=join_failed"),
            Self::JoinExpired {} => f.write_str("phase=join reason=join_expired"),
            Self::PublicationGateRefused {
                provisional_to_p3_ms,
                issuer_ready_to_p3_ms,
                join_to_p3_ms,
            } => write!(
                f,
                "phase=p3_complete reason=publication_gate_refused provisional_to_p3_ms={provisional_to_p3_ms} issuer_ready_to_p3_ms={issuer_ready_to_p3_ms} join_to_p3_ms={join_to_p3_ms}"
            ),
        }
    }
}

impl<'de> Deserialize<'de> for Outcome {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match String::deserialize(deserializer)?.as_str() {
            "qualified" => Ok(Self::Qualified),
            "active" => Ok(Self::Active),
            "revoked" => Ok(Self::Revoked),
            "read" => Ok(Self::Read),
            "refused" => Ok(Self::Refused),
            "unconfirmed" => Ok(Self::Unconfirmed),
            _ => Err(de::Error::custom("invalid control outcome")),
        }
    }
}

impl Outcome {
    fn matches(self, verb: Verb) -> bool {
        matches!(
            (verb, self),
            (_, Self::Refused | Self::Unconfirmed)
                | (Verb::Qualify, Self::Qualified)
                | (Verb::Activate, Self::Active)
                | (Verb::Revoke, Self::Revoked)
                | (Verb::Readback, Self::Read)
        )
    }

    #[must_use]
    pub fn token(self) -> &'static str {
        match self {
            Self::Qualified => "qualified",
            Self::Active => "active",
            Self::Revoked => "revoked",
            Self::Read => "read",
            Self::Refused => "refused",
            Self::Unconfirmed => "unconfirmed",
        }
    }

    fn exit_code(self) -> i32 {
        match self {
            Self::Qualified | Self::Active | Self::Revoked | Self::Read => 0,
            Self::Refused => 6,
            Self::Unconfirmed => 8,
        }
    }

    /// Send one reply and shut down the write half of the stream.
    ///
    /// # Errors
    ///
    /// Refuses a mismatched outcome, `read` without its data, or a failed or timed-out write.
    pub async fn send(
        self,
        verb: Verb,
        stream: &mut (impl AsyncWrite + Unpin),
    ) -> Result<(), Error> {
        if !self.matches(verb) || self == Self::Read {
            return Err(Error::Invalid);
        }
        let reply = Reply::from(self);
        write_frame(stream, &encode_frame(&reply)?).await
    }

    /// Send one `read` reply carrying `readback` and shut down the write half.
    ///
    /// # Errors
    ///
    /// Refuses a failed or timed-out write.
    pub async fn send_readback(
        readback: Readback,
        stream: &mut (impl AsyncWrite + Unpin),
    ) -> Result<(), Error> {
        let reply = Reply {
            outcome: Self::Read,
            readback: Some(readback),
            evidence: None,
        };
        write_frame(stream, &encode_frame(&reply)?).await
    }

    async fn read(verb: Verb, stream: &mut (impl AsyncRead + Unpin)) -> Result<Reply, Error> {
        // Bound the pre-reply wait by the verb's protected completion cutoff
        // (manifest cutoff plus recovery allowance for qualification, recovery
        // allowance for activation/revocation). Once the first reply byte
        // arrives, the remainder of the header, payload, and EOF share one
        // non-resetting five-second deadline.
        let mut first = [0];
        tokio::time::timeout(verb.completion_timeout(), stream.read_exact(&mut first))
            .await
            .map_err(|_| Error::Transport)?
            .map_err(|_| Error::Transport)?;
        let mut frame = AsyncReadExt::chain(first.as_slice(), stream);
        let reply: Reply = parse_object(&read_frame(&mut frame).await?)?;
        if !reply.outcome.matches(verb)
            || (reply.outcome == Self::Read) != reply.readback.is_some()
            || reply.evidence.is_some_and(|e| {
                verb != Verb::Qualify || reply.outcome != e.outcome() || !e.valid()
            })
        {
            return Err(Error::Invalid);
        }
        Ok(reply)
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    outcome: Outcome,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    readback: Option<Readback>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    evidence: Option<QualifyEvidence>,
}

fn lowercase_hex(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
}

fn preamble(credential: &str) -> Result<[u8; PREAMBLE_LEN], Error> {
    if credential.len() != 64 || !lowercase_hex(credential.as_bytes()) {
        return Err(Error::Invalid);
    }
    let mut bytes = [b'\n'; PREAMBLE_LEN];
    bytes[..PREFIX.len()].copy_from_slice(PREFIX);
    bytes[PREFIX.len()..PREAMBLE_LEN - 1].copy_from_slice(credential.as_bytes());
    Ok(bytes)
}

/// Decode the complete control preamble. Authenticate the returned credential
/// and the kernel peer against the selected enrollment before sending ACK.
///
/// # Errors
///
/// Refuses any byte sequence other than the exact ARXQ credential preamble.
pub fn parse_preamble(bytes: &[u8]) -> Result<&str, Error> {
    let credential = bytes
        .strip_prefix(PREFIX)
        .and_then(|suffix| suffix.strip_suffix(b"\n"))
        .filter(|token| token.len() == 64 && lowercase_hex(token))
        .ok_or(Error::Invalid)?;
    std::str::from_utf8(credential).map_err(|_| Error::Invalid)
}

fn parse_object<T: de::DeserializeOwned>(bytes: &[u8]) -> Result<T, Error> {
    if bytes.len() > LIMIT {
        return Err(Error::Invalid);
    }
    let json = std::str::from_utf8(bytes).map_err(|_| Error::Invalid)?;
    if !json
        .trim_start_matches([' ', '\r', '\n', '\t'])
        .starts_with('{')
    {
        return Err(Error::Invalid);
    }
    serde_json::from_str(json).map_err(|_| Error::Invalid)
}

fn encode_frame(payload: &impl Serialize) -> Result<Vec<u8>, Error> {
    let mut frame = vec![0; 4];
    serde_json::to_writer(&mut frame, payload).map_err(|_| Error::Invalid)?;
    let length = frame.len() - 4;
    if !(1..=LIMIT).contains(&length) {
        return Err(Error::Invalid);
    }
    let length = u32::try_from(length).map_err(|_| Error::Invalid)?;
    frame[..4].copy_from_slice(&length.to_be_bytes());
    Ok(frame)
}

async fn read_frame(stream: &mut (impl AsyncRead + Unpin)) -> Result<Vec<u8>, Error> {
    tokio::time::timeout(TIMEOUT, async {
        let length = stream.read_u32().await.map_err(|_| Error::Transport)? as usize;
        if !(1..=LIMIT).contains(&length) {
            return Err(Error::Invalid);
        }
        let mut bytes = vec![0; length];
        stream
            .read_exact(&mut bytes)
            .await
            .map_err(|_| Error::Transport)?;
        // Wait for EOF within the same deadline. A prefix of a stream with
        // more frames or stray bytes must never authorize a private operation.
        if stream.read(&mut [0]).await.map_err(|_| Error::Transport)? != 0 {
            return Err(Error::Invalid);
        }
        Ok(bytes)
    })
    .await
    .map_err(|_| Error::Transport)?
}

async fn write_frame(stream: &mut (impl AsyncWrite + Unpin), frame: &[u8]) -> Result<(), Error> {
    tokio::time::timeout(TIMEOUT, async {
        stream.write_all(frame).await?;
        stream.shutdown().await
    })
    .await
    .map_err(|_| Error::Transport)?
    .map_err(|_| Error::Transport)
}

impl From<Outcome> for Reply {
    fn from(outcome: Outcome) -> Self {
        Self {
            outcome,
            readback: None,
            evidence: None,
        }
    }
}

#[cfg(any(target_os = "linux", test))]
async fn exchange(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    credential: &str,
    verb: Verb,
    frame: &[u8],
) -> Reply {
    let Ok(preamble) = preamble(credential) else {
        return Outcome::Refused.into();
    };
    let mut ack = [0; ACK.len()];
    let authenticated = tokio::time::timeout(TIMEOUT, async {
        stream.write_all(&preamble).await?;
        stream.read_exact(&mut ack).await
    })
    .await
    .is_ok_and(|result| result.is_ok())
        && &ack == ACK;
    if !authenticated {
        return Outcome::Refused.into();
    }
    // A write can fail after delivery. Never retry an ambiguous request here.
    if write_frame(stream, frame).await.is_err() {
        return Outcome::Unconfirmed.into();
    }
    Outcome::read(verb, stream)
        .await
        .unwrap_or_else(|_| Outcome::Unconfirmed.into())
}

/// A `read` reply counts only when it echoes the request's own challenge.
#[cfg(any(target_os = "linux", test))]
fn bind_answer(request: &Request, reply: Reply) -> Reply {
    if let Some(data) = &reply.readback
        && !matches!(request, Request::Readback { request } if data.challenge == request.challenge())
    {
        return Outcome::Unconfirmed.into();
    }
    reply
}

#[cfg(target_os = "linux")]
async fn send_request(
    client: &crate::local::LoadedClient,
    installed_endpoint: &std::path::Path,
    verb: Verb,
    frame: &[u8],
) -> Reply {
    let Ok(Ok((mut stream, credential))) =
        tokio::time::timeout(TIMEOUT, client.connect_linux_test(installed_endpoint)).await
    else {
        return Outcome::Refused.into();
    };
    exchange(&mut stream, credential, verb, frame).await
}

#[cfg(target_os = "linux")]
fn run_request(verb: Verb) -> Reply {
    use crate::local::ClientConfig;
    use rustix::process::{geteuid, getuid};

    let refused = Outcome::Refused.into();
    if getuid().is_root() || geteuid().is_root() {
        return refused;
    }
    let Ok(request) = verb.request(std::io::stdin().lock()) else {
        return refused;
    };
    let Ok(frame) = request.encode() else {
        return refused;
    };
    let Ok(cwd) = std::env::current_dir() else {
        return refused;
    };
    let Ok(client) = ClientConfig::load(&cwd.join("client.json")) else {
        return refused;
    };
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return refused;
    };
    let Ok(layout) = crate::service::layout::Layout::system() else {
        return refused;
    };
    let answer = runtime.block_on(send_request(&client, layout.endpoint(), verb, &frame));
    bind_answer(&request, answer)
}

#[cfg(target_os = "linux")]
pub(super) fn run(args: &[OsString]) -> i32 {
    let Some(verb) = Verb::parse(args) else {
        eprintln!("arxd: usage: arxd service linux-test qualify|activate|revoke|readback");
        return 2;
    };
    print_reply(run_request(verb), std::io::stdout().lock())
}

fn print_reply(reply: Reply, mut stdout: impl std::io::Write) -> i32 {
    let Reply {
        outcome,
        readback,
        evidence,
    } = reply;
    let mut printed = writeln!(stdout, "{}", outcome.token()).is_ok();
    if let Some(evidence) = evidence {
        printed &= writeln!(stdout, "{evidence}").is_ok();
    }
    if let Some(data) = readback {
        printed &= serde_json::to_writer(&mut stdout, &data).is_ok() && writeln!(stdout).is_ok();
    }
    if !printed && outcome.exit_code() == 0 {
        return Outcome::Unconfirmed.exit_code();
    }
    outcome.exit_code()
}

#[cfg(test)]
mod tests;
