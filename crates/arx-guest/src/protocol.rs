//! Guest v1 frames carry a big-endian u32 payload length followed by one UTF-8
//! JSON object. Message tags use the `type` field. The serialized payload is
//! limited to 32 KiB, and the decoded script is limited to 4,096 UTF-8 bytes.

use std::fmt;
use std::io::{self, Cursor, Read, Write};
use std::str;

use serde::{Deserialize, Serialize, de::DeserializeOwned};

pub const PROTOCOL_VERSION: u32 = 1;
pub const MAX_FRAME: usize = 32_768;
pub const MAX_SCRIPT: usize = 4096;
pub const MIN_TIMEOUT_S: u32 = 1;
pub const MAX_TIMEOUT_S: u32 = 120;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum Request {
    Hello {
        version: u32,
        challenge: String,
    },
    Ping {
        id: u32,
    },
    RunScript {
        id: u32,
        script: String,
        /// Guest execution budget in seconds.
        timeout_s: u32,
    },
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum Response {
    HelloAck {
        version: u32,
        challenge: String,
        script_execution: ScriptExecution,
    },
    Pong {
        id: u32,
    },
    ScriptResult {
        id: u32,
        status: ScriptStatus,
        #[serde(
            default,
            deserialize_with = "deserialize_exit_code",
            skip_serializing_if = "Option::is_none"
        )]
        exit_code: Option<u32>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScriptExecution {
    Unavailable,
    Available,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScriptStatus {
    Exited,
    Unavailable,
    TimedOut,
    LaunchFailed,
    Terminated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolError {
    Io(io::ErrorKind),
    InvalidFrameLength,
    TruncatedPrefix,
    TruncatedPayload,
    InvalidUtf8,
    InvalidJson,
    InvalidChallenge,
    InvalidId,
    InvalidScriptLength,
    EmbeddedNul,
    InvalidTimeout,
    InvalidExitCode,
    ExpectedHello,
    UnsupportedVersion,
    /// A Compose frame field failed its fixed format or bound.
    InvalidComposeField,
    /// A `ComposeHello` did not offer exactly the pinned capability list.
    UnsupportedCapability,
    /// A Compose request arrived on a legacy session.
    ExpectedComposeHello,
    /// A legacy script request arrived on a Compose session.
    UnexpectedRequest,
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Io(_) => "guest protocol I/O error",
            Self::InvalidFrameLength => "invalid guest frame length",
            Self::TruncatedPrefix => "truncated guest frame prefix",
            Self::TruncatedPayload => "truncated guest frame payload",
            Self::InvalidUtf8 => "invalid guest frame UTF-8",
            Self::InvalidJson => "invalid guest frame JSON",
            Self::InvalidChallenge => "invalid guest handshake challenge",
            Self::InvalidId => "invalid guest request ID",
            Self::InvalidScriptLength => "invalid guest script length",
            Self::EmbeddedNul => "guest script contains NUL",
            Self::InvalidTimeout => "invalid guest script timeout",
            Self::InvalidExitCode => "invalid guest script exit code",
            Self::ExpectedHello => "expected guest handshake",
            Self::UnsupportedVersion => "unsupported guest protocol version",
            Self::InvalidComposeField => "invalid guest compose field",
            Self::UnsupportedCapability => "unsupported guest compose capability",
            Self::ExpectedComposeHello => "expected guest compose handshake",
            Self::UnexpectedRequest => "unexpected guest request for this session",
        })
    }
}

impl std::error::Error for ProtocolError {}

impl From<io::Error> for ProtocolError {
    fn from(error: io::Error) -> Self {
        Self::Io(error.kind())
    }
}

pub(crate) mod private {
    pub trait Sealed {}
}

/// A request or response supported by the guest frame codec.
pub trait Message: private::Sealed + Serialize + DeserializeOwned {
    /// # Errors
    ///
    /// Returns a [`ProtocolError`] if a field violates the wire protocol.
    fn validate(&self) -> Result<(), ProtocolError>;
}

impl private::Sealed for Request {}

impl Message for Request {
    fn validate(&self) -> Result<(), ProtocolError> {
        match self {
            Self::Hello { version, challenge } => validate_hello(*version, challenge),
            Self::Ping { id } => validate_id(*id),
            Self::RunScript {
                id,
                script,
                timeout_s,
            } => {
                validate_id(*id)?;
                if !(1..=MAX_SCRIPT).contains(&script.len()) {
                    return Err(ProtocolError::InvalidScriptLength);
                }
                if script.as_bytes().contains(&0) {
                    return Err(ProtocolError::EmbeddedNul);
                }
                if !(MIN_TIMEOUT_S..=MAX_TIMEOUT_S).contains(timeout_s) {
                    return Err(ProtocolError::InvalidTimeout);
                }
                Ok(())
            }
        }
    }
}

impl private::Sealed for Response {}

impl Message for Response {
    fn validate(&self) -> Result<(), ProtocolError> {
        match self {
            Self::HelloAck {
                version, challenge, ..
            } => validate_hello(*version, challenge),
            Self::Pong { id } => validate_id(*id),
            Self::ScriptResult {
                id,
                status,
                exit_code,
            } => {
                validate_id(*id)?;
                if exit_code.is_some() != (*status == ScriptStatus::Exited) {
                    return Err(ProtocolError::InvalidExitCode);
                }
                Ok(())
            }
        }
    }
}

fn validate_hello(version: u32, challenge: &str) -> Result<(), ProtocolError> {
    if version != PROTOCOL_VERSION {
        return Err(ProtocolError::UnsupportedVersion);
    }
    if challenge.len() == 32
        && challenge
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        Ok(())
    } else {
        Err(ProtocolError::InvalidChallenge)
    }
}

fn deserialize_exit_code<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<u32>, D::Error> {
    u32::deserialize(deserializer).map(Some)
}

fn validate_id(id: u32) -> Result<(), ProtocolError> {
    if id == 0 {
        Err(ProtocolError::InvalidId)
    } else {
        Ok(())
    }
}

// Serde's enum deserializers also accept representations used by formats other
// than JSON. Require string tags before deserializing the full typed message.
#[derive(Deserialize)]
struct WireTags {
    #[serde(rename = "type")]
    message_type: String,
    #[serde(rename = "status")]
    _status: Option<String>,
    #[serde(rename = "script_execution")]
    _script_execution: Option<String>,
}

/// Reads one frame, returning `None` only at EOF before a new prefix.
///
/// # Errors
///
/// Returns a [`ProtocolError`] for transport errors, invalid framing, or
/// a payload that fails decoding or message validation.
pub fn read_frame<M: Message>(reader: &mut impl Read) -> Result<Option<M>, ProtocolError> {
    read_bounded_frame(reader, MAX_FRAME)
}

pub(crate) fn read_bounded_frame<M: Message>(
    reader: &mut impl Read,
    max: usize,
) -> Result<Option<M>, ProtocolError> {
    match read_bounded_payload(reader, max)? {
        Some(payload) => decode(payload.json()).map(Some),
        None => Ok(None),
    }
}

/// One frame's UTF-8 JSON object text. The buffer is wiped when dropped,
/// because Compose frames may carry secret bytes.
pub(crate) struct Payload(Vec<u8>);

impl Payload {
    pub(crate) fn json(&self) -> &str {
        // Checked by read_payload before construction.
        str::from_utf8(&self.0).unwrap_or_default()
    }
}

impl Drop for Payload {
    fn drop(&mut self) {
        crate::compose::wipe(&mut self.0);
    }
}

/// Reads one frame's payload and checks its framing, UTF-8 and object shape.
pub(crate) fn read_payload(reader: &mut impl Read) -> Result<Option<Payload>, ProtocolError> {
    read_bounded_payload(reader, MAX_FRAME)
}

fn read_bounded_payload(
    reader: &mut impl Read,
    max: usize,
) -> Result<Option<Payload>, ProtocolError> {
    let mut prefix = [0; 4];
    if read_retrying_interrupts(reader, &mut prefix[..1])? == 0 {
        return Ok(None);
    }
    read_remaining(reader, &mut prefix[1..], ProtocolError::TruncatedPrefix)?;

    let len = u32::from_be_bytes(prefix) as usize;
    if !(1..=max).contains(&len) {
        return Err(ProtocolError::InvalidFrameLength);
    }
    let mut payload = Payload(vec![0; len]);
    read_remaining(reader, &mut payload.0, ProtocolError::TruncatedPayload)?;

    let json = str::from_utf8(&payload.0).map_err(|_| ProtocolError::InvalidUtf8)?;
    if !json
        .trim_start_matches([' ', '\t', '\r', '\n'])
        .starts_with('{')
    {
        return Err(ProtocolError::InvalidJson);
    }
    Ok(Some(payload))
}

/// Decodes and validates one message from a checked payload.
pub(crate) fn decode<M: Message>(json: &str) -> Result<M, ProtocolError> {
    let tags = serde_json::from_str::<WireTags>(json).map_err(|_| ProtocolError::InvalidJson)?;
    // Refuse any JSON escape sequence in a secret frame before full decode so
    // serde_json's un-wiped string scratch buffer never receives secret bytes.
    if tags.message_type == "ComposeSecretPut" && json.as_bytes().contains(&b'\\') {
        return Err(ProtocolError::InvalidJson);
    }
    let message: M = serde_json::from_str(json).map_err(|_| ProtocolError::InvalidJson)?;
    message.validate()?;
    Ok(message)
}

/// The `type` tag of a checked payload, if it has exactly one string tag.
pub(crate) fn peek_tag(json: &str) -> Option<String> {
    #[derive(Deserialize)]
    struct Tag {
        #[serde(rename = "type")]
        tag: String,
    }
    serde_json::from_str::<Tag>(json).ok().map(|tag| tag.tag)
}

fn read_retrying_interrupts(reader: &mut impl Read, bytes: &mut [u8]) -> io::Result<usize> {
    loop {
        match reader.read(bytes) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            result => return result,
        }
    }
}

fn read_remaining(
    reader: &mut impl Read,
    mut bytes: &mut [u8],
    truncated: ProtocolError,
) -> Result<(), ProtocolError> {
    while !bytes.is_empty() {
        let count = read_retrying_interrupts(reader, bytes)?;
        if count == 0 {
            return Err(truncated);
        }
        bytes = &mut bytes[count..];
    }
    Ok(())
}

/// Writes and flushes one frame after validation and bounded serialization.
///
/// # Errors
///
/// Returns a [`ProtocolError`] if validation or bounded serialization fails,
/// or if the frame cannot be written and flushed.
pub fn write_frame<M: Message>(writer: &mut impl Write, message: &M) -> Result<(), ProtocolError> {
    let mut payload = vec![0; MAX_FRAME];
    write_bounded_frame(writer, message, &mut payload)
}

pub(crate) fn write_bounded_frame<M: Message>(
    writer: &mut impl Write,
    message: &M,
    payload: &mut [u8],
) -> Result<(), ProtocolError> {
    message.validate()?;
    // Cap serialization before writing the frame prefix to the transport.
    let mut cursor = Cursor::new(&mut *payload);
    serde_json::to_writer(&mut cursor, message).map_err(|error| {
        if error.is_io() {
            ProtocolError::InvalidFrameLength
        } else {
            ProtocolError::InvalidJson
        }
    })?;
    let len = usize::try_from(cursor.position()).map_err(|_| ProtocolError::InvalidFrameLength)?;
    let wire_len = u32::try_from(len).map_err(|_| ProtocolError::InvalidFrameLength)?;
    writer.write_all(&wire_len.to_be_bytes())?;
    writer.write_all(&payload[..len])?;
    writer.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compose::ComposeRequest;

    const PING: &[u8] = br#"{"type":"Ping","id":7}"#;
    const CHALLENGE: &str = "0123456789abcdef0123456789abcdef";

    fn prefix(len: usize) -> [u8; 4] {
        u32::try_from(len)
            .expect("fixture fits in the wire length")
            .to_be_bytes()
    }

    fn frame(payload: &[u8]) -> Vec<u8> {
        let mut bytes = prefix(payload.len()).to_vec();
        bytes.extend_from_slice(payload);
        bytes
    }

    struct Fragmented<'a> {
        bytes: Option<&'a [u8]>,
        first: Option<io::ErrorKind>,
    }

    impl Read for Fragmented<'_> {
        fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
            if let Some(kind) = self.first.take() {
                return Err(kind.into());
            }
            let len = bytes.len().min(1);
            let mut unread = self.bytes.take().expect("read again after EOF");
            let count = unread.read(&mut bytes[..len])?;
            if count != 0 {
                self.bytes = Some(unread);
            }
            Ok(count)
        }
    }

    #[test]
    fn fragmented_frames_retry_interruptions_and_stop_at_each_boundary() {
        let mut bytes = frame(PING);
        bytes.extend(frame(br#"{"type":"Ping","id":8}"#));
        let mut reader = Fragmented {
            bytes: Some(&bytes),
            first: Some(io::ErrorKind::Interrupted),
        };

        assert!(matches!(
            read_frame(&mut reader),
            Ok(Some(Request::Ping { id: 7 }))
        ));
        assert!(matches!(
            read_frame(&mut reader),
            Ok(Some(Request::Ping { id: 8 }))
        ));
        assert!(matches!(read_frame::<Request>(&mut reader), Ok(None)));
    }

    #[test]
    fn transport_error_is_reported_without_consuming_the_frame() {
        let bytes = frame(PING);
        let mut reader = Fragmented {
            bytes: Some(&bytes),
            first: Some(io::ErrorKind::ConnectionReset),
        };

        assert_eq!(
            read_frame::<Request>(&mut reader).err(),
            Some(ProtocolError::Io(io::ErrorKind::ConnectionReset))
        );
        assert_eq!(reader.bytes, Some(bytes.as_slice()));
    }

    #[test]
    fn partial_prefix_and_partial_payload_are_distinct_errors() {
        let bytes = frame(PING);
        for end in 1..4 {
            let mut reader = Fragmented {
                bytes: Some(&bytes[..end]),
                first: None,
            };
            assert_eq!(
                read_payload(&mut reader).err(),
                Some(ProtocolError::TruncatedPrefix)
            );
        }
        for end in [4, bytes.len() - 1] {
            let mut reader = Fragmented {
                bytes: Some(&bytes[..end]),
                first: None,
            };
            assert_eq!(
                read_payload(&mut reader).err(),
                Some(ProtocolError::TruncatedPayload)
            );
        }
    }

    #[test]
    fn frame_lengths_enforce_legacy_and_caller_bounds_before_payload_reads() {
        for len in [0, MAX_FRAME + 1] {
            assert_eq!(
                read_frame::<Request>(&mut prefix(len).as_slice()).err(),
                Some(ProtocolError::InvalidFrameLength)
            );
        }
        let mut padded_ping = vec![b' '; MAX_FRAME];
        padded_ping[..PING.len()].copy_from_slice(PING);
        assert!(matches!(
            read_frame(&mut frame(&padded_ping).as_slice()),
            Ok(Some(Request::Ping { id: 7 }))
        ));

        let bytes = frame(PING);
        let mut reader = bytes.as_slice();
        assert_eq!(
            read_bounded_frame::<Request>(&mut reader, PING.len() - 1).err(),
            Some(ProtocolError::InvalidFrameLength)
        );
        assert_eq!(reader, PING);
        assert!(matches!(
            read_bounded_frame(&mut bytes.as_slice(), PING.len()),
            Ok(Some(Request::Ping { id: 7 }))
        ));
    }

    #[test]
    fn payload_requires_utf8_and_an_object_after_json_whitespace() {
        for (payload, error) in [
            (b"{\"\xff\":1}".as_slice(), ProtocolError::InvalidUtf8),
            (b" \t[]".as_slice(), ProtocolError::InvalidJson),
            (b"\x0b{}".as_slice(), ProtocolError::InvalidJson),
        ] {
            assert_eq!(
                read_payload(&mut frame(payload).as_slice()).err(),
                Some(error)
            );
        }
        let json = " \t\r\n{\"type\":\"Ping\",\"id\":7}";
        let bytes = frame(json.as_bytes());
        let payload = read_payload(&mut bytes.as_slice()).unwrap().unwrap();
        assert_eq!(payload.json(), json);
        assert_eq!(peek_tag(payload.json()).as_deref(), Some("Ping"));

        for json in ["{}", r#"{"type":7}"#, r#"{"type":"Ping","type":"Ping"}"#] {
            assert_eq!(peek_tag(json), None);
            assert_eq!(
                decode::<Request>(json).err(),
                Some(ProtocolError::InvalidJson)
            );
        }
        assert_eq!(
            read_frame::<Request>(&mut frame(br#"{"type":"Ping","id":0}"#).as_slice()).err(),
            Some(ProtocolError::InvalidId)
        );
    }

    #[test]
    fn escape_sequences_are_refused_only_for_secret_delivery() {
        let plain = concat!(
            r#"{"type":"ComposeSecretPut","id":4,"operation_id":"00000000000000000000000000000000","#,
            r#""generation":7,"project_id":"calm-life","digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","#,
            r#""slot":"admin_password","epoch":1,"data":"QUFBQQ=="}"#,
        );
        assert!(matches!(
            decode::<ComposeRequest>(plain),
            Ok(ComposeRequest::ComposeSecretPut {
                id: 4,
                epoch: 1,
                ..
            })
        ));
        let escaped = plain.replace("admin_password", r"admin\u005fpassword");
        assert!(serde_json::from_str::<ComposeRequest>(&escaped).is_ok());
        assert_eq!(
            decode::<ComposeRequest>(&escaped).err(),
            Some(ProtocolError::InvalidJson)
        );

        assert!(matches!(
            decode(r#"{"type":"RunScript","id":7,"script":"a\nb","timeout_s":1}"#),
            Ok(Request::RunScript { script, .. }) if script == "a\nb"
        ));
    }

    #[test]
    fn hello_and_ack_require_the_pinned_version_and_lower_hex_challenge() {
        for (version, challenge, result) in [
            (PROTOCOL_VERSION, CHALLENGE, Ok(())),
            (
                PROTOCOL_VERSION + 1,
                CHALLENGE,
                Err(ProtocolError::UnsupportedVersion),
            ),
            (
                PROTOCOL_VERSION,
                &CHALLENGE[..31],
                Err(ProtocolError::InvalidChallenge),
            ),
            (
                PROTOCOL_VERSION,
                "0123456789abcdef0123456789abcdeF",
                Err(ProtocolError::InvalidChallenge),
            ),
        ] {
            let hello = Request::Hello {
                version,
                challenge: challenge.to_owned(),
            };
            let ack = Response::HelloAck {
                version,
                challenge: challenge.to_owned(),
                script_execution: ScriptExecution::Available,
            };
            assert_eq!(hello.validate(), result);
            assert_eq!(ack.validate(), result);
        }
    }

    #[test]
    fn run_script_checks_id_utf8_byte_length_nul_and_timeout() {
        let max_script = "\u{e9}".repeat(MAX_SCRIPT / 2);
        let too_long = format!("{max_script}x");
        for (id, script, timeout_s, result) in [
            (7, max_script.as_str(), MIN_TIMEOUT_S, Ok(())),
            (u32::MAX, "x", MAX_TIMEOUT_S, Ok(())),
            (0, "x", MIN_TIMEOUT_S, Err(ProtocolError::InvalidId)),
            (
                7,
                "",
                MIN_TIMEOUT_S,
                Err(ProtocolError::InvalidScriptLength),
            ),
            (
                7,
                &too_long,
                MIN_TIMEOUT_S,
                Err(ProtocolError::InvalidScriptLength),
            ),
            (7, "x\0y", MIN_TIMEOUT_S, Err(ProtocolError::EmbeddedNul)),
            (
                7,
                "x",
                MIN_TIMEOUT_S - 1,
                Err(ProtocolError::InvalidTimeout),
            ),
            (
                7,
                "x",
                MAX_TIMEOUT_S + 1,
                Err(ProtocolError::InvalidTimeout),
            ),
        ] {
            assert_eq!(
                Request::RunScript {
                    id,
                    script: script.to_owned(),
                    timeout_s
                }
                .validate(),
                result
            );
        }
        assert_eq!(
            Request::Ping { id: 0 }.validate(),
            Err(ProtocolError::InvalidId)
        );
        assert_eq!(
            Response::Pong { id: 0 }.validate(),
            Err(ProtocolError::InvalidId)
        );
    }

    #[test]
    fn script_result_requires_codes_exactly_when_exited() {
        for (status, exit_code, result) in [
            (ScriptStatus::Exited, Some(17), Ok(())),
            (ScriptStatus::TimedOut, None, Ok(())),
            (
                ScriptStatus::Exited,
                None,
                Err(ProtocolError::InvalidExitCode),
            ),
            (
                ScriptStatus::Terminated,
                Some(0),
                Err(ProtocolError::InvalidExitCode),
            ),
        ] {
            assert_eq!(
                Response::ScriptResult {
                    id: 7,
                    status,
                    exit_code
                }
                .validate(),
                result
            );
        }
    }

    #[test]
    fn exit_codes_round_trip_as_unsigned_json_integers_and_omit_absence() {
        let mut bytes = Vec::new();
        for code in [0, 17, u32::MAX] {
            let json =
                format!(r#"{{"type":"ScriptResult","id":7,"status":"Exited","exit_code":{code}}}"#);
            assert!(matches!(
                decode(&json),
                Ok(Response::ScriptResult { id: 7, status: ScriptStatus::Exited, exit_code: Some(actual) })
                    if actual == code
            ));
            let response = Response::ScriptResult {
                id: 7,
                status: ScriptStatus::Exited,
                exit_code: Some(code),
            };
            write_frame(&mut bytes, &response).unwrap();
            assert_eq!(bytes, frame(json.as_bytes()));
            bytes.clear();
        }
        let timed_out = Response::ScriptResult {
            id: 7,
            status: ScriptStatus::TimedOut,
            exit_code: None,
        };
        write_frame(&mut bytes, &timed_out).unwrap();
        assert_eq!(
            bytes,
            frame(br#"{"type":"ScriptResult","id":7,"status":"TimedOut"}"#)
        );

        for value in ["null", "-1", "4294967296", "1.5"] {
            let json = format!(
                r#"{{"type":"ScriptResult","id":7,"status":"Exited","exit_code":{value}}}"#
            );
            assert_eq!(
                decode::<Response>(&json).err(),
                Some(ProtocolError::InvalidJson)
            );
        }
    }

    #[derive(Default)]
    struct Transport {
        bytes: Vec<u8>,
        flushes: usize,
    }

    impl Write for Transport {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.bytes.write(bytes)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.flushes += 1;
            Ok(())
        }
    }

    #[test]
    fn writing_validates_and_sizes_before_emitting_any_bytes_then_flushes() {
        let mut transport = Transport::default();
        let ping = Request::Ping { id: 7 };
        let mut payload = [0; PING.len()];
        assert_eq!(
            write_bounded_frame(&mut transport, &ping, &mut payload[..PING.len() - 1]),
            Err(ProtocolError::InvalidFrameLength)
        );
        assert_eq!(
            write_frame(&mut transport, &Request::Ping { id: 0 }),
            Err(ProtocolError::InvalidId)
        );
        assert!(transport.bytes.is_empty());
        assert_eq!(transport.flushes, 0);

        write_bounded_frame(&mut transport, &ping, &mut payload).unwrap();
        assert_eq!(transport.bytes, frame(PING));
        assert_eq!(transport.flushes, 1);
    }
}
