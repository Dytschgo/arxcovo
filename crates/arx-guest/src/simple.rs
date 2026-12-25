//! The wire protocol of simple VM mode (ADR 0105), used only between
//! `arx-guest serve-simple-virtio` and simple mode's host side.
//!
//! It shares guest v1's frame codec and nothing else. Every tag starts with
//! `Simple`, so each side of one protocol refuses the other's frames.
//!
//! Requests are processed serially and the first must be a `SimpleHello`. A
//! script's output does not travel here: it goes to two further virtio ports.
//!
//! A file does. The host sends `SimplePutStart`, chunks and `SimplePutFinish`;
//! the guest answers `SimpleGet` with chunks. Either way one
//! `SimpleTransferDone` or `SimpleTransferError` from the guest ends the
//! exchange, and a refused transfer leaves the connection usable.

use std::io::{self, Read, Write};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::protocol::{Message, ProtocolError, ScriptStatus, private, read_frame, write_frame};
use crate::session::ScriptOutcome;

mod bytes;
pub mod egress;
#[cfg(target_os = "linux")]
pub mod files;
pub mod ingress;

pub use bytes::{Chunk, Digest};

pub const PROTOCOL_VERSION: u32 = 1;
pub const MAX_SCRIPT: usize = 4096;
pub const MIN_TIMEOUT_S: u32 = 1;
pub const MAX_TIMEOUT_S: u32 = 1800;
/// One file, in either direction.
pub const MAX_TRANSFER_BYTES: u64 = 64 * 1024 * 1024;
/// Raw bytes of one chunk; its base64 form fits [`crate::MAX_FRAME`].
pub const MAX_CHUNK: usize = 16 * 1024;
pub const MAX_MODE: u32 = 0o777;
/// Even with every byte escaped by JSON, a path fits one frame.
pub const MAX_GUEST_PATH: usize = 4095;
/// Each side gives a transfer up by itself after this long.
pub const TRANSFER_LIMIT: Duration = Duration::from_secs(45);
const MAX_REASON: usize = 512;
pub const STDOUT_PORT: &str = "org.arxcovo.simple.stdout.0";
pub const STDERR_PORT: &str = "org.arxcovo.simple.stderr.0";

/// A file on its way into the guest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Put {
    pub id: u32,
    pub path: String,
    pub size: u64,
    pub mode: u32,
    pub as_root: bool,
}

/// A file on its way out of the guest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Get {
    pub id: u32,
    pub path: String,
    pub max_bytes: u64,
    pub as_root: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum SimpleRequest {
    SimpleHello {
        version: u32,
        challenge: String,
    },
    SimpleRunScript {
        id: u32,
        script: String,
        /// Guest execution budget in seconds.
        timeout_s: u32,
        /// Root inside the VM, or the unprivileged user nobody.
        as_root: bool,
    },
    SimplePutStart(Put),
    SimplePutChunk {
        id: u32,
        data: Chunk,
    },
    /// Without a digest the host has given up, and the guest keeps nothing.
    SimplePutFinish {
        id: u32,
        sha256: Option<Digest>,
    },
    SimpleGet(Get),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum SimpleResponse {
    SimpleHelloAck {
        version: u32,
        challenge: String,
    },
    SimpleScriptResult {
        id: u32,
        status: ScriptStatus,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exit_code: Option<u32>,
    },
    SimpleGetChunk {
        id: u32,
        data: Chunk,
    },
    SimpleTransferDone {
        id: u32,
        bytes: u64,
        sha256: Digest,
    },
    SimpleTransferError {
        id: u32,
        reason: String,
    },
}

/// A guest path is absolute, names a file and never climbs.
fn valid_path(path: &str) -> Result<(), &'static str> {
    let name = path.rsplit('/').next().unwrap_or_default();
    if !path.starts_with('/')
        || path.len() > MAX_GUEST_PATH
        || path.contains('\0')
        || path.split('/').any(|part| part == "..")
        || matches!(name, "" | ".")
    {
        return Err("guest_path must be the absolute path of a file, without ..");
    }
    Ok(())
}

impl Put {
    /// For both sides. The guest answers a violation like any other refusal.
    ///
    /// # Errors
    ///
    /// Returns the first bound that does not hold.
    pub fn check(&self) -> Result<(), &'static str> {
        valid_path(&self.path)?;
        if self.size > MAX_TRANSFER_BYTES {
            return Err("the file is larger than 64 MiB");
        }
        if self.mode > MAX_MODE {
            return Err("mode is outside 0 to 0o777");
        }
        Ok(())
    }
}

impl Get {
    /// For both sides. The guest answers a violation like any other refusal.
    ///
    /// # Errors
    ///
    /// Returns the first bound that does not hold.
    pub fn check(&self) -> Result<(), &'static str> {
        valid_path(&self.path)?;
        if self.max_bytes > MAX_TRANSFER_BYTES {
            return Err("max_bytes is larger than 64 MiB");
        }
        Ok(())
    }
}

fn valid_id(id: u32) -> Result<(), ProtocolError> {
    if id == 0 {
        return Err(ProtocolError::InvalidId);
    }
    Ok(())
}

fn valid_chunk(id: u32, data: &Chunk) -> Result<(), ProtocolError> {
    valid_id(id)?;
    if !(1..=MAX_CHUNK).contains(&data.0.len()) {
        return Err(ProtocolError::InvalidFrameLength);
    }
    Ok(())
}

fn valid_hello(version: u32, challenge: &str) -> Result<(), ProtocolError> {
    if version != PROTOCOL_VERSION {
        return Err(ProtocolError::UnsupportedVersion);
    }
    let hex = |byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f');
    if challenge.len() != 32 || !challenge.bytes().all(hex) {
        return Err(ProtocolError::InvalidChallenge);
    }
    Ok(())
}

/// The bounds of one script request, for both sides of the connection.
///
/// # Errors
///
/// Returns the [`ProtocolError`] of the first bound that does not hold.
pub fn valid_script(script: &str, timeout_s: u32) -> Result<(), ProtocolError> {
    if !(1..=MAX_SCRIPT).contains(&script.len()) {
        return Err(ProtocolError::InvalidScriptLength);
    }
    if script.contains('\0') {
        return Err(ProtocolError::EmbeddedNul);
    }
    if !(MIN_TIMEOUT_S..=MAX_TIMEOUT_S).contains(&timeout_s) {
        return Err(ProtocolError::InvalidTimeout);
    }
    Ok(())
}

impl private::Sealed for SimpleRequest {}

impl Message for SimpleRequest {
    fn validate(&self) -> Result<(), ProtocolError> {
        match self {
            Self::SimpleHello { version, challenge } => valid_hello(*version, challenge),
            Self::SimpleRunScript { id: 0, .. } => Err(ProtocolError::InvalidId),
            Self::SimpleRunScript {
                script, timeout_s, ..
            } => valid_script(script, *timeout_s),
            Self::SimplePutStart(Put { id, .. })
            | Self::SimplePutFinish { id, .. }
            | Self::SimpleGet(Get { id, .. }) => valid_id(*id),
            Self::SimplePutChunk { id, data } => valid_chunk(*id, data),
        }
    }
}

impl private::Sealed for SimpleResponse {}

impl Message for SimpleResponse {
    fn validate(&self) -> Result<(), ProtocolError> {
        match self {
            Self::SimpleHelloAck { version, challenge } => valid_hello(*version, challenge),
            Self::SimpleScriptResult { id: 0, .. } => Err(ProtocolError::InvalidId),
            Self::SimpleScriptResult {
                status, exit_code, ..
            } => {
                if exit_code.is_some() != (*status == ScriptStatus::Exited) {
                    return Err(ProtocolError::InvalidExitCode);
                }
                Ok(())
            }
            Self::SimpleGetChunk { id, data } => valid_chunk(*id, data),
            Self::SimpleTransferDone { id, .. } => valid_id(*id),
            Self::SimpleTransferError { id, reason } => {
                valid_id(*id)?;
                if reason.len() > MAX_REASON {
                    return Err(ProtocolError::InvalidFrameLength);
                }
                Ok(())
            }
        }
    }
}

/// One script as the guest runs it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SimpleScript<'a> {
    pub script: &'a str,
    pub timeout_s: u32,
    pub as_root: bool,
}

/// What a guest does on request.
pub trait Supervisor {
    /// # Errors
    ///
    /// The script may not be contained. This ends the connection without a
    /// result.
    fn run(&mut self, script: SimpleScript<'_>) -> io::Result<ScriptOutcome>;

    /// Create `put.path` from `content`: exactly `put.size` bytes and then
    /// their 32-byte SHA-256. Without that digest the file is not whole.
    ///
    /// # Errors
    ///
    /// The reason for the host. Nothing was left behind.
    fn put(&mut self, put: &Put, content: &mut dyn Read) -> Result<(), String>;

    /// Write the file `get.path` to `content`.
    ///
    /// # Errors
    ///
    /// The reason for the host, which drops what it has received.
    fn get(&mut self, get: &Get, content: &mut dyn Write) -> Result<(), String>;
}

/// The chunks of one put as a stream; see [`Supervisor::put`].
struct Incoming<'a, R> {
    reader: &'a mut R,
    id: u32,
    /// Bytes still to come, or `None` after more than were announced.
    left: Option<u64>,
    pending: io::Cursor<Vec<u8>>,
    /// The finishing frame has been read.
    over: bool,
    /// From the finishing frame, unless the host gave up.
    digest: Option<Digest>,
    broken: Option<ProtocolError>,
}

impl<R: Read> Incoming<'_, R> {
    fn advance(&mut self) -> Result<(), ProtocolError> {
        match read_frame(self.reader)? {
            Some(SimpleRequest::SimplePutChunk { id, data }) if id == self.id => {
                self.left = self
                    .left
                    .and_then(|left| left.checked_sub(data.0.len() as u64));
                if self.left.is_some() {
                    self.pending = io::Cursor::new(data.0);
                }
            }
            Some(SimpleRequest::SimplePutFinish { id, sha256 }) if id == self.id => {
                self.over = true;
                self.digest = sha256;
                if let (Some(0), Some(digest)) = (self.left, sha256) {
                    self.pending = io::Cursor::new(digest.0.into());
                }
            }
            Some(_) => return Err(ProtocolError::UnexpectedRequest),
            None => return Err(ProtocolError::TruncatedPayload),
        }
        Ok(())
    }

    /// Read on to the finishing frame, so the next request is read as one.
    fn settle(mut self) -> Result<Option<Digest>, ProtocolError> {
        loop {
            if let Some(error) = self.broken {
                return Err(error);
            }
            if self.over {
                return Ok(self.digest);
            }
            self.advance()?;
        }
    }
}

impl<R: Read> Read for Incoming<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        loop {
            let count = self.pending.read(buffer)?;
            if count > 0 || buffer.is_empty() || self.over || self.left.is_none() {
                return Ok(count);
            }
            if let Err(error) = self.advance() {
                self.broken = Some(error);
                self.left = None;
                return Err(io::ErrorKind::ConnectionAborted.into());
            }
        }
    }
}

/// A file's bytes as chunks to the host.
struct Outgoing<'a, W> {
    writer: &'a mut W,
    id: u32,
    bytes: u64,
    hash: Sha256,
    broken: Option<ProtocolError>,
}

impl<W: Write> Write for Outgoing<'_, W> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        let data = &buffer[..buffer.len().min(MAX_CHUNK)];
        if data.is_empty() {
            return Ok(0);
        }
        let chunk = SimpleResponse::SimpleGetChunk {
            id: self.id,
            data: Chunk(data.into()),
        };
        if let Err(error) = write_frame(self.writer, &chunk) {
            self.broken = Some(error);
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        self.hash.update(data);
        self.bytes += data.len() as u64;
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn refusal(id: u32, mut reason: String) -> SimpleResponse {
    reason.truncate(reason.floor_char_boundary(MAX_REASON));
    SimpleResponse::SimpleTransferError { id, reason }
}

fn serve_put(
    reader: &mut impl Read,
    put: &Put,
    supervisor: &mut impl Supervisor,
) -> Result<SimpleResponse, ProtocolError> {
    let mut content = Incoming {
        reader,
        id: put.id,
        left: Some(put.size),
        pending: io::Cursor::default(),
        over: false,
        digest: None,
        broken: None,
    };
    let result = put
        .check()
        .map_err(str::to_owned)
        .and_then(|()| supervisor.put(put, &mut content));
    Ok(match (result, content.settle()?) {
        (Ok(()), Some(sha256)) => SimpleResponse::SimpleTransferDone {
            id: put.id,
            bytes: put.size,
            sha256,
        },
        (Ok(()), None) => refusal(put.id, "the host gave up".into()),
        (Err(reason), _) => refusal(put.id, reason),
    })
}

fn serve_get(
    writer: &mut impl Write,
    get: &Get,
    supervisor: &mut impl Supervisor,
) -> Result<SimpleResponse, ProtocolError> {
    let mut content = Outgoing {
        writer,
        id: get.id,
        bytes: 0,
        hash: Sha256::new(),
        broken: None,
    };
    let result = get
        .check()
        .map_err(str::to_owned)
        .and_then(|()| supervisor.get(get, &mut content));
    if let Some(error) = content.broken {
        return Err(error);
    }
    Ok(match result {
        Ok(()) => SimpleResponse::SimpleTransferDone {
            id: get.id,
            bytes: content.bytes,
            sha256: Digest(content.hash.finalize().into()),
        },
        Err(reason) => refusal(get.id, reason),
    })
}

/// Serves one connection until clean EOF or the first error.
///
/// # Errors
///
/// Returns a [`ProtocolError`] if the handshake is missing, a frame cannot be
/// processed, or a script may not be contained. A refused transfer is not an
/// error.
pub fn serve(
    mut reader: impl Read,
    mut writer: impl Write,
    supervisor: &mut impl Supervisor,
) -> Result<(), ProtocolError> {
    let mut greeted = false;
    while let Some(request) = read_frame(&mut reader)? {
        let response = match request {
            SimpleRequest::SimpleHello { version, challenge } => {
                greeted = true;
                SimpleResponse::SimpleHelloAck { version, challenge }
            }
            _ if !greeted => return Err(ProtocolError::ExpectedHello),
            SimpleRequest::SimpleRunScript {
                id,
                script,
                timeout_s,
                as_root,
            } => {
                let (status, exit_code) = match supervisor.run(SimpleScript {
                    script: &script,
                    timeout_s,
                    as_root,
                })? {
                    ScriptOutcome::Exited { exit_code } => (ScriptStatus::Exited, Some(exit_code)),
                    ScriptOutcome::Unavailable => (ScriptStatus::Unavailable, None),
                    ScriptOutcome::TimedOut => (ScriptStatus::TimedOut, None),
                    ScriptOutcome::LaunchFailed => (ScriptStatus::LaunchFailed, None),
                    ScriptOutcome::Terminated => (ScriptStatus::Terminated, None),
                };
                SimpleResponse::SimpleScriptResult {
                    id,
                    status,
                    exit_code,
                }
            }
            SimpleRequest::SimplePutStart(put) => serve_put(&mut reader, &put, supervisor)?,
            SimpleRequest::SimpleGet(get) => serve_get(&mut writer, &get, supervisor)?,
            SimpleRequest::SimplePutChunk { .. } | SimpleRequest::SimplePutFinish { .. } => {
                return Err(ProtocolError::UnexpectedRequest);
            }
        };
        write_frame(&mut writer, &response)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{Request, Response, ScriptExecution};

    const CHALLENGE: &str = "0123456789abcdef0123456789abcdef";

    fn hello() -> SimpleRequest {
        SimpleRequest::SimpleHello {
            version: PROTOCOL_VERSION,
            challenge: CHALLENGE.into(),
        }
    }

    fn script(script: &str, timeout_s: u32) -> SimpleRequest {
        SimpleRequest::SimpleRunScript {
            id: 7,
            script: script.into(),
            timeout_s,
            as_root: true,
        }
    }

    fn wire<M: Message>(messages: &[M]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for message in messages {
            write_frame(&mut bytes, message).unwrap();
        }
        bytes
    }

    #[test]
    fn neither_protocol_accepts_the_others_frames() {
        let strict_hello = Request::Hello {
            version: PROTOCOL_VERSION,
            challenge: CHALLENGE.into(),
        };
        let strict_run = Request::RunScript {
            id: 7,
            script: "id".into(),
            timeout_s: 1,
        };
        for bytes in [wire(&[strict_hello]), wire(&[strict_run])] {
            assert_eq!(
                read_frame::<SimpleRequest>(&mut bytes.as_slice()),
                Err(ProtocolError::InvalidJson)
            );
        }
        for bytes in [wire(&[hello()]), wire(&[script("id", 1)])] {
            assert_eq!(
                read_frame::<Request>(&mut bytes.as_slice()).err(),
                Some(ProtocolError::InvalidJson)
            );
        }
        let strict_ack = wire(&[Response::HelloAck {
            version: PROTOCOL_VERSION,
            challenge: CHALLENGE.into(),
            script_execution: ScriptExecution::Available,
        }]);
        assert_eq!(
            read_frame::<SimpleResponse>(&mut strict_ack.as_slice()),
            Err(ProtocolError::InvalidJson)
        );
        // The strict limits stay what they were.
        assert_eq!((crate::MAX_TIMEOUT_S, crate::MAX_SCRIPT), (120, 4096));
    }

    #[test]
    fn requests_and_results_are_bounded() {
        for (request, result) in [
            (script(&"x".repeat(MAX_SCRIPT), MAX_TIMEOUT_S), Ok(())),
            (
                script(&"x".repeat(MAX_SCRIPT + 1), 1),
                Err(ProtocolError::InvalidScriptLength),
            ),
            (script("", 1), Err(ProtocolError::InvalidScriptLength)),
            (script("a\0b", 1), Err(ProtocolError::EmbeddedNul)),
            (script("id", 0), Err(ProtocolError::InvalidTimeout)),
            (script("id", 1801), Err(ProtocolError::InvalidTimeout)),
        ] {
            assert_eq!(request.validate(), result);
        }
        // Even a script that JSON escapes sixfold fits one frame.
        let escaped = script(&"\u{1}".repeat(MAX_SCRIPT), MAX_TIMEOUT_S);
        assert_eq!(
            read_frame(&mut wire(std::slice::from_ref(&escaped)).as_slice()),
            Ok(Some(escaped))
        );
        for (status, exit_code, valid) in [
            (ScriptStatus::Exited, Some(7), true),
            (ScriptStatus::Exited, None, false),
            (ScriptStatus::TimedOut, None, true),
            (ScriptStatus::TimedOut, Some(0), false),
        ] {
            let result = SimpleResponse::SimpleScriptResult {
                id: 7,
                status,
                exit_code,
            };
            assert_eq!(result.validate().is_ok(), valid);
        }
    }

    /// Keeps what it is asked to do, and files in memory.
    #[derive(Default)]
    struct Fake {
        ran: Vec<(String, u32, bool)>,
        file: Option<Vec<u8>>,
        fail: bool,
    }

    impl Supervisor for Fake {
        fn run(&mut self, script: SimpleScript<'_>) -> io::Result<ScriptOutcome> {
            self.ran
                .push((script.script.into(), script.timeout_s, script.as_root));
            if self.fail {
                return Err(io::ErrorKind::TimedOut.into());
            }
            Ok(ScriptOutcome::Exited { exit_code: 3 })
        }

        fn put(&mut self, put: &Put, content: &mut dyn Read) -> Result<(), String> {
            if self.fail {
                return Err("no".repeat(400));
            }
            let mut bytes = Vec::new();
            content
                .read_to_end(&mut bytes)
                .map_err(|error| error.to_string())?;
            let size = usize::try_from(put.size).unwrap();
            let digest = bytes.split_off(size.min(bytes.len()));
            if Sha256::digest(&bytes)[..] != digest {
                return Err("not whole".into());
            }
            self.file = Some(bytes);
            Ok(())
        }

        fn get(&mut self, _: &Get, content: &mut dyn Write) -> Result<(), String> {
            content
                .write_all(self.file.as_deref().ok_or("no file")?)
                .map_err(|error| error.to_string())?;
            if self.fail {
                return Err("lost it".into());
            }
            Ok(())
        }
    }

    fn replies(
        guest: &mut Fake,
        requests: &[SimpleRequest],
    ) -> (Result<(), ProtocolError>, Vec<SimpleResponse>) {
        let mut bytes = Vec::new();
        let result = serve(wire(requests).as_slice(), &mut bytes, guest);
        let mut bytes = bytes.as_slice();
        let replies = std::iter::from_fn(|| read_frame(&mut bytes).unwrap()).collect();
        (result, replies)
    }

    fn ack() -> SimpleResponse {
        SimpleResponse::SimpleHelloAck {
            version: PROTOCOL_VERSION,
            challenge: CHALLENGE.into(),
        }
    }

    #[test]
    fn a_session_greets_first_and_ends_without_a_result_on_failure() {
        let mut guest = Fake::default();
        for early in [script("id", 5), put("/f", 0), get("/f"), chunk(b"x")] {
            let (result, replies) = replies(&mut guest, &[early]);
            assert_eq!(result, Err(ProtocolError::ExpectedHello));
            assert!(replies.is_empty());
        }

        let exited = SimpleResponse::SimpleScriptResult {
            id: 7,
            status: ScriptStatus::Exited,
            exit_code: Some(3),
        };
        assert_eq!(
            replies(&mut guest, &[hello(), script("id", 1800)]),
            (Ok(()), vec![ack(), exited])
        );
        guest.fail = true;
        assert_eq!(
            replies(&mut guest, &[hello(), script("id", 1)]),
            (Err(ProtocolError::Io(io::ErrorKind::TimedOut)), vec![ack()])
        );
        assert_eq!(
            guest.ran,
            [("id".to_owned(), 1800, true), ("id".to_owned(), 1, true)]
        );
    }

    fn put(path: &str, size: u64) -> SimpleRequest {
        SimpleRequest::SimplePutStart(Put {
            id: 7,
            path: path.into(),
            size,
            mode: 0o644,
            as_root: false,
        })
    }

    fn get(path: &str) -> SimpleRequest {
        SimpleRequest::SimpleGet(Get {
            id: 7,
            path: path.into(),
            max_bytes: MAX_TRANSFER_BYTES,
            as_root: false,
        })
    }

    fn chunk(data: &[u8]) -> SimpleRequest {
        SimpleRequest::SimplePutChunk {
            id: 7,
            data: Chunk(data.into()),
        }
    }

    fn digest(data: &[u8]) -> Digest {
        Digest(Sha256::digest(data).into())
    }

    fn end(data: &[u8]) -> SimpleRequest {
        SimpleRequest::SimplePutFinish {
            id: 7,
            sha256: Some(digest(data)),
        }
    }

    fn done(data: &[u8]) -> SimpleResponse {
        SimpleResponse::SimpleTransferDone {
            id: 7,
            bytes: data.len() as u64,
            sha256: digest(data),
        }
    }

    fn refused(reason: &str) -> SimpleResponse {
        SimpleResponse::SimpleTransferError {
            id: 7,
            reason: reason.into(),
        }
    }

    #[test]
    fn a_file_goes_in_and_comes_back_in_bounded_chunks() {
        let mut guest = Fake::default();
        let file: Vec<u8> = (0..40_000_u32).flat_map(u32::to_le_bytes).collect();
        let mut requests = vec![hello(), put("/f", file.len() as u64)];
        requests.extend(file.chunks(MAX_CHUNK).map(chunk));
        requests.extend([end(&file), get("/f"), put("/empty", 0), end(b""), get("/f")]);
        let (result, replies) = replies(&mut guest, &requests);
        assert_eq!(result, Ok(()));
        let mut expected = vec![ack(), done(&file)];
        expected.extend(
            file.chunks(MAX_CHUNK)
                .map(|data| SimpleResponse::SimpleGetChunk {
                    id: 7,
                    data: Chunk(data.into()),
                }),
        );
        expected.extend([done(&file), done(b""), done(b"")]);
        assert_eq!(replies, expected);
    }

    #[test]
    fn a_refused_put_is_drained_and_the_session_goes_on() {
        let climbing = "guest_path must be the absolute path of a file, without ..";
        let give_up = SimpleRequest::SimplePutFinish {
            id: 7,
            sha256: None,
        };
        for (case, reason) in [
            // Refused before the first chunk, which still has to be read.
            (vec![put("etc/f", 2), chunk(b"ab"), end(b"ab")], climbing),
            (vec![put("/a/../f", 2), chunk(b"ab"), end(b"ab")], climbing),
            (
                vec![put("/f", MAX_TRANSFER_BYTES + 1), chunk(b"ab"), end(b"ab")],
                "the file is larger than 64 MiB",
            ),
            (vec![put("/f", 2), chunk(b"ab"), end(b"xy")], "not whole"),
            (vec![put("/f", 3), chunk(b"ab"), end(b"ab")], "not whole"),
            (vec![put("/f", 2), end(b"")], "not whole"),
            (
                vec![put("/f", 2), chunk(b"abc"), chunk(b"ab"), end(b"ab")],
                "not whole",
            ),
            (
                vec![put("/f", 2), chunk(b"ab"), chunk(b"c"), end(b"abc")],
                "not whole",
            ),
            (vec![put("/f", 2), chunk(b"ab"), give_up], "not whole"),
        ] {
            let mut guest = Fake::default();
            let mut requests = vec![hello()];
            requests.extend(case);
            requests.extend([put("/f", 1), chunk(b"z"), end(b"z")]);
            assert_eq!(
                replies(&mut guest, &requests),
                (Ok(()), vec![ack(), refused(reason), done(b"z")]),
                "{requests:?}"
            );
            assert_eq!(guest.file.as_deref(), Some(&b"z"[..]));
        }
        // A refusal without reading anything, with an overlong reason.
        let mut guest = Fake {
            fail: true,
            ..Fake::default()
        };
        let requests = [hello(), put("/f", 2), chunk(b"ab"), end(b"ab"), get("/f")];
        assert_eq!(
            replies(&mut guest, &requests),
            (
                Ok(()),
                vec![ack(), refused(&"no".repeat(256)), refused("no file")]
            )
        );
    }

    #[test]
    fn a_failed_get_is_an_error_even_after_its_chunks() {
        let mut guest = Fake {
            file: Some(b"ab".into()),
            fail: true,
            ..Fake::default()
        };
        let (result, replies) = replies(&mut guest, &[hello(), get("/f"), get("/../f")]);
        assert_eq!((result, replies.len()), (Ok(()), 4));
        assert_eq!(replies[2], refused("lost it"));
        assert!(matches!(
            replies[3],
            SimpleResponse::SimpleTransferError { .. }
        ));
    }

    #[test]
    fn frames_out_of_place_end_the_session() {
        let other = SimpleRequest::SimplePutChunk {
            id: 8,
            data: Chunk(b"ab".into()),
        };
        for (requests, error) in [
            (vec![chunk(b"ab")], ProtocolError::UnexpectedRequest),
            (vec![end(b"")], ProtocolError::UnexpectedRequest),
            (vec![put("/f", 2), other], ProtocolError::UnexpectedRequest),
            (
                vec![put("/f", 2), chunk(b"a"), script("id", 1)],
                ProtocolError::UnexpectedRequest,
            ),
            (
                vec![put("/f", 2), chunk(b"a")],
                ProtocolError::TruncatedPayload,
            ),
        ] {
            let mut all = vec![hello()];
            all.extend(requests);
            let mut guest = Fake::default();
            assert_eq!(replies(&mut guest, &all), (Err(error), vec![ack()]));
            assert!(guest.ran.is_empty() && guest.file.is_none());
        }
    }

    #[test]
    fn transfer_messages_are_bounded() {
        // The largest chunk and the most escaped path fit one frame.
        let full = chunk(&vec![0xff; MAX_CHUNK]);
        let long = put(&format!("/{}", "\u{1}".repeat(MAX_GUEST_PATH - 1)), 1);
        for request in [full, long] {
            let bytes = wire(std::slice::from_ref(&request));
            assert_eq!(read_frame(&mut bytes.as_slice()), Ok(Some(request)));
        }
        for size in [0, MAX_CHUNK + 1] {
            assert_eq!(
                chunk(&vec![0; size]).validate(),
                Err(ProtocolError::InvalidFrameLength)
            );
        }
        assert!(refused(&"x".repeat(MAX_REASON + 1)).validate().is_err());

        for (path, ok) in [
            ("/f", true),
            ("/a/b/.c", true),
            ("/a/..b/c..", true),
            ("", false),
            ("f", false),
            ("/", false),
            ("/a/", false),
            ("/a/.", false),
            ("/a/..", false),
            ("/../a", false),
            ("/a\0b", false),
            (&"/x".repeat(MAX_GUEST_PATH / 2 + 1), false),
        ] {
            assert_eq!(valid_path(path).is_ok(), ok, "{path:?}");
        }
        let bounds = |size, mode| Put {
            id: 1,
            path: "/f".into(),
            size,
            mode,
            as_root: false,
        };
        assert!(bounds(MAX_TRANSFER_BYTES, 0o777).check().is_ok());
        assert!(bounds(MAX_TRANSFER_BYTES + 1, 0).check().is_err());
        assert!(bounds(0, 0o1000).check().is_err());
        let SimpleRequest::SimpleGet(mut request) = get("/f") else {
            unreachable!()
        };
        assert!(request.check().is_ok());
        request.max_bytes += 1;
        assert!(request.check().is_err());
    }

    #[test]
    fn neither_protocol_accepts_the_others_transfers() {
        for bytes in [
            wire(&[put("/f", 2)]),
            wire(&[chunk(b"a")]),
            wire(&[get("/f")]),
        ] {
            assert_eq!(
                read_frame::<Request>(&mut bytes.as_slice()).err(),
                Some(ProtocolError::InvalidJson)
            );
        }
        for bytes in [wire(&[done(b"a")]), wire(&[refused("no")])] {
            assert_eq!(
                read_frame::<Response>(&mut bytes.as_slice()).err(),
                Some(ProtocolError::InvalidJson)
            );
        }
        let extra =
            br#"{"type":"SimpleGet","id":1,"path":"/f","max_bytes":1,"as_root":true,"x":1}"#;
        let mut bytes = u32::try_from(extra.len()).unwrap().to_be_bytes().to_vec();
        bytes.extend(extra);
        assert_eq!(
            read_frame::<SimpleRequest>(&mut bytes.as_slice()),
            Err(ProtocolError::InvalidJson)
        );
    }
}
