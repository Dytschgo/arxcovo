//! The wire protocol of simple VM mode (ADR 0105), used only between
//! `arx-guest serve-simple-virtio` and simple mode's host side.
//!
//! It shares guest v1's frame codec and nothing else. Every tag starts with
//! `Simple`, so each side of one protocol refuses the other's frames.
//!
//! Requests are processed serially and the first must be a `SimpleHello`. A
//! script's output does not travel here: it goes to two further virtio ports.

use std::io::{Read, Write};

use serde::{Deserialize, Serialize};

use crate::protocol::{Message, ProtocolError, ScriptStatus, private, read_frame, write_frame};
use crate::session::ScriptOutcome;

pub const PROTOCOL_VERSION: u32 = 1;
pub const MAX_SCRIPT: usize = 4096;
pub const MIN_TIMEOUT_S: u32 = 1;
pub const MAX_TIMEOUT_S: u32 = 1800;
pub const STDOUT_PORT: &str = "org.arxcovo.simple.stdout.0";
pub const STDERR_PORT: &str = "org.arxcovo.simple.stderr.0";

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

/// Serves one connection until clean EOF or the first error. An error from
/// `run` means the script may not be contained; it ends the connection
/// without a result.
///
/// # Errors
///
/// Returns a [`ProtocolError`] if the handshake is missing, a frame cannot be
/// processed, or `run` fails.
pub fn serve(
    mut reader: impl Read,
    mut writer: impl Write,
    mut run: impl FnMut(SimpleScript<'_>) -> std::io::Result<ScriptOutcome>,
) -> Result<(), ProtocolError> {
    let mut greeted = false;
    while let Some(request) = read_frame(&mut reader)? {
        let response = match request {
            SimpleRequest::SimpleHello { version, challenge } => {
                greeted = true;
                SimpleResponse::SimpleHelloAck { version, challenge }
            }
            SimpleRequest::SimpleRunScript { .. } if !greeted => {
                return Err(ProtocolError::ExpectedHello);
            }
            SimpleRequest::SimpleRunScript {
                id,
                script,
                timeout_s,
                as_root,
            } => {
                let (status, exit_code) = match run(SimpleScript {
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

    #[test]
    fn a_session_greets_first_and_ends_without_a_result_on_failure() {
        let mut ran = Vec::new();
        let mut serve_with = |requests: &[SimpleRequest], fail: bool| {
            let mut replies = Vec::new();
            let result = serve(wire(requests).as_slice(), &mut replies, |request| {
                ran.push((
                    request.script.to_owned(),
                    request.timeout_s,
                    request.as_root,
                ));
                if fail {
                    Err(std::io::ErrorKind::TimedOut.into())
                } else {
                    Ok(ScriptOutcome::Exited { exit_code: 3 })
                }
            });
            (result, replies)
        };
        let ack = SimpleResponse::SimpleHelloAck {
            version: PROTOCOL_VERSION,
            challenge: CHALLENGE.into(),
        };

        let (result, replies) = serve_with(&[script("id", 5)], false);
        assert_eq!(result, Err(ProtocolError::ExpectedHello));
        assert!(replies.is_empty());

        let (result, replies) = serve_with(&[hello(), script("id", 1800)], false);
        assert_eq!(result, Ok(()));
        let exited = SimpleResponse::SimpleScriptResult {
            id: 7,
            status: ScriptStatus::Exited,
            exit_code: Some(3),
        };
        assert_eq!(replies, wire(&[ack.clone(), exited]));

        let (result, replies) = serve_with(&[hello(), script("id", 1)], true);
        assert_eq!(result, Err(ProtocolError::Io(std::io::ErrorKind::TimedOut)));
        assert_eq!(replies, wire(&[ack]));
        assert_eq!(
            ran,
            [("id".to_owned(), 1800, true), ("id".to_owned(), 1, true)]
        );
    }
}
