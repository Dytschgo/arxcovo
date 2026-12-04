use std::io::{self, Cursor, Read};

use arx_guest::{
    MAX_FRAME, MAX_SCRIPT, MAX_TIMEOUT_S, MIN_TIMEOUT_S, PROTOCOL_VERSION, ProtocolError, Request,
    Response, ScriptExecution, ScriptExecutor, ScriptOutcome, ScriptStatus, read_frame, serve,
    write_frame,
};

const CHALLENGE: &str = "0123456789abcdef0123456789abcdef";
const HELLO: &[u8] =
    br#"{"type":"Hello","version":1,"challenge":"0123456789abcdef0123456789abcdef"}"#;
const WRONG_VERSION_HELLO: &[u8] =
    br#"{"type":"Hello","version":2,"challenge":"0123456789abcdef0123456789abcdef"}"#;
const PING: &[u8] = br#"{"type":"Ping","id":1}"#;

fn frame(payload: &[u8]) -> Vec<u8> {
    let mut bytes = (u32::try_from(payload.len()).expect("length fits in u32"))
        .to_be_bytes()
        .to_vec();
    bytes.extend_from_slice(payload);
    bytes
}

fn run_script(id: u32, script: &str, timeout_s: u32) -> Request {
    Request::RunScript {
        id,
        script: script.to_owned(),
        timeout_s,
    }
}

struct NoScripts;

impl ScriptExecutor for NoScripts {
    fn script_execution(&self) -> ScriptExecution {
        ScriptExecution::Unavailable
    }

    fn run_script(&mut self, _script: &str, _timeout_s: u32) -> ScriptOutcome {
        panic!("the session dispatched an unexpected script");
    }
}

struct OneByte<R>(R);

impl<R: Read> Read for OneByte<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let len = buf.len().min(1);
        self.0.read(&mut buf[..len])
    }
}

#[test]
fn reads_fragmented_frames_and_clean_eof() {
    let mut bytes = frame(HELLO);
    bytes.extend(frame(PING));
    let mut reader = OneByte(bytes.as_slice());
    assert!(matches!(
        read_frame(&mut reader),
        Ok(Some(Request::Hello { version: PROTOCOL_VERSION, challenge })) if challenge == CHALLENGE
    ));
    assert!(matches!(
        read_frame(&mut reader),
        Ok(Some(Request::Ping { id: 1 }))
    ));
    assert!(matches!(read_frame::<Request>(&mut reader), Ok(None)));
}

#[test]
fn hello_and_ping_encode_to_golden_bytes() {
    for (request, expected) in [
        (
            Request::Hello {
                version: PROTOCOL_VERSION,
                challenge: CHALLENGE.to_owned(),
            },
            HELLO,
        ),
        (Request::Ping { id: 1 }, PING),
    ] {
        let mut bytes = Vec::new();
        write_frame(&mut bytes, &request).unwrap();
        assert_eq!(bytes, frame(expected));
    }
}

#[test]
fn preserves_transport_reported_unexpected_eof() {
    struct UnexpectedEof;

    impl Read for UnexpectedEof {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::ErrorKind::UnexpectedEof.into())
        }
    }

    let ping = frame(PING);
    for received in [0, 2, 5] {
        let mut reader = (&ping[..received]).chain(UnexpectedEof);
        assert!(matches!(
            read_frame::<Request>(&mut reader),
            Err(ProtocolError::Io(io::ErrorKind::UnexpectedEof))
        ));
    }
}

#[test]
fn retries_an_interrupted_read_at_a_frame_boundary() {
    struct InterruptedOnce<'a> {
        remaining: &'a [u8],
        interrupted: bool,
    }

    impl Read for InterruptedOnce<'_> {
        fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
            if !self.interrupted {
                self.interrupted = true;
                return Err(io::ErrorKind::Interrupted.into());
            }
            self.remaining.read(bytes)
        }
    }

    let ping = frame(PING);
    let mut reader = InterruptedOnce {
        remaining: &ping,
        interrupted: false,
    };
    assert!(matches!(
        read_frame(&mut reader),
        Ok(Some(Request::Ping { id: 1 }))
    ));
}

#[test]
fn distinguishes_truncated_prefix_from_truncated_payload() {
    let bytes = frame(PING);
    for len in 1..bytes.len() {
        let error = if len < 4 {
            ProtocolError::TruncatedPrefix
        } else {
            ProtocolError::TruncatedPayload
        };
        assert!(matches!(
            read_frame::<Request>(&mut &bytes[..len]),
            Err(err) if err == error
        ));
    }
}

#[test]
fn rejects_invalid_lengths_before_reading_payload() {
    struct PrefixOnly<'a>(&'a [u8]);

    impl Read for PrefixOnly<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            assert!(!self.0.is_empty(), "read attempted past the prefix");
            self.0.read(buf)
        }
    }

    assert_eq!(MAX_FRAME, 32_768);
    for len in [0, 32_769, u32::MAX] {
        let prefix = len.to_be_bytes();
        let mut reader = PrefixOnly(&prefix);
        assert!(matches!(
            read_frame::<Request>(&mut reader),
            Err(ProtocolError::InvalidFrameLength)
        ));
        assert!(reader.0.is_empty());
    }
}

#[test]
fn accepts_a_frame_at_the_exact_size_limit() {
    let mut payload = PING.to_vec();
    payload.resize(MAX_FRAME, b' ');
    assert!(matches!(
        read_frame(&mut frame(&payload).as_slice()),
        Ok(Some(Request::Ping { id: 1 }))
    ));
}

#[test]
fn rejects_invalid_utf8() {
    let bytes = frame(b"{\"type\":\"RunScript\",\"id\":1,\"script\":\"\xff\",\"timeout_s\":1}");
    assert!(matches!(
        read_frame::<Request>(&mut bytes.as_slice()),
        Err(ProtocolError::InvalidUtf8)
    ));
}

#[test]
fn rejects_invalid_json_and_non_object_messages() {
    for payload in [
        &b"{"[..],
        b"[]",
        b"null",
        b"{\"type\":\"Ping\",\"id\":1}{\"type\":\"Ping\",\"id\":2}",
    ] {
        assert!(matches!(
            read_frame::<Request>(&mut frame(payload).as_slice()),
            Err(ProtocolError::InvalidJson)
        ));
    }
}

#[test]
fn rejects_unknown_missing_and_duplicate_fields_and_tags() {
    for payload in [
        &br#"{"type":"Ping","id":1,"extra":true}"#[..],
        br#"{"type":"Ping","id":1,"id":2}"#,
        br#"{"type":"Ping","type":"Ping","id":1}"#,
        br#"{"type":"Ping"}"#,
        br#"{"type":"ping","id":1}"#,
        br#"{"type":1,"id":1}"#,
        br#"{"type":"RunScript","id":1,"script":"hello","timeout_s":1.0}"#,
        br#"{"Ping":{"id":1}}"#,
        br#"{"type":"Ping","id":"1"}"#,
    ] {
        assert!(matches!(
            read_frame::<Request>(&mut frame(payload).as_slice()),
            Err(ProtocolError::InvalidJson)
        ));
    }
    for payload in [
        &br#"{"type":"Pong","id":1,"extra":true}"#[..],
        br#"{"type":"ScriptResult","id":1,"status":"Unknown"}"#,
        br#"{"type":"ScriptResult","id":1,"status":{"Unavailable":null}}"#,
        br#"{"type":"ScriptResult","id":1,"status":"Unavailable","stdout":"hello"}"#,
        br#"{"type":"HelloAck","version":1,"challenge":"0123456789abcdef0123456789abcdef"}"#,
        br#"{"type":"HelloAck","version":1,"challenge":"0123456789abcdef0123456789abcdef","script_execution":"maybe"}"#,
        br#"{"type":"HelloAck","version":1,"challenge":"0123456789abcdef0123456789abcdef","script_execution":{"available":null}}"#,
    ] {
        assert!(matches!(
            read_frame::<Response>(&mut frame(payload).as_slice()),
            Err(ProtocolError::InvalidJson)
        ));
    }
}

#[test]
fn both_codecs_enforce_the_exact_wire_version() {
    let request = Request::Hello {
        version: 2,
        challenge: CHALLENGE.to_owned(),
    };
    let response = Response::HelloAck {
        version: 2,
        challenge: CHALLENGE.to_owned(),
        script_execution: ScriptExecution::Unavailable,
    };
    let mut bytes = Vec::new();
    assert_eq!(
        write_frame(&mut bytes, &request),
        Err(ProtocolError::UnsupportedVersion)
    );
    assert_eq!(
        write_frame(&mut bytes, &response),
        Err(ProtocolError::UnsupportedVersion)
    );
    assert!(bytes.is_empty());
    let ack = br#"{"type":"HelloAck","version":2,"challenge":"0123456789abcdef0123456789abcdef","script_execution":"unavailable"}"#;
    assert!(matches!(
        read_frame::<Response>(&mut frame(ack).as_slice()),
        Err(ProtocolError::UnsupportedVersion)
    ));
}

#[test]
fn requires_a_valid_hello_before_any_other_request() {
    for (request, expected) in [
        (frame(PING), ProtocolError::ExpectedHello),
        (
            frame(br#"{"type":"RunScript","id":1,"script":"echo hello","timeout_s":1}"#),
            ProtocolError::ExpectedHello,
        ),
        (
            frame(WRONG_VERSION_HELLO),
            ProtocolError::UnsupportedVersion,
        ),
    ] {
        let mut responses = Vec::new();
        assert_eq!(
            serve(request.as_slice(), &mut responses, &mut NoScripts),
            Err(expected)
        );
        assert!(responses.is_empty());
    }
}

#[test]
fn rejects_bad_challenges_without_acknowledging() {
    for challenge in [
        "0123456789ABCDEF0123456789ABCDEF",
        "0123456789abcdef0123456789abcde",
        "0123456789abcdef0123456789abcdeg",
    ] {
        let payload = format!(r#"{{"type":"Hello","version":1,"challenge":"{challenge}"}}"#);
        let mut responses = Vec::new();
        assert_eq!(
            serve(
                frame(payload.as_bytes()).as_slice(),
                &mut responses,
                &mut NoScripts
            ),
            Err(ProtocolError::InvalidChallenge)
        );
        assert!(responses.is_empty());
        let hello = Request::Hello {
            version: PROTOCOL_VERSION,
            challenge: challenge.to_owned(),
        };
        assert_eq!(
            write_frame(&mut responses, &hello),
            Err(ProtocolError::InvalidChallenge)
        );
        assert!(responses.is_empty());
    }
}

fn assert_closes_after_hello(next_frame: &[u8], expected: ProtocolError) {
    let mut bytes = frame(HELLO);
    bytes.extend_from_slice(next_frame);
    let closed_at = bytes.len() as u64;
    bytes.extend(frame(PING));
    let mut reader = Cursor::new(bytes);
    let mut responses = Vec::new();
    assert_eq!(
        serve(&mut reader, &mut responses, &mut NoScripts),
        Err(expected)
    );
    assert_eq!(reader.position(), closed_at);
    let mut output = responses.as_slice();
    assert!(matches!(
        read_frame(&mut output),
        Ok(Some(Response::HelloAck {
            version: PROTOCOL_VERSION,
            challenge,
            script_execution: ScriptExecution::Unavailable,
        })) if challenge == CHALLENGE
    ));
    assert!(output.is_empty());
}

#[test]
fn rejects_an_unsupported_version_after_hello() {
    assert_closes_after_hello(
        &frame(WRONG_VERSION_HELLO),
        ProtocolError::UnsupportedVersion,
    );
}

#[test]
fn enforces_the_frame_limit_after_hello() {
    assert_closes_after_hello(
        &(u32::try_from(MAX_FRAME).expect("frame limit fits in u32") + 1).to_be_bytes(),
        ProtocolError::InvalidFrameLength,
    );
}

#[test]
fn rejects_an_unsolicited_response_after_hello() {
    assert_closes_after_hello(
        &frame(br#"{"type":"Pong","id":1}"#),
        ProtocolError::InvalidJson,
    );
}

#[test]
fn session_propagates_truncated_frames_after_the_handshake() {
    let ping = frame(PING);
    for (tail, error) in [
        (&ping[..2], ProtocolError::TruncatedPrefix),
        (&ping[..ping.len() - 1], ProtocolError::TruncatedPayload),
    ] {
        let mut requests = frame(HELLO);
        requests.extend_from_slice(tail);
        assert_eq!(
            serve(requests.as_slice(), io::sink(), &mut NoScripts),
            Err(error)
        );
    }
}

#[test]
fn rejects_zero_ids() {
    assert_closes_after_hello(
        &frame(br#"{"type":"Ping","id":0}"#),
        ProtocolError::InvalidId,
    );
    assert_closes_after_hello(
        &frame(br#"{"type":"RunScript","id":0,"script":"echo hello","timeout_s":1}"#),
        ProtocolError::InvalidId,
    );
    let mut bytes = Vec::new();
    assert_eq!(
        write_frame(&mut bytes, &Request::Ping { id: 0 }),
        Err(ProtocolError::InvalidId)
    );
    assert_eq!(
        write_frame(&mut bytes, &Response::Pong { id: 0 }),
        Err(ProtocolError::InvalidId)
    );
    assert!(bytes.is_empty());
}

#[test]
fn rejects_invalid_scripts_before_dispatch() {
    assert_eq!(MAX_SCRIPT, 4096);
    let too_long = format!("{}x", "é".repeat(2048));
    for (request, expected) in [
        (
            run_script(1, "", MIN_TIMEOUT_S),
            ProtocolError::InvalidScriptLength,
        ),
        (
            run_script(1, &too_long, MIN_TIMEOUT_S),
            ProtocolError::InvalidScriptLength,
        ),
        (
            run_script(1, "echo hello", 0),
            ProtocolError::InvalidTimeout,
        ),
        (
            run_script(1, "echo hello", 121),
            ProtocolError::InvalidTimeout,
        ),
        (run_script(1, "echo\0hello", 1), ProtocolError::EmbeddedNul),
    ] {
        let payload = serde_json::to_vec(&request).unwrap();
        assert_closes_after_hello(&frame(&payload), expected);
        let mut bytes = Vec::new();
        assert_eq!(write_frame(&mut bytes, &request), Err(expected));
        assert!(bytes.is_empty());
    }
}

#[test]
fn accepts_the_maximum_decoded_script_even_with_worst_case_json_escaping() {
    let script = "\x01".repeat(4096);
    let request = run_script(u32::MAX, &script, 120);
    let payload = format!(
        r#"{{"type":"RunScript","id":4294967295,"script":"{}","timeout_s":120}}"#,
        r"\u0001".repeat(4096)
    );
    let mut bytes = Vec::new();
    write_frame(&mut bytes, &request).unwrap();
    assert_eq!(bytes, frame(payload.as_bytes()));
    assert!(matches!(
        read_frame::<Request>(&mut bytes.as_slice()),
        Ok(Some(decoded)) if decoded == request
    ));
}

#[test]
fn validates_the_exit_code_invariant_on_read_and_write() {
    for (status, exit_code) in [
        (ScriptStatus::Exited, None),
        (ScriptStatus::Unavailable, Some(7)),
        (ScriptStatus::TimedOut, Some(7)),
        (ScriptStatus::LaunchFailed, Some(7)),
        (ScriptStatus::Terminated, Some(7)),
    ] {
        let mut bytes = Vec::new();
        let invalid = Response::ScriptResult {
            id: 1,
            status,
            exit_code,
        };
        assert_eq!(
            write_frame(&mut bytes, &invalid),
            Err(ProtocolError::InvalidExitCode)
        );
        assert!(bytes.is_empty());
        let payload = serde_json::to_vec(&invalid).unwrap();
        assert!(matches!(
            read_frame::<Response>(&mut frame(&payload).as_slice()),
            Err(ProtocolError::InvalidExitCode)
        ));
    }
    for (status, code) in [
        ("Exited", "null"),
        ("Exited", "-1"),
        ("Exited", "4294967296"),
        ("Exited", "\"0\""),
        ("Unavailable", "null"),
    ] {
        let payload =
            format!(r#"{{"type":"ScriptResult","id":1,"status":"{status}","exit_code":{code}}}"#);
        assert!(matches!(
            read_frame::<Response>(&mut frame(payload.as_bytes()).as_slice()),
            Err(ProtocolError::InvalidJson)
        ));
    }
}

#[test]
fn reports_errors_without_input_or_io_details() {
    struct BrokenReader;
    impl Read for BrokenReader {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("private I/O detail"))
        }
    }

    let payload = br#"{"type":"Ping","private field":"private script text"}"#;
    let Err(message_error) = read_frame::<Request>(&mut frame(payload).as_slice()) else {
        panic!("invalid request accepted");
    };
    let Err(io_error) = read_frame::<Request>(&mut BrokenReader) else {
        panic!("read unexpectedly succeeded");
    };

    assert_eq!(message_error, ProtocolError::InvalidJson);
    assert_eq!(io_error, ProtocolError::Io(io::ErrorKind::Other));
    for error in [message_error, io_error] {
        assert!(!format!("{error:?} {error}").contains("private"));
    }
}

struct Executor<'a> {
    script: &'a str,
    calls: std::slice::Iter<'a, (u32, ScriptOutcome)>,
}

impl ScriptExecutor for Executor<'_> {
    fn script_execution(&self) -> ScriptExecution {
        ScriptExecution::Available
    }

    fn run_script(&mut self, script: &str, timeout_s: u32) -> ScriptOutcome {
        assert_eq!(script, self.script);
        let &(expected_timeout, outcome) = self.calls.next().expect("unexpected script");
        assert_eq!(timeout_s, expected_timeout);
        outcome
    }
}

#[test]
fn resets_on_hello_before_and_after_a_script() {
    let next_challenge = "11111111111111111111111111111111";
    let final_challenge = "22222222222222222222222222222222";
    let hello = |challenge: &str| Request::Hello {
        version: PROTOCOL_VERSION,
        challenge: challenge.to_owned(),
    };
    let script = "echo hello";
    let calls = [
        (MIN_TIMEOUT_S, ScriptOutcome::Exited { exit_code: 7 }),
        (MAX_TIMEOUT_S, ScriptOutcome::Exited { exit_code: 0 }),
    ];
    let mut executor = Executor {
        script,
        calls: calls.iter(),
    };
    let mut requests = Vec::new();
    for request in [
        hello(CHALLENGE),
        hello(next_challenge),
        run_script(1, script, MIN_TIMEOUT_S),
        hello(final_challenge),
        run_script(1, script, MAX_TIMEOUT_S),
    ] {
        write_frame(&mut requests, &request).unwrap();
    }
    let mut responses = Vec::new();
    serve(requests.as_slice(), &mut responses, &mut executor).unwrap();
    assert_eq!(executor.calls.len(), 0);

    let ack = |challenge: &str| Response::HelloAck {
        version: PROTOCOL_VERSION,
        challenge: challenge.to_owned(),
        script_execution: ScriptExecution::Available,
    };
    let script_result = |exit_code| Response::ScriptResult {
        id: 1,
        status: ScriptStatus::Exited,
        exit_code: Some(exit_code),
    };
    let mut output = responses.as_slice();
    for expected in [
        ack(CHALLENGE),
        ack(next_challenge),
        script_result(7),
        ack(final_challenge),
        script_result(0),
    ] {
        assert!(
            matches!(read_frame::<Response>(&mut output), Ok(Some(actual)) if actual == expected)
        );
    }
    assert!(output.is_empty());
}

#[test]
fn keeps_serving_after_many_hellos() {
    let script = "echo hello";
    let calls = [(MIN_TIMEOUT_S, ScriptOutcome::Exited { exit_code: 0 })];
    let mut executor = Executor {
        script,
        calls: calls.iter(),
    };
    let mut requests = Vec::new();
    for nonce in 0..1024 {
        write_frame(
            &mut requests,
            &Request::Hello {
                version: PROTOCOL_VERSION,
                challenge: format!("{nonce:032x}"),
            },
        )
        .unwrap();
    }
    write_frame(&mut requests, &run_script(1, script, MIN_TIMEOUT_S)).unwrap();
    serve(requests.as_slice(), io::sink(), &mut executor).unwrap();
    assert_eq!(executor.calls.len(), 0);
}

#[test]
fn dispatches_valid_scripts_and_returns_all_executor_statuses_in_order() {
    let calls = [
        (
            MIN_TIMEOUT_S,
            ScriptOutcome::Exited {
                exit_code: u32::MAX,
            },
        ),
        (MAX_TIMEOUT_S, ScriptOutcome::Unavailable),
        (MAX_TIMEOUT_S, ScriptOutcome::TimedOut),
        (MAX_TIMEOUT_S, ScriptOutcome::LaunchFailed),
        (MAX_TIMEOUT_S, ScriptOutcome::Terminated),
    ];
    let script = "é".repeat(2048);
    let mut executor = Executor {
        script: &script,
        calls: calls.iter(),
    };
    let mut requests = frame(HELLO);
    for (id, (timeout, _)) in (1..).zip(calls) {
        write_frame(&mut requests, &run_script(id, &script, timeout)).unwrap();
    }
    let mut responses = Vec::new();
    serve(requests.as_slice(), &mut responses, &mut executor).unwrap();
    assert_eq!(executor.calls.len(), 0);

    let fixtures = [
        r#"{"type":"HelloAck","version":1,"challenge":"0123456789abcdef0123456789abcdef","script_execution":"available"}"#,
        r#"{"type":"ScriptResult","id":1,"status":"Exited","exit_code":4294967295}"#,
        r#"{"type":"ScriptResult","id":2,"status":"Unavailable"}"#,
        r#"{"type":"ScriptResult","id":3,"status":"TimedOut"}"#,
        r#"{"type":"ScriptResult","id":4,"status":"LaunchFailed"}"#,
        r#"{"type":"ScriptResult","id":5,"status":"Terminated"}"#,
    ];
    let mut reader = responses.as_slice();
    let mut golden = Vec::new();
    for fixture in fixtures {
        let bytes = frame(fixture.as_bytes());
        let expected = read_frame::<Response>(&mut bytes.as_slice())
            .unwrap()
            .unwrap();
        assert!(
            matches!(read_frame::<Response>(&mut reader), Ok(Some(decoded)) if decoded == expected)
        );
        golden.extend(bytes);
    }
    assert!(matches!(read_frame::<Response>(&mut reader), Ok(None)));
    assert_eq!(responses, golden);
}

mod compose_session {
    use std::time::Duration;

    use arx_guest::compose::{
        COMPOSE_CAPABILITIES, COMPOSE_PROTOCOL_VERSION, Clock, CommandRunner, ComposeRequest,
        ComposeResponse, ComposeService, ComposeStore, Invocation, RejectCode, RunResult,
        STAGE_CHUNK, SecretFileWitness, SecretMatch, SecretText, StoreError, encode_base64,
    };
    use arx_guest::serve_with_compose;

    use super::*;

    const COMPOSE_HELLO: &[u8] = br#"{"type":"ComposeHello","version":3,"challenge":"0123456789abcdef0123456789abcdef","generation":7,"capabilities":["backup","lifecycle","logs","manifest","secrets","status"]}"#;
    const COMPOSE_HELLO_ACK: &[u8] = br#"{"type":"ComposeHelloAck","version":3,"challenge":"0123456789abcdef0123456789abcdef","generation":7,"capabilities":["backup","lifecycle","logs","manifest","secrets","status"],"cleared_staging":0,"ambiguous_operations":0}"#;
    const STATUS: &[u8] = br#"{"type":"ComposeStatus","id":3,"project_id":"calm-life"}"#;
    const SCRIPT: &[u8] = br#"{"type":"RunScript","id":2,"script":"echo hello","timeout_s":1}"#;
    const DIGEST: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    struct NoEngine;

    impl CommandRunner for NoEngine {
        fn run(&mut self, _: &Invocation) -> RunResult {
            panic!("the session reached the engine");
        }

        fn probe_http(&mut self, _: u16, _: &str) -> bool {
            false
        }

        fn pause(&mut self, _: Duration) {}
    }

    #[derive(Default)]
    struct NoStore {
        checkpoint: Option<Vec<u8>>,
        installs: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    impl ComposeStore for NoStore {
        fn load_state(&mut self) -> Result<Option<Vec<u8>>, StoreError> {
            Ok(self.checkpoint.clone())
        }

        fn install_routes(
            &mut self,
            table: &arx_guest::compose::routing::RoutingTable,
        ) -> Result<(), StoreError> {
            assert_eq!(table.routes()[0].service, "api");
            self.installs
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }

        fn save_state(&mut self, bytes: &[u8]) -> Result<(), StoreError> {
            self.checkpoint = Some(bytes.to_vec());
            Ok(())
        }

        fn write_revision(&mut self, _: &str, _: u64, _: &str) -> Result<(), StoreError> {
            Ok(())
        }

        fn write_rotation(&mut self, _: &str, _: u64, _: &str, _: &str) -> Result<(), StoreError> {
            Ok(())
        }

        fn write_secret(
            &mut self,
            _: &str,
            _: &str,
            _: (u32, u32),
            _: &[u8],
        ) -> Result<SecretFileWitness, StoreError> {
            panic!("an unknown project reached secret storage");
        }

        fn stat_secret(&mut self, _: &str, _: &str, _: (u32, u32)) -> Option<SecretFileWitness> {
            None
        }

        fn compare_secret(&mut self, _: &str, _: &str, _: (u32, u32), _: &[u8]) -> SecretMatch {
            SecretMatch::Missing
        }

        fn prepare_volume(&mut self, _: &str, _: (u32, u32)) -> Result<(), StoreError> {
            Ok(())
        }
    }

    struct ZeroClock;

    impl Clock for ZeroClock {
        fn now_unix(&self) -> u64 {
            0
        }
    }

    struct Fixed;

    impl ScriptExecutor for Fixed {
        fn script_execution(&self) -> ScriptExecution {
            ScriptExecution::Available
        }

        fn run_script(&mut self, _: &str, _: u32) -> ScriptOutcome {
            ScriptOutcome::Exited { exit_code: 3 }
        }
    }

    struct ScriptsUnavailable;

    impl ScriptExecutor for ScriptsUnavailable {
        fn script_execution(&self) -> ScriptExecution {
            ScriptExecution::Unavailable
        }

        fn run_script(&mut self, _: &str, _: u32) -> ScriptOutcome {
            ScriptOutcome::Unavailable
        }
    }

    struct PanicOnScript;

    impl ScriptExecutor for PanicOnScript {
        fn script_execution(&self) -> ScriptExecution {
            ScriptExecution::Available
        }

        fn run_script(&mut self, _: &str, _: u32) -> ScriptOutcome {
            panic!("compose-qualified guest dispatched a legacy script");
        }
    }

    fn service() -> ComposeService {
        ComposeService::new(
            Box::new(NoEngine),
            Box::new(NoStore::default()),
            Box::new(ZeroClock),
        )
        .unwrap()
    }

    fn frames(payloads: &[&[u8]]) -> Vec<u8> {
        payloads.iter().flat_map(|payload| frame(payload)).collect()
    }

    fn compose(input: &[u8]) -> (Result<(), ProtocolError>, Vec<u8>) {
        let mut output = Vec::new();
        let result = serve_with_compose(input, &mut output, &mut PanicOnScript, Some(&service()));
        (result, output)
    }

    #[test]
    fn route_install_checks_boot_project_and_closed_route_fields() {
        let mut request = serde_json::json!({"type":"ComposeInstallRoutes","id":4,"generation":6,
        "readiness_host":"arx-boot.invalid","zone":"example.invalid","routes":[{
            "hostname":"site.example.invalid","project_id":"app","service":"web",
            "project_slot":0,"service_index":0,"route_slot":0
        }]});
        for (generation, code) in [
            (6, RejectCode::GenerationMismatch),
            (7, RejectCode::UnknownProject),
        ] {
            request["generation"] = generation.into();
            let (result, out) = compose(&frames(&[
                COMPOSE_HELLO,
                &serde_json::to_vec(&request).unwrap(),
            ]));
            result.unwrap();
            let mut frames = out.as_slice();
            assert!(matches!(
                read_frame::<ComposeResponse>(&mut frames),
                Ok(Some(ComposeResponse::ComposeHelloAck { .. }))
            ));
            assert!(
                matches!(read_frame::<ComposeResponse>(&mut frames),Ok(Some(ComposeResponse::ComposeRejected{id:4,code:actual,..})) if code == actual)
            );
        }
        request["routes"][0]["port"] = 1234.into();
        assert!(
            compose(&frames(&[
                COMPOSE_HELLO,
                &serde_json::to_vec(&request).unwrap()
            ]))
            .0
            .is_err()
        );
    }

    #[test]
    fn route_install_reaches_store_only_for_the_committed_service_slot() {
        use serde_json::json;
        let checkpoint = json!({"version":2,"projects":{"app":{
            "slot":0,"desired":"started","committed":{"revision":1,"digest":"a".repeat(64),
            "manifest":{"schema":1,"project_id":"app","volumes":[],"secrets":[],
            "services":[{"name":"api","image":format!("example.invalid/app@sha256:{}","e".repeat(64)),
             "platform":"linux/amd64","uid":1000,"gid":1000,"http_port":8080,"health_path":"/health",
             "read_only_rootfs":true,"environment":[],"mounts":[],"secrets":[],
             "limits":{"cpu_millis":500,"memory_mib":256,"pids":32}}]}},
             "previous":null,"pending":null,"last_rendered":1,"recovery_required":false,"observed":[]}},
             "volumes":{},"operations":[],"tombstones":[],"secret_bindings":{},"pending_epochs":{},"log":[],"next_log_seq":1});
        let store = NoStore {
            checkpoint: Some(serde_json::to_vec(&checkpoint).unwrap()),
            ..Default::default()
        };
        let installs = store.installs.clone();
        let svc =
            ComposeService::new(Box::new(NoEngine), Box::new(store), Box::new(ZeroClock)).unwrap();
        let mut request = json!({"type":"ComposeInstallRoutes","id":9,"generation":7,
            "readiness_host":"arx-boot.invalid","zone":"example.invalid","routes":[{
            "hostname":"api.example.invalid","project_id":"app","service":"web",
            "project_slot":0,"service_index":0,"route_slot":0}]});
        for (service, expected) in [("web", false), ("api", true)] {
            request["routes"][0]["service"] = service.into();
            let bytes = frames(&[COMPOSE_HELLO, &serde_json::to_vec(&request).unwrap()]);
            let mut out = Vec::new();
            serve_with_compose(bytes.as_slice(), &mut out, &mut PanicOnScript, Some(&svc)).unwrap();
            let mut frames = out.as_slice();
            let _ = read_frame::<ComposeResponse>(&mut frames).unwrap();
            let ack = read_frame::<ComposeResponse>(&mut frames).unwrap().unwrap();
            if expected {
                assert_eq!(
                    ack,
                    ComposeResponse::ComposeRoutesInstalled {
                        id: 9,
                        generation: 7
                    }
                );
            } else {
                assert!(matches!(
                    ack,
                    ComposeResponse::ComposeRejected {
                        id: 9,
                        code: RejectCode::ProjectMismatch,
                        ..
                    }
                ));
            }
            assert_eq!(
                installs.load(std::sync::atomic::Ordering::SeqCst),
                usize::from(expected)
            );
        }
    }

    fn hello_with(edit: impl FnOnce(&mut serde_json::Value)) -> Vec<u8> {
        let mut value: serde_json::Value = serde_json::from_slice(COMPOSE_HELLO).unwrap();
        edit(&mut value);
        serde_json::to_vec(&value).unwrap()
    }

    #[test]
    fn legacy_sessions_keep_their_bytes_on_a_compose_guest() {
        let streams: Vec<Vec<u8>> = vec![
            frames(&[HELLO, PING, SCRIPT, HELLO, PING]),
            frames(&[PING]),
            frames(&[HELLO, br#"{"type":"Nope","id":1}"#]),
            frames(&[HELLO, br#"{"type":"Ping","type":"ComposeHello","id":1}"#]),
            frames(&[WRONG_VERSION_HELLO]),
            frames(&[HELLO, b"[1]"]),
            frames(&[HELLO, br#"{"type":"Ping","id":0}"#]),
            frame(HELLO)[..9].to_vec(),
        ];
        for input in &streams {
            // Non-Compose guests keep TEST/Windows bytes and scripts identically.
            let mut legacy = Vec::new();
            let legacy_result = serve(input.as_slice(), &mut legacy, &mut Fixed);
            let mut non_compose = Vec::new();
            let non_compose_result =
                serve_with_compose(input.as_slice(), &mut non_compose, &mut Fixed, None);
            assert_eq!(non_compose_result, legacy_result);
            assert_eq!(non_compose, legacy);

            // A Compose-qualified guest keeps exact legacy framing and disables
            // scripts even if a script-capable executor is supplied (design §3).
            let mut no_scripts = Vec::new();
            let no_scripts_result =
                serve(input.as_slice(), &mut no_scripts, &mut ScriptsUnavailable);
            let (compose_result, compose_bytes) = compose(input);
            assert_eq!(compose_result, no_scripts_result);
            assert_eq!(compose_bytes, no_scripts);
        }
        // A legacy guest still refuses the Compose handshake as unknown JSON.
        let mut output = Vec::new();
        assert_eq!(
            serve(frame(COMPOSE_HELLO).as_slice(), &mut output, &mut Fixed),
            Err(ProtocolError::InvalidJson)
        );
        assert!(output.is_empty());
        // Without a Compose service the dispatcher is the legacy one.
        let mut output = Vec::new();
        assert_eq!(
            serve_with_compose(
                frame(COMPOSE_HELLO).as_slice(),
                &mut output,
                &mut Fixed,
                None
            ),
            Err(ProtocolError::InvalidJson)
        );
        assert!(output.is_empty());
    }

    #[test]
    fn compose_hello_and_ack_have_golden_bytes() {
        let request = ComposeRequest::ComposeHello {
            version: COMPOSE_PROTOCOL_VERSION,
            challenge: CHALLENGE.to_owned(),
            generation: 7,
            capabilities: COMPOSE_CAPABILITIES.map(str::to_owned).to_vec(),
        };
        let mut bytes = Vec::new();
        write_frame(&mut bytes, &request).unwrap();
        assert_eq!(bytes, frame(COMPOSE_HELLO));
        assert_eq!(
            compose(&frame(COMPOSE_HELLO)),
            (Ok(()), frame(COMPOSE_HELLO_ACK))
        );
    }

    #[test]
    fn compose_handshake_is_closed_and_sessions_stay_separate() {
        let refused: Vec<(Vec<u8>, ProtocolError)> = vec![
            (
                hello_with(|v| {
                    v["capabilities"] =
                        serde_json::json!(["lifecycle", "logs", "manifest", "secrets"]);
                }),
                ProtocolError::UnsupportedCapability,
            ),
            (
                hello_with(|v| {
                    v["capabilities"]
                        .as_array_mut()
                        .unwrap()
                        .push("shell".into());
                }),
                ProtocolError::UnsupportedCapability,
            ),
            (
                hello_with(|v| v["capabilities"].as_array_mut().unwrap().reverse()),
                ProtocolError::UnsupportedCapability,
            ),
            // v1 and v2 ComposeHello are fenced off after protocol bump to v3.
            (
                hello_with(|v| v["version"] = 1.into()),
                ProtocolError::UnsupportedVersion,
            ),
            (
                hello_with(|v| v["version"] = 2.into()),
                ProtocolError::UnsupportedVersion,
            ),
            (
                hello_with(|v| v["version"] = 4.into()),
                ProtocolError::UnsupportedVersion,
            ),
            (
                hello_with(|v| v["generation"] = 0.into()),
                ProtocolError::InvalidComposeField,
            ),
            (
                hello_with(|v| v["challenge"] = "ABC".into()),
                ProtocolError::InvalidChallenge,
            ),
            (
                hello_with(|v| v["debug"] = true.into()),
                ProtocolError::InvalidJson,
            ),
            (STATUS.to_vec(), ProtocolError::ExpectedHello),
        ];
        for (payload, error) in refused {
            assert_eq!(compose(&frame(&payload)), (Err(error), Vec::new()));
        }

        // Compose requests need the Compose handshake.
        let (result, bytes) = compose(&frames(&[HELLO, STATUS]));
        assert_eq!(result, Err(ProtocolError::ExpectedComposeHello));
        let mut bytes = bytes.as_slice();
        assert!(matches!(
            read_frame::<Response>(&mut bytes),
            Ok(Some(Response::HelloAck { .. }))
        ));
        assert!(bytes.is_empty());

        // A Compose session answers Ping and refuses scripts; switching to a
        // legacy Hello on a Compose-qualified guest still keeps scripts
        // unavailable (design §3) and never dispatches to the script executor.
        let (result, bytes) = compose(&frames(&[COMPOSE_HELLO, PING, HELLO, SCRIPT]));
        assert_eq!(result, Ok(()));
        let mut expected = frame(COMPOSE_HELLO_ACK);
        expected.extend(frame(br#"{"type":"Pong","id":1}"#));
        expected.extend(frame(
            br#"{"type":"HelloAck","version":1,"challenge":"0123456789abcdef0123456789abcdef","script_execution":"unavailable"}"#,
        ));
        expected.extend(frame(
            br#"{"type":"ScriptResult","id":2,"status":"Unavailable"}"#,
        ));
        assert_eq!(bytes, expected);
        let (result, bytes) = compose(&frames(&[COMPOSE_HELLO, SCRIPT]));
        assert_eq!(result, Err(ProtocolError::UnexpectedRequest));
        assert_eq!(bytes, frame(COMPOSE_HELLO_ACK));

        // Field bounds close the connection before dispatch.
        for (payload, error) in [
            (
                &br#"{"type":"ComposeLogs","id":3,"project_id":"calm-life","cursor":0,"limit":33}"#
                    [..],
                ProtocolError::InvalidComposeField,
            ),
            (
                br#"{"type":"ComposeStatus","id":3,"project_id":"Calm_Life"}"#,
                ProtocolError::InvalidComposeField,
            ),
            (
                br#"{"type":"ComposeStatus","id":0,"project_id":"calm-life"}"#,
                ProtocolError::InvalidId,
            ),
            (
                br#"{"type":"ComposeOperation","id":3,"operation_id":"xyz"}"#,
                ProtocolError::InvalidComposeField,
            ),
        ] {
            let (result, bytes) = compose(&frames(&[COMPOSE_HELLO, payload]));
            assert_eq!(result, Err(error));
            assert_eq!(bytes, frame(COMPOSE_HELLO_ACK));
        }

        // Typed refusals keep the session open.
        let (result, bytes) = compose(&frames(&[COMPOSE_HELLO, STATUS, PING]));
        assert_eq!(result, Ok(()));
        let mut bytes = &bytes[frame(COMPOSE_HELLO_ACK).len()..];
        assert_eq!(
            read_frame::<ComposeResponse>(&mut bytes),
            Ok(Some(ComposeResponse::ComposeRejected {
                id: 3,
                code: RejectCode::UnknownProject,
                rule: None,
            }))
        );
        assert!(matches!(
            read_frame::<Response>(&mut bytes),
            Ok(Some(Response::Pong { id: 1 }))
        ));
    }

    #[test]
    fn manifest_chunks_fit_one_frame_at_the_bound() {
        let at_bound = ComposeRequest::ComposeStageChunk {
            id: 1,
            digest: "a".repeat(64),
            index: 0,
            data: encode_base64(&[0x41; STAGE_CHUNK]),
        };
        let mut bytes = Vec::new();
        write_frame(&mut bytes, &at_bound).unwrap();
        assert!(bytes.len() <= MAX_FRAME + 4);
        assert!(matches!(
            read_frame::<ComposeRequest>(&mut bytes.as_slice()),
            Ok(Some(decoded)) if decoded == at_bound
        ));
        let over = ComposeRequest::ComposeStageChunk {
            id: 1,
            digest: "a".repeat(64),
            index: 0,
            data: encode_base64(&[0x41; STAGE_CHUNK + 3]),
        };
        assert_eq!(
            write_frame(&mut Vec::new(), &over),
            Err(ProtocolError::InvalidComposeField)
        );
    }

    #[test]
    fn secret_frames_never_echo_their_bytes() {
        let canary = format!("arx-canary-{:016x}", 0x0dd_ba11_c0ff_ee00_u64);
        let encoded = encode_base64(canary.as_bytes());
        let put = |slot: &str, digest: &str| {
            serde_json::to_vec(&ComposeRequest::ComposeSecretPut {
                id: 4,
                operation_id: "0".repeat(32),
                generation: 7,
                project_id: "calm-life".to_owned(),
                digest: digest.to_owned(),
                slot: slot.to_owned(),
                epoch: 1,
                data: SecretText::new(encoded.clone()),
            })
            .unwrap()
        };
        let (result, bytes) = compose(&frames(&[COMPOSE_HELLO, &put("admin_password", DIGEST)]));
        assert_eq!(result, Ok(()));
        let text = String::from_utf8_lossy(&bytes).into_owned();
        assert!(text.contains("unknown_project"));
        let (result, _) = compose(&frames(&[COMPOSE_HELLO, &put("Bad-Slot", DIGEST)]));
        let error = result.unwrap_err();
        assert_eq!(error, ProtocolError::InvalidComposeField);
        let (bad_digest, _) = compose(&frames(&[COMPOSE_HELLO, &put("admin_password", "not-hex")]));
        assert_eq!(bad_digest, Err(ProtocolError::InvalidComposeField));
        for haystack in [text, format!("{error:?} {error}")] {
            assert!(!haystack.contains(&canary) && !haystack.contains(&encoded));
        }
    }

    #[test]
    fn escaped_secret_json_and_malformed_compose_frames_are_rejected() {
        let escaped_cases: &[&[u8]] = &[
            // Missing explicit release digest on v2 ComposeSecretPut.
            br#"{"type":"ComposeSecretPut","id":4,"operation_id":"00000000000000000000000000000000","generation":7,"project_id":"calm-life","slot":"admin_password","epoch":1,"data":"QUFBQQ=="}"#,
            // Unicode escape in Base64 secret field.
            br#"{"type":"ComposeSecretPut","id":4,"operation_id":"00000000000000000000000000000000","generation":7,"project_id":"calm-life","digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","slot":"admin_password","epoch":1,"data":"\u0041\u0041\u0041\u0041"}"#,
            // Forward-slash escape in Base64 secret field.
            br#"{"type":"ComposeSecretPut","id":4,"operation_id":"00000000000000000000000000000000","generation":7,"project_id":"calm-life","digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","slot":"admin_password","epoch":1,"data":"QUJ\/"}"#,
            // Escaped type tag on a secret frame.
            br#"{"type":"\u0043omposeSecretPut","id":4,"operation_id":"00000000000000000000000000000000","generation":7,"project_id":"calm-life","digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","slot":"admin_password","epoch":1,"data":"QUFBQQ=="}"#,
            // Secret field before type, followed by an unknown field.
            br#"{"data":"QUFBQQ==","type":"ComposeSecretPut","id":4,"operation_id":"00000000000000000000000000000000","generation":7,"project_id":"calm-life","digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","slot":"admin_password","epoch":1,"extra":true}"#,
            // Cross-variant extra field on a Compose request.
            br#"{"type":"ComposeStatus","id":3,"project_id":"calm-life","revision":1}"#,
            // Duplicate field on a Compose request.
            br#"{"type":"ComposeStatus","id":3,"id":4,"project_id":"calm-life"}"#,
        ];
        for payload in escaped_cases {
            let (result, bytes) = compose(&frames(&[COMPOSE_HELLO, payload]));
            assert_eq!(
                result,
                Err(ProtocolError::InvalidJson),
                "session accepted: {}",
                String::from_utf8_lossy(payload)
            );
            assert_eq!(bytes, frame(COMPOSE_HELLO_ACK));
            assert!(matches!(
                read_frame::<ComposeRequest>(&mut frame(payload).as_slice()),
                Err(ProtocolError::InvalidJson)
            ));
        }
        // Even direct serde_json deserialization refuses escaped SecretText.
        let escaped = r#"{"type":"ComposeSecretPut","id":4,"operation_id":"00000000000000000000000000000000","generation":7,"project_id":"calm-life","digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","slot":"admin_password","epoch":1,"data":"\u0041\u0041\u0041\u0041"}"#;
        assert!(serde_json::from_str::<ComposeRequest>(escaped).is_err());
        // Unescaped SecretText in any key order still decodes cleanly.
        let reordered = br#"{"data":"QUFBQQ==","type":"ComposeSecretPut","id":4,"operation_id":"00000000000000000000000000000000","generation":7,"project_id":"calm-life","digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","slot":"admin_password","epoch":1}"#;
        assert!(matches!(
            read_frame::<ComposeRequest>(&mut frame(reordered).as_slice()),
            Ok(Some(ComposeRequest::ComposeSecretPut { epoch: 1, .. }))
        ));
    }

    #[test]
    fn backup_frames_validate_bounds_and_reject_unsafe_fields() {
        use arx_guest::compose_backup::{
            BACKUP_CHUNK_BYTES, MAX_BACKUP_BYTES, MAX_BACKUP_CHUNKS, MAX_BACKUP_DEADLINE_S,
        };

        let op = "11111111111111111111111111111111".to_owned();
        let valid_begin = ComposeRequest::ComposeBackupBegin {
            id: 1,
            operation_id: op.clone(),
            generation: 7,
            project_id: "calm-life".to_owned(),
            volume: "data".to_owned(),
            database: "calm-life.sqlite3".to_owned(),
            max_bytes: MAX_BACKUP_BYTES,
            deadline_s: MAX_BACKUP_DEADLINE_S,
        };
        let mut wire = Vec::new();
        write_frame(&mut wire, &valid_begin).unwrap();
        assert!(read_frame::<ComposeRequest>(&mut wire.as_slice()).unwrap() == Some(valid_begin));

        // Unsafe database basenames, oversize caps, zero deadlines, and out-of-range chunks fail.
        for bad in [
            ComposeRequest::ComposeBackupBegin {
                id: 1,
                operation_id: op.clone(),
                generation: 7,
                project_id: "calm-life".to_owned(),
                volume: "data".to_owned(),
                database: "../etc/passwd".to_owned(),
                max_bytes: 4096,
                deadline_s: 30,
            },
            ComposeRequest::ComposeBackupBegin {
                id: 1,
                operation_id: op.clone(),
                generation: 7,
                project_id: "calm-life".to_owned(),
                volume: "data".to_owned(),
                database: "app.db".to_owned(),
                max_bytes: MAX_BACKUP_BYTES + 1,
                deadline_s: 30,
            },
            ComposeRequest::ComposeBackupBegin {
                id: 1,
                operation_id: op.clone(),
                generation: 7,
                project_id: "calm-life".to_owned(),
                volume: "data".to_owned(),
                database: "app.db".to_owned(),
                max_bytes: 4096,
                deadline_s: 0,
            },
            ComposeRequest::ComposeBackupChunk {
                id: 2,
                operation_id: op.clone(),
                index: MAX_BACKUP_CHUNKS,
            },
        ] {
            let mut out = Vec::new();
            assert_eq!(
                write_frame(&mut out, &bad),
                Err(ProtocolError::InvalidComposeField)
            );
        }

        // Exact 16 KiB decoded chunk fits comfortably inside MAX_FRAME (32 KiB).
        let full_chunk = ComposeResponse::ComposeBackupData {
            id: 3,
            operation_id: op,
            index: 0,
            data: encode_base64(&vec![0x5a; BACKUP_CHUNK_BYTES]),
        };
        let mut chunk_wire = Vec::new();
        write_frame(&mut chunk_wire, &full_chunk).unwrap();
        assert!(chunk_wire.len() - 4 <= MAX_FRAME);
        assert_eq!(
            read_frame::<ComposeResponse>(&mut chunk_wire.as_slice()).unwrap(),
            Some(full_chunk)
        );
    }

    #[test]
    fn compose_service_executes_sqlite_wal_backup_chunks_release_and_guards() {
        use std::collections::HashMap;
        use std::fs;
        use std::sync::{Arc, Mutex};
        use std::time::{Duration, Instant};

        use arx_guest::compose::{
            Clock, CommandRunner, ComposeService, ComposeStore, Invocation, OperationKind,
            OperationStage, OperationState, RejectCode, RunResult, SecretFileWitness, SecretMatch,
            StoreError, decode_base64_bounded, sha256_hex,
        };
        use arx_guest::compose_backup::{
            BACKUP_CHUNK_BYTES, BackupHelperError, MAX_BACKUP_BYTES, StagedBackupMeta,
            backup_sqlite_online, restore_sqlite_offline,
        };

        #[derive(Default)]
        struct BackupTestRunner {
            volumes: std::collections::BTreeMap<String, String>,
            running: bool,
        }
        impl CommandRunner for BackupTestRunner {
            fn run(&mut self, invocation: &Invocation) -> RunResult {
                let args: Vec<&str> = invocation.argv.iter().map(String::as_str).collect();
                let tail = if args.len() >= 2 && args[0] == "--config" {
                    &args[2..]
                } else {
                    &args[..]
                };
                match tail {
                    ["image", "inspect", ..] => RunResult::Exited {
                        code: 0,
                        stdout: b"linux/amd64\n".to_vec(),
                    },
                    ["image", "pull", ..] => RunResult::Exited {
                        code: 0,
                        stdout: Vec::new(),
                    },
                    ["volume", "ls", "--format", "json"] => {
                        let mut out = String::new();
                        for (name, token) in &self.volumes {
                            let _ = std::fmt::Write::write_fmt(
                                &mut out,
                                format_args!(
                                    "{}\n",
                                    serde_json::json!({
                                        "Name": name,
                                        "Labels": format!("org.arxcovo.volume={token}"),
                                    })
                                ),
                            );
                        }
                        RunResult::Exited {
                            code: 0,
                            stdout: out.into_bytes(),
                        }
                    }
                    ["volume", "inspect", "--format", "{{.Mountpoint}}", name] => {
                        if self.volumes.contains_key(*name) {
                            RunResult::Exited {
                                code: 0,
                                stdout: format!("/var/lib/docker/volumes/{name}/_data\n")
                                    .into_bytes(),
                            }
                        } else {
                            RunResult::Exited {
                                code: 1,
                                stdout: Vec::new(),
                            }
                        }
                    }
                    ["volume", "inspect", "--format", _, name] => match self.volumes.get(*name) {
                        Some(tok) => RunResult::Exited {
                            code: 0,
                            stdout: format!("{tok}\n").into_bytes(),
                        },
                        None => RunResult::Exited {
                            code: 1,
                            stdout: Vec::new(),
                        },
                    },
                    [
                        "volume",
                        "create",
                        "--driver",
                        "local",
                        "--label",
                        label,
                        name,
                    ] => {
                        let tok = label.strip_prefix("org.arxcovo.volume=").unwrap();
                        self.volumes.insert((*name).to_owned(), tok.to_owned());
                        RunResult::Exited {
                            code: 0,
                            stdout: Vec::new(),
                        }
                    }
                    ["network", "ls", ..] => RunResult::Exited {
                        code: 0,
                        stdout: Vec::new(),
                    },
                    ["compose", rest @ ..] if rest.contains(&"up") => {
                        self.running = true;
                        RunResult::Exited {
                            code: 0,
                            stdout: Vec::new(),
                        }
                    }
                    ["compose", rest @ ..] if rest.contains(&"ps") => {
                        let out = if self.running {
                            format!(
                                "{}\n",
                                serde_json::json!({
                                    "ID": "000000000001",
                                    "Service": "app",
                                    "State": "running",
                                    "Health": "",
                                    "Labels": "org.arxcovo.project=calm-life,org.arxcovo.revision=1",
                                })
                            )
                        } else {
                            String::new()
                        };
                        RunResult::Exited {
                            code: 0,
                            stdout: out.into_bytes(),
                        }
                    }
                    _ => RunResult::Exited {
                        code: 0,
                        stdout: Vec::new(),
                    },
                }
            }
            fn probe_http(&mut self, _: u16, _: &str) -> bool {
                true
            }
            fn pause(&mut self, _: Duration) {}
        }

        struct FixedClock(u64);
        impl Clock for FixedClock {
            fn now_unix(&self) -> u64 {
                self.0
            }
        }

        struct BackupTestStore {
            state: Option<Vec<u8>>,
            volume_dir: std::path::PathBuf,
            staging_dir: std::path::PathBuf,
            staged: Arc<Mutex<HashMap<String, Vec<u8>>>>,
        }

        impl ComposeStore for BackupTestStore {
            fn load_state(&mut self) -> Result<Option<Vec<u8>>, StoreError> {
                Ok(self.state.clone())
            }
            fn save_state(&mut self, bytes: &[u8]) -> Result<(), StoreError> {
                self.state = Some(bytes.to_vec());
                Ok(())
            }
            fn write_revision(&mut self, _: &str, _: u64, _: &str) -> Result<(), StoreError> {
                Ok(())
            }
            fn write_rotation(
                &mut self,
                _: &str,
                _: u64,
                _: &str,
                _: &str,
            ) -> Result<(), StoreError> {
                Ok(())
            }
            fn write_secret(
                &mut self,
                _: &str,
                _: &str,
                owner: (u32, u32),
                _: &[u8],
            ) -> Result<SecretFileWitness, StoreError> {
                Ok(SecretFileWitness {
                    dev: 1,
                    ino: 1,
                    uid: owner.0,
                    gid: owner.1,
                })
            }
            fn stat_secret(
                &mut self,
                _: &str,
                _: &str,
                _: (u32, u32),
            ) -> Option<SecretFileWitness> {
                None
            }
            fn compare_secret(&mut self, _: &str, _: &str, _: (u32, u32), _: &[u8]) -> SecretMatch {
                SecretMatch::Missing
            }
            fn prepare_volume(&mut self, _: &str, _: (u32, u32)) -> Result<(), StoreError> {
                Ok(())
            }
            fn run_sqlite_backup(
                &mut self,
                operation_id: &str,
                _volume_name: &str,
                _owner: (u32, u32),
                database: &str,
                max_bytes: u64,
                deadline: Duration,
            ) -> Result<StagedBackupMeta, BackupHelperError> {
                let out = self.staging_dir.join(format!("{operation_id}.sqlite3"));
                let meta = backup_sqlite_online(
                    &self.volume_dir,
                    database,
                    &out,
                    max_bytes,
                    Instant::now() + deadline,
                )?;
                let bytes = fs::read(&out).map_err(|_| BackupHelperError::StoreFailed)?;
                self.staged
                    .lock()
                    .unwrap()
                    .insert(operation_id.to_owned(), bytes);
                Ok(meta)
            }
            fn read_backup_chunk(
                &mut self,
                operation_id: &str,
                offset: u64,
                len: usize,
            ) -> Result<Vec<u8>, StoreError> {
                let map = self.staged.lock().unwrap();
                let bytes = map.get(operation_id).ok_or(StoreError)?;
                let start = usize::try_from(offset).map_err(|_| StoreError)?;
                let end = start.checked_add(len).ok_or(StoreError)?;
                if end > bytes.len() {
                    return Err(StoreError);
                }
                Ok(bytes[start..end].to_vec())
            }
            fn verify_backup_staging(
                &mut self,
                operation_id: &str,
                expected_bytes: u64,
                expected_digest: &str,
            ) -> bool {
                self.staged
                    .lock()
                    .unwrap()
                    .get(operation_id)
                    .is_some_and(|b| {
                        b.len() as u64 == expected_bytes && sha256_hex(b) == expected_digest
                    })
            }
            fn remove_backup_staging(&mut self, operation_id: &str) -> Result<bool, StoreError> {
                let _ = fs::remove_file(self.staging_dir.join(format!("{operation_id}.sqlite3")));
                Ok(self.staged.lock().unwrap().remove(operation_id).is_some())
            }
        }

        let base =
            std::env::temp_dir().join(format!("arx-guest-svc-backup-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let vol = base.join("vol");
        let stg = base.join("stg");
        let restore_dir = base.join("restore");
        fs::create_dir_all(&vol).unwrap();
        fs::create_dir_all(&stg).unwrap();
        fs::create_dir_all(&restore_dir).unwrap();

        let db_path = vol.join("calm-life.sqlite3");
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA wal_autocheckpoint=0;
             CREATE TABLE notes(id INTEGER PRIMARY KEY, body TEXT NOT NULL);
             INSERT INTO notes(body) VALUES('wal-only-row');",
        )
        .unwrap();
        assert!(vol.join("calm-life.sqlite3-wal").exists());

        // Seed committed project with held volume `data` via Stage + Deploy.
        let manifest_json = serde_json::json!({
            "schema": 1,
            "project_id": "calm-life",
            "volumes": [{"name": "data", "uid": 2000, "gid": 2000}],
            "secrets": [],
            "services": [{
                "name": "app",
                "image": format!("registry.example.test/app@sha256:{}", "b".repeat(64)),
                "platform": "linux/amd64",
                "uid": 2000,
                "gid": 2000,
                "http_port": null,
                "health_path": null,
                "read_only_rootfs": false,
                "environment": [],
                "mounts": [{"volume": "data", "target": "/data", "read_only": false}],
                "secrets": [],
                "limits": {"cpu_millis": 100, "memory_mib": 64, "pids": 32}
            }]
        })
        .to_string();
        let manifest_bytes = manifest_json.as_bytes();
        let manifest_digest = sha256_hex(manifest_bytes);

        let store = BackupTestStore {
            state: None,
            volume_dir: vol.clone(),
            staging_dir: stg.clone(),
            staged: Arc::new(Mutex::new(HashMap::new())),
        };
        let svc = ComposeService::new(
            Box::new(BackupTestRunner::default()),
            Box::new(store),
            Box::new(FixedClock(1_700_000_000)),
        )
        .unwrap();

        assert!(matches!(
            svc.handle(ComposeRequest::ComposeHello {
                version: arx_guest::compose::COMPOSE_PROTOCOL_VERSION,
                challenge: "0123456789abcdef0123456789abcdef".into(),
                generation: 77,
                capabilities: arx_guest::compose::COMPOSE_CAPABILITIES
                    .iter()
                    .map(|c| (*c).to_owned())
                    .collect(),
            }),
            ComposeResponse::ComposeHelloAck { generation: 77, .. }
        ));

        let deploy_id = "02020202020202020202020202020202".to_owned();
        assert!(matches!(
            svc.handle(ComposeRequest::ComposeStageBegin {
                id: 1,
                digest: manifest_digest.clone(),
                total_bytes: u32::try_from(manifest_bytes.len()).expect("length fits in u32"),
                chunks: 1,
            }),
            ComposeResponse::ComposeStageProgress { .. }
        ));
        assert!(matches!(
            svc.handle(ComposeRequest::ComposeStageChunk {
                id: 2,
                digest: manifest_digest.clone(),
                index: 0,
                data: encode_base64(manifest_bytes),
            }),
            ComposeResponse::ComposeStageProgress { .. }
        ));
        assert!(matches!(
            svc.handle(ComposeRequest::ComposeStageCommit {
                id: 3,
                digest: manifest_digest.clone(),
            }),
            ComposeResponse::ComposeReleaseStaged { .. }
        ));
        assert!(matches!(
            svc.handle(ComposeRequest::ComposeDeploy {
                id: 4,
                operation_id: deploy_id.clone(),
                project_id: "calm-life".into(),
                revision: 1,
                digest: manifest_digest,
            }),
            ComposeResponse::ComposeOperationState { .. }
        ));
        // Poll deploy to terminal.
        loop {
            match svc.handle(ComposeRequest::ComposeOperation {
                id: 5,
                operation_id: deploy_id.clone(),
            }) {
                ComposeResponse::ComposeOperationState { operation, .. }
                    if operation.state == OperationState::Succeeded =>
                {
                    break;
                }
                ComposeResponse::ComposeOperationState { operation, .. }
                    if operation.state == OperationState::Failed =>
                {
                    panic!("deploy failed: {:?}", operation.failure);
                }
                _ => std::thread::sleep(Duration::from_millis(5)),
            }
        }

        // Unknown volume slot is rejected.
        assert_eq!(
            svc.handle(ComposeRequest::ComposeBackupBegin {
                id: 6,
                operation_id: "03030303030303030303030303030303".into(),
                generation: 77,
                project_id: "calm-life".into(),
                volume: "other".into(),
                database: "calm-life.sqlite3".into(),
                max_bytes: MAX_BACKUP_BYTES,
                deadline_s: 30,
            }),
            ComposeResponse::ComposeRejected {
                id: 6,
                code: RejectCode::UnknownVolume,
                rule: None,
            }
        );

        // Start a valid online WAL backup.
        let op1 = "04040404040404040404040404040404".to_owned();
        assert!(matches!(
            svc.handle(ComposeRequest::ComposeBackupBegin {
                id: 7,
                operation_id: op1.clone(),
                generation: 77,
                project_id: "calm-life".into(),
                volume: "data".into(),
                database: "calm-life.sqlite3".into(),
                max_bytes: MAX_BACKUP_BYTES,
                deadline_s: 30,
            }),
            ComposeResponse::ComposeOperationState { .. }
        ));
        loop {
            match svc.handle(ComposeRequest::ComposeOperation {
                id: 8,
                operation_id: op1.clone(),
            }) {
                ComposeResponse::ComposeOperationState { operation, .. }
                    if operation.state == OperationState::Succeeded =>
                {
                    assert_eq!(operation.kind, OperationKind::Backup);
                    assert_eq!(operation.stage, OperationStage::Settled);
                    break;
                }
                ComposeResponse::ComposeOperationState { operation, .. }
                    if operation.state == OperationState::Failed =>
                {
                    panic!("backup failed: {:?}", operation.failure);
                }
                _ => std::thread::sleep(Duration::from_millis(5)),
            }
        }

        // Second backup while first staging is still held is refused with BackupStagingOccupied.
        assert_eq!(
            svc.handle(ComposeRequest::ComposeBackupBegin {
                id: 9,
                operation_id: "05050505050505050505050505050505".into(),
                generation: 77,
                project_id: "calm-life".into(),
                volume: "data".into(),
                database: "calm-life.sqlite3".into(),
                max_bytes: MAX_BACKUP_BYTES,
                deadline_s: 30,
            }),
            ComposeResponse::ComposeBackupOccupied {
                id: 9,
                operation_id: op1.clone(),
            }
        );

        // Fetch metadata and stream exact 16 KiB chunks.
        let (total_bytes, chunks, digest) = match svc.handle(ComposeRequest::ComposeBackupMeta {
            id: 10,
            operation_id: op1.clone(),
        }) {
            ComposeResponse::ComposeBackupReady {
                total_bytes,
                chunks,
                digest,
                ..
            } => (total_bytes, chunks, digest),
            other => panic!("expected ComposeBackupReady, got {other:?}"),
        };
        let mut assembled = Vec::new();
        for idx in 0..chunks {
            match svc.handle(ComposeRequest::ComposeBackupChunk {
                id: 11 + idx,
                operation_id: op1.clone(),
                index: idx,
            }) {
                ComposeResponse::ComposeBackupData { data, index, .. } => {
                    assert_eq!(index, idx);
                    let decoded = decode_base64_bounded(&data, BACKUP_CHUNK_BYTES).unwrap();
                    assembled.extend_from_slice(&decoded);
                }
                other => panic!("expected ComposeBackupData, got {other:?}"),
            }
        }
        assert_eq!(assembled.len() as u64, total_bytes);
        assert_eq!(sha256_hex(&assembled), digest);

        // Out-of-range chunk index is rejected.
        assert_eq!(
            svc.handle(ComposeRequest::ComposeBackupChunk {
                id: 99,
                operation_id: op1.clone(),
                index: chunks,
            }),
            ComposeResponse::ComposeRejected {
                id: 99,
                code: RejectCode::BackupChunkOutOfRange,
                rule: None,
            }
        );

        // Verify offline restore into disposable target captures the uncheckpointed WAL row!
        let settled_dir = base.join("host-settled");
        fs::create_dir_all(&settled_dir).unwrap();
        let copy_path = settled_dir.join("transferred.sqlite3");
        fs::write(&copy_path, &assembled).unwrap();
        let report = restore_sqlite_offline(
            &copy_path,
            &restore_dir,
            "restored.sqlite3",
            &digest,
            MAX_BACKUP_BYTES,
        )
        .unwrap();
        let restored_conn = rusqlite::Connection::open(&report.path).unwrap();
        let body: String = restored_conn
            .query_row("SELECT body FROM notes WHERE id=1", [], |r| r.get(0))
            .unwrap();
        assert_eq!(body, "wal-only-row");
        drop(restored_conn);
        drop(conn);

        // Release guest staging and verify metadata is no longer ready.
        assert_eq!(
            svc.handle(ComposeRequest::ComposeBackupRelease {
                id: 100,
                operation_id: op1.clone(),
            }),
            ComposeResponse::ComposeBackupReleased {
                id: 100,
                operation_id: op1.clone(),
                removed: true,
            }
        );
        assert_eq!(
            svc.handle(ComposeRequest::ComposeBackupMeta {
                id: 101,
                operation_id: op1,
            }),
            ComposeResponse::ComposeRejected {
                id: 101,
                code: RejectCode::BackupNotReady,
                rule: None,
            }
        );

        let _ = fs::remove_dir_all(&base);
    }
}
