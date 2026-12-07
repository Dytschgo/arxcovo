use serde_json::{Value, json};

use super::*;
use crate::compose::{COMPOSE_CAPABILITIES, COMPOSE_PROTOCOL_VERSION, session_service};
use crate::protocol::PROTOCOL_VERSION;

const CHALLENGE: &str = "0123456789abcdef0123456789abcdef";
const FRESH_CHALLENGE: &str = "fedcba9876543210fedcba9876543210";
const SCRIPT: &str = "echo hello";
const TIMEOUT: u32 = 12;
const GENERATION: u64 = 7;

#[derive(Default)]
struct TestExecutor {
    outcome: Option<ScriptOutcome>,
    calls: usize,
}

impl ScriptExecutor for TestExecutor {
    fn script_execution(&self) -> ScriptExecution {
        ScriptExecution::Available
    }

    fn run_script(&mut self, script: &str, timeout_s: u32) -> ScriptOutcome {
        self.calls += 1;
        assert_eq!((script, timeout_s), (SCRIPT, TIMEOUT));
        self.outcome.expect("unexpected legacy script dispatch")
    }
}

fn exchange(
    requests: &[Value],
    executor: &mut TestExecutor,
    service: Option<&ComposeService>,
) -> (Result<(), ProtocolError>, Vec<Value>) {
    let mut input = Vec::new();
    for request in requests {
        let payload = serde_json::to_vec(request).unwrap();
        input.extend_from_slice(&u32::try_from(payload.len()).unwrap().to_be_bytes());
        input.extend_from_slice(&payload);
    }
    let mut output = Vec::new();
    let result = serve_with_compose(input.as_slice(), &mut output, executor, service);
    let mut output = output.as_slice();
    let mut responses = Vec::new();
    while let Some(payload) = read_payload(&mut output).unwrap() {
        responses.push(serde_json::from_str(payload.json()).unwrap());
    }
    (result, responses)
}

fn hello(challenge: &str) -> Value {
    json!({"type": "Hello", "version": PROTOCOL_VERSION, "challenge": challenge})
}

fn hello_ack(challenge: &str, availability: &str) -> Value {
    json!({
        "type": "HelloAck", "version": PROTOCOL_VERSION,
        "challenge": challenge, "script_execution": availability
    })
}

fn compose_hello() -> Value {
    json!({
        "type": "ComposeHello", "version": COMPOSE_PROTOCOL_VERSION,
        "challenge": CHALLENGE, "generation": GENERATION, "capabilities": COMPOSE_CAPABILITIES
    })
}

fn compose_ack() -> Value {
    json!({
        "type": "ComposeHelloAck", "version": COMPOSE_PROTOCOL_VERSION,
        "challenge": CHALLENGE, "generation": GENERATION, "capabilities": COMPOSE_CAPABILITIES,
        "cleared_staging": 0, "ambiguous_operations": 0
    })
}

fn compose_status() -> Value {
    json!({"type": "ComposeStatus", "id": 9, "project_id": "sample"})
}

fn script() -> Value {
    json!({"type": "RunScript", "id": 13, "script": SCRIPT, "timeout_s": TIMEOUT})
}

#[test]
fn legacy_hello_acknowledges_each_challenge_and_keeps_serving() {
    let (result, responses) = exchange(
        &[
            hello(CHALLENGE),
            json!({"type": "Ping", "id": 17}),
            hello(FRESH_CHALLENGE),
            json!({"type": "Ping", "id": 18}),
        ],
        &mut TestExecutor::default(),
        None,
    );
    assert_eq!(result, Ok(()));
    assert_eq!(
        responses,
        [
            hello_ack(CHALLENGE, "available"),
            json!({"type": "Pong", "id": 17}),
            hello_ack(FRESH_CHALLENGE, "available"),
            json!({"type": "Pong", "id": 18}),
        ]
    );
}

#[test]
fn unbound_connections_reject_legacy_requests_without_a_reply() {
    let service = session_service();
    for compose in [None, Some(&service)] {
        for request in [json!({"type": "Ping", "id": 17}), script()] {
            assert_eq!(
                exchange(
                    &[request, hello(CHALLENGE)],
                    &mut TestExecutor::default(),
                    compose
                ),
                (Err(ProtocolError::ExpectedHello), Vec::new()),
            );
        }
    }
}

#[test]
fn legacy_scripts_propagate_the_executor_outcome() {
    for (outcome, reply) in [
        (
            ScriptOutcome::Exited { exit_code: 23 },
            json!({"type": "ScriptResult", "id": 13, "status": "Exited", "exit_code": 23}),
        ),
        (
            ScriptOutcome::Unavailable,
            json!({"type": "ScriptResult", "id": 13, "status": "Unavailable"}),
        ),
        (
            ScriptOutcome::TimedOut,
            json!({"type": "ScriptResult", "id": 13, "status": "TimedOut"}),
        ),
        (
            ScriptOutcome::LaunchFailed,
            json!({"type": "ScriptResult", "id": 13, "status": "LaunchFailed"}),
        ),
        (
            ScriptOutcome::Terminated,
            json!({"type": "ScriptResult", "id": 13, "status": "Terminated"}),
        ),
    ] {
        let mut executor = TestExecutor {
            outcome: Some(outcome),
            calls: 0,
        };
        assert_eq!(
            exchange(&[hello(CHALLENGE), script()], &mut executor, None),
            (Ok(()), vec![hello_ack(CHALLENGE, "available"), reply]),
        );
        assert_eq!(executor.calls, 1);
    }
}

#[test]
fn compose_requests_require_a_compose_hello() {
    let service = session_service();
    let mut executor = TestExecutor::default();
    assert_eq!(
        exchange(&[compose_status()], &mut executor, Some(&service)),
        (Err(ProtocolError::ExpectedHello), Vec::new()),
    );
    assert_eq!(
        exchange(
            &[hello(CHALLENGE), compose_status()],
            &mut executor,
            Some(&service)
        ),
        (
            Err(ProtocolError::ExpectedComposeHello),
            vec![hello_ack(CHALLENGE, "unavailable")]
        ),
    );
}

#[test]
fn compose_service_switches_modes_and_keeps_legacy_scripts_unavailable() {
    assert_eq!(
        exchange(
            &[
                hello(FRESH_CHALLENGE),
                compose_hello(),
                compose_status(),
                json!({"type": "Ping", "id": 17}),
                hello(FRESH_CHALLENGE),
                script(),
            ],
            &mut TestExecutor::default(),
            Some(&session_service()),
        ),
        (
            Ok(()),
            vec![
                hello_ack(FRESH_CHALLENGE, "unavailable"),
                compose_ack(),
                json!({"type": "ComposeRejected", "id": 9, "code": "unknown_project", "rule": null}),
                json!({"type": "Pong", "id": 17}),
                hello_ack(FRESH_CHALLENGE, "unavailable"),
                json!({"type": "ScriptResult", "id": 13, "status": "Unavailable"}),
            ],
        ),
    );
}

#[test]
fn compose_mode_closes_on_legacy_script_requests() {
    assert_eq!(
        exchange(
            &[compose_hello(), script(), json!({"type": "Ping", "id": 17})],
            &mut TestExecutor::default(),
            Some(&session_service()),
        ),
        (Err(ProtocolError::UnexpectedRequest), vec![compose_ack()]),
    );
}
