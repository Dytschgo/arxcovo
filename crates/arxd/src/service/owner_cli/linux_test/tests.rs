#![forbid(unsafe_code)]

use super::*;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{Value, json};

const TOKEN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const NOW: ClockReading = ClockReading {
    utc_ms: 1_800_000_000_000,
    monotonic_ms: 300_000,
};

fn key(seed: u8) -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
}

fn public_key(key: &Ed25519KeyPair) -> &[u8; 32] {
    key.public_key().as_ref().try_into().unwrap()
}

fn payload(purpose: Purpose) -> Value {
    let mut payload = json!({
        "purpose": match purpose {
            Purpose::Activate => "activate",
            Purpose::Revoke => "revoke",
        },
        "version": 1,
        "bindings": {
            "transaction_id": "01".repeat(16),
            "deployment_id": "02".repeat(16),
            "candidate_digest": "03".repeat(32),
            "policy_clearance_digest": "04".repeat(32),
            "running_elf_digest": "05".repeat(32),
            "host_boot_id": "06".repeat(16),
            "service_invocation_id": "07".repeat(16),
            "principal": "agent",
            "uid": 1000,
            "gid": 1001,
            "lh02_receipt_id": "08".repeat(16),
            "lh03_receipt_id": "09".repeat(16),
            "expires_utc_ms": NOW.utc_ms + 1,
            "expires_monotonic_ms": NOW.monotonic_ms + 1,
            "release_nonce": "0a".repeat(32),
        }
    });
    if purpose == Purpose::Revoke {
        payload["activation_digest"] = json!("0b".repeat(32));
    }
    payload
}

fn envelope(payload: &str, purpose: Purpose, message: &[u8], key: &Ed25519KeyPair) -> String {
    let signature = hex::encode(key.sign(message).as_ref());
    let verb = serde_json::to_string(&match purpose {
        Purpose::Activate => Verb::Activate,
        Purpose::Revoke => Verb::Revoke,
    })
    .unwrap();
    format!(r#"{{"verb":{verb},"payload":{payload},"signature":"{signature}"}}"#)
}

fn sign(payload: &str, purpose: Purpose, key: &Ed25519KeyPair) -> String {
    envelope(
        payload,
        purpose,
        &purpose.signing_bytes(payload.as_bytes()).unwrap(),
        key,
    )
}

fn signed(purpose: Purpose) -> String {
    sign(&payload(purpose).to_string(), purpose, &key(1))
}

#[test]
fn exact_argv_only() {
    let parse = |args: &[&str]| Verb::parse(&args.iter().map(OsString::from).collect::<Vec<_>>());
    for (word, verb) in [
        ("qualify", Verb::Qualify),
        ("activate", Verb::Activate),
        ("revoke", Verb::Revoke),
    ] {
        assert_eq!(parse(&["service", "linux-test", word]), Some(verb));
        for extra in ["extra", "--", "--config", "/run/test.sock"] {
            assert_eq!(parse(&["service", "linux-test", word, extra]), None);
        }
    }
    for words in [
        &["service", "linux-test"][..],
        &["service", "linux-test", "restart"],
        &["service", "linux-test", "--activate"],
        &["service", "--linux-test", "activate"],
        &["linux-test", "qualify"],
    ] {
        assert_eq!(parse(words), None);
    }
}

#[test]
fn stdin_reads_only_the_limit_and_one_overflow_byte() {
    assert!(matches!(
        Verb::Qualify.request(&b""[..]),
        Ok(Request::Qualify)
    ));
    let mut qualify = std::io::Cursor::new(b"any input");
    assert!(matches!(
        Verb::Qualify.request(&mut qualify),
        Err(Error::Invalid)
    ));
    assert_eq!(qualify.position(), 1);

    for (verb, purpose) in [
        (Verb::Activate, Purpose::Activate),
        (Verb::Revoke, Purpose::Revoke),
    ] {
        let mut bytes = signed(purpose).into_bytes();
        bytes.resize(LIMIT, b' ');
        assert_eq!(verb.request(bytes.as_slice()).unwrap().verb(), verb);
        bytes.push(b' ');
        assert!(matches!(
            verb.request(bytes.as_slice()),
            Err(Error::Invalid)
        ));

        bytes.push(b' ');
        let mut input = std::io::Cursor::new(bytes);
        assert_eq!(verb.read_input(&mut input), Err(Error::Invalid));
        assert_eq!(input.position(), (LIMIT + 1) as u64);
        assert!(matches!(verb.request(&b""[..]), Err(Error::Invalid)));
    }
}

#[test]
fn preamble_is_exact_and_separate_from_mcp() {
    let bytes = preamble(TOKEN).unwrap();
    assert_eq!(bytes.len(), 70);
    assert_eq!(bytes.as_slice(), format!("ARXQ {TOKEN}\n").as_bytes());
    assert_eq!(parse_preamble(&bytes), Ok(TOKEN));
    for invalid in [
        format!("ARX1 {TOKEN}\n"),
        format!("ARXQ {}\n", TOKEN.to_uppercase()),
        format!("ARXQ {TOKEN}\r\n"),
        format!("ARXQ {TOKEN}\n\n"),
        format!("ARXQ {TOKEN}"),
        format!("ARXQ {}!\n", &TOKEN[..63]),
    ] {
        assert_eq!(parse_preamble(invalid.as_bytes()), Err(Error::Invalid));
    }
    assert_eq!(preamble("short"), Err(Error::Invalid));
}

fn frame(payload: &[u8]) -> Vec<u8> {
    let mut bytes = u32::try_from(payload.len()).unwrap().to_be_bytes().to_vec();
    bytes.extend_from_slice(payload);
    bytes
}

#[tokio::test]
async fn strict_request_frame_refuses_ambiguous_or_oversized_input() {
    let encoded = Request::Qualify.encode().unwrap();
    assert_eq!(encoded, b"\0\0\0\x12{\"verb\":\"qualify\"}");
    assert!(matches!(
        Request::read(&mut encoded.as_slice()).await,
        Ok(Request::Qualify)
    ));

    for payload in [
        &br#"{"verb":"qualify","verb":"activate"}"#[..],
        br#"{"verb":"qualify","path":"/tmp/control"}"#,
        br#"{"verb":"qualify","payload":null}"#,
        br#"{"verb":"activate"}"#,
        br#"{"verb":"activate","signature":null}"#,
        br#"{"verb":"revoke","payload":[]}"#,
        br#"{"verb":"restart"}"#,
        br#"{"verb":{"qualify":null}}"#,
        br#"{"verb":"qualify"}{}"#,
        br#"["qualify"]"#,
        b"{\"verb\":\"qualify\xff\"}",
    ] {
        assert!(matches!(
            Request::read(&mut frame(payload).as_slice()).await,
            Err(Error::Invalid)
        ));
    }

    let mut trailing = encoded.clone();
    trailing.push(b'\n');
    assert!(matches!(
        Request::read(&mut trailing.as_slice()).await,
        Err(Error::Invalid)
    ));
    let mut maximum = br#"{"verb":"qualify"}"#.to_vec();
    maximum.resize(LIMIT, b' ');
    assert!(matches!(
        Request::read(&mut frame(&maximum).as_slice()).await,
        Ok(Request::Qualify)
    ));
    maximum.push(b' ');
    assert!(matches!(
        Request::read(&mut frame(&maximum).as_slice()).await,
        Err(Error::Invalid)
    ));
    assert!(matches!(
        Request::read(&mut [0; 4].as_slice()).await,
        Err(Error::Invalid)
    ));
    for length in [2, encoded.len() - 1] {
        assert!(matches!(
            Request::read(&mut &encoded[..length]).await,
            Err(Error::Transport)
        ));
    }
}

#[tokio::test(start_paused = true)]
async fn frame_deadline_includes_the_required_end_of_stream() {
    let (mut client, mut server) = tokio::io::duplex(64);
    client
        .write_all(&Request::Qualify.encode().unwrap())
        .await
        .unwrap();

    let start = tokio::time::Instant::now();
    assert!(matches!(
        Request::read(&mut server).await,
        Err(Error::Transport)
    ));
    assert_eq!(start.elapsed(), TIMEOUT);
}

#[tokio::test]
async fn strict_reply_requires_known_matching_outcome() {
    for payload in [
        br#"{"outcome":"active"}"#.as_slice(),
        br#"{"outcome":"qualify"}"#,
        br#"{"outcome":{"qualified":null}}"#,
        br#"{"outcome":"qualified","extra":0}"#,
        br#"{"outcome":"qualified","outcome":"refused"}"#,
        br#"["qualified"]"#,
    ] {
        assert_eq!(
            Outcome::read(Verb::Qualify, &mut frame(payload).as_slice()).await,
            Err(Error::Invalid)
        );
    }
    assert_eq!(
        Outcome::read(Verb::Qualify, &mut [0; 4].as_slice()).await,
        Err(Error::Invalid)
    );
    for (outcome, code) in [
        (Outcome::Qualified, 0),
        (Outcome::Active, 0),
        (Outcome::Revoked, 0),
        (Outcome::Refused, 6),
        (Outcome::Unconfirmed, 8),
    ] {
        assert_eq!(outcome.exit_code(), code);
    }
}

#[tokio::test]
async fn qualify_evidence_round_trips_without_changing_exit_status() {
    for (evidence, code, expected) in [
        (
            QualifyEvidence::PublicationGateRefused {
                provisional_to_p3_ms: 9999,
                issuer_ready_to_p3_ms: 125,
                join_to_p3_ms: 123,
            },
            8,
            "unconfirmed\nphase=p3_complete reason=publication_gate_refused provisional_to_p3_ms=9999 issuer_ready_to_p3_ms=125 join_to_p3_ms=123\n",
        ),
        (
            QualifyEvidence::JoinFailed {},
            8,
            "unconfirmed\nphase=join reason=join_failed\n",
        ),
        (
            QualifyEvidence::JoinExpired {},
            8,
            "unconfirmed\nphase=join reason=join_expired\n",
        ),
        (
            QualifyEvidence::OpenFailed {},
            8,
            "unconfirmed\nphase=open reason=open_failed\n",
        ),
        (
            QualifyEvidence::OpenUnavailable {},
            6,
            "refused\nphase=open reason=open_unavailable\n",
        ),
    ] {
        let mut bytes = Vec::new();
        evidence.send(&mut bytes).await.unwrap();
        assert!(bytes.len() < 256);
        let reply = Outcome::read(Verb::Qualify, &mut bytes.as_slice())
            .await
            .unwrap();
        assert_eq!(reply.evidence, Some(evidence));
        let mut stdout = Vec::new();
        assert_eq!(
            print_reply(bind_answer(&Request::Qualify, reply), &mut stdout),
            code
        );
        assert_eq!(stdout, expected.as_bytes());
        for verb in [Verb::Activate, Verb::Revoke, Verb::Readback] {
            assert_eq!(
                Outcome::read(verb, &mut bytes.as_slice()).await,
                Err(Error::Invalid)
            );
        }
    }
}

#[tokio::test]
async fn evidence_is_closed_bounded_and_bound_to_the_outcome() {
    let gate = json!({"reason":"publication_gate_refused", "provisional_to_p3_ms":9000,
        "issuer_ready_to_p3_ms":42, "join_to_p3_ms":41});
    let altered = |field: &str, value: u64| {
        let mut copy = gate.clone();
        copy[field] = json!(value);
        copy
    };
    for (outcome, evidence) in [
        ("unconfirmed", Value::Null),
        ("unconfirmed", json!({"reason":"unknown"})),
        ("unconfirmed", json!({"reason":"x".repeat(1024)})),
        ("unconfirmed", json!({"reason":"x".repeat(LIMIT)})),
        (
            "unconfirmed",
            json!({"reason":"join_failed","detail":"private"}),
        ),
        ("unconfirmed", json!({"reason":"publication_gate_refused"})),
        ("unconfirmed", altered("join_to_p3_ms", 43)),
        ("unconfirmed", altered("issuer_ready_to_p3_ms", 65536)),
        ("unconfirmed", altered("provisional_to_p3_ms", 10_000)),
        ("qualified", gate.clone()),
        ("refused", gate.clone()),
    ] {
        let payload = json!({"outcome":outcome, "evidence":evidence}).to_string();
        assert_eq!(
            Outcome::read(Verb::Qualify, &mut frame(payload.as_bytes()).as_slice()).await,
            Err(Error::Invalid)
        );
    }
}

#[tokio::test]
async fn signed_payload_bytes_survive_the_request_wire() {
    let key = key(1);
    let mut text = serde_json::to_string_pretty(&payload(Purpose::Activate)).unwrap();
    let envelope_len = sign(&text, Purpose::Activate, &key).len();
    text.insert_str(1, &" ".repeat(LIMIT - envelope_len));
    let record = sign(&text, Purpose::Activate, &key);
    assert_eq!(record.len(), LIMIT);
    assert!(matches!(
        Verb::Revoke.request(record.as_bytes()),
        Err(Error::Invalid)
    ));

    let request = Verb::Activate.request(record.as_bytes()).unwrap();
    let bytes = request.encode().unwrap();
    assert_eq!(&bytes[4..], record.as_bytes());
    let Request::Activate { record } = Request::read(&mut bytes.as_slice()).await.unwrap() else {
        panic!("unexpected verb");
    };
    assert_eq!(record.payload(), text.as_bytes());
    assert!(
        record
            .verify(Purpose::Activate, public_key(&key), NOW)
            .is_ok()
    );
}

#[test]
fn verifies_only_the_pinned_key_exact_bytes_and_purpose() {
    let signing_key = key(1);
    for (purpose, other) in [
        (Purpose::Activate, Purpose::Revoke),
        (Purpose::Revoke, Purpose::Activate),
    ] {
        let text = payload(purpose).to_string();
        let signed = sign(&text, purpose, &signing_key);
        let record = SignedRecord::parse(signed.as_bytes()).unwrap();
        let verified = record
            .verify(purpose, public_key(&signing_key), NOW)
            .unwrap();
        match (verified, purpose) {
            (ReleaseRecord::Activate { bindings, .. }, Purpose::Activate)
            | (ReleaseRecord::Revoke { bindings, .. }, Purpose::Revoke) => {
                assert_eq!(bindings.uid, 1000);
                assert_eq!(bindings.release_nonce.as_bytes(), &[10; 32]);
            }
            _ => panic!("wrong purpose"),
        }
        assert!(record.verify(other, public_key(&signing_key), NOW).is_err());
        assert!(record.verify(purpose, public_key(&key(2)), NOW).is_err());

        let tampered = signed.replacen("\"agent\"", "\"cgent\"", 1);
        assert_eq!(b'a' ^ b'c', 2);
        let tampered = SignedRecord::parse(tampered.as_bytes()).unwrap();
        assert!(
            tampered
                .verify(purpose, public_key(&signing_key), NOW)
                .is_err()
        );

        let cross = envelope(
            &text,
            purpose,
            &other.signing_bytes(text.as_bytes()).unwrap(),
            &signing_key,
        );
        let cross = SignedRecord::parse(cross.as_bytes()).unwrap();
        assert!(
            cross
                .verify(purpose, public_key(&signing_key), NOW)
                .is_err()
        );

        let mut stage = b"arxcovo/linux-test/stage/v1\0".to_vec();
        stage.extend_from_slice(text.as_bytes());
        let staged = envelope(&text, purpose, &stage, &signing_key);
        let staged = SignedRecord::parse(staged.as_bytes()).unwrap();
        assert!(
            staged
                .verify(purpose, public_key(&signing_key), NOW)
                .is_err()
        );
    }
}

#[test]
fn refuses_expiry_at_equality_on_either_clock() {
    for purpose in [Purpose::Activate, Purpose::Revoke] {
        let signed = signed(purpose);
        let record = SignedRecord::parse(signed.as_bytes()).unwrap();
        let signing_key = key(1);
        for now in [
            ClockReading {
                utc_ms: NOW.utc_ms + 1,
                ..NOW
            },
            ClockReading {
                monotonic_ms: NOW.monotonic_ms + 1,
                ..NOW
            },
        ] {
            assert!(
                record
                    .verify(purpose, public_key(&signing_key), now)
                    .is_err()
            );
        }
    }
}

#[test]
fn refuses_invalid_record_fields_even_with_valid_signatures() {
    let signing_key = key(1);
    let original = payload(Purpose::Activate);
    let wire = original.to_string();
    let mut malformed = vec![
        wire.replace("\"version\":1", "\"version\":1,\"version\":1"),
        wire.replace("\"version\":1", "\"version\":2"),
        wire.replace(r#""purpose":"activate""#, r#""purpose":{"activate":null}"#),
        wire.replace("\"version\":1", "\"version\":1,\"unexpected\":false"),
        wire.replace("\"uid\":1000", "\"uid\":1000,\"uid\":1000"),
        wire.replace("\"uid\":1000", "\"uid\":0"),
        wire.replace("\"gid\":1001", "\"gid\":4294967295"),
        wire.replace("\"agent\"", "\"/agent\""),
        wire.replace(&"01".repeat(16), &"00".repeat(16)),
        wire.replace(&"02".repeat(16), "not-an-id"),
    ];
    let mut missing_uid = original.clone();
    missing_uid["bindings"]
        .as_object_mut()
        .unwrap()
        .remove("uid");
    malformed.push(missing_uid.to_string());

    let mut unexpected_inverse = original.clone();
    unexpected_inverse["activation_digest"] = Value::Null;
    malformed.push(unexpected_inverse.to_string());
    let mut extra_binding = original;
    extra_binding["bindings"]["extra"] = Value::Bool(false);
    malformed.push(extra_binding.to_string());
    for text in malformed {
        assert_ne!(text, wire);
        let signed = sign(&text, Purpose::Activate, &signing_key);
        assert!(SignedRecord::parse(signed.as_bytes()).is_err());
    }

    let mut inverse = payload(Purpose::Revoke);
    inverse.as_object_mut().unwrap().remove("activation_digest");
    let signed = sign(&inverse.to_string(), Purpose::Revoke, &signing_key);
    assert!(SignedRecord::parse(signed.as_bytes()).is_err());
}

#[test]
fn rejects_ambiguous_signed_envelope() {
    let valid = signed(Purpose::Activate);
    let signature = format!("\"signature\":\"{}\"", "ab".repeat(64));
    for bad in [
        valid.replacen("\"signature\"", &format!("{signature},\"signature\""), 1),
        format!("{}{}}}", &valid[..valid.len() - 1], ",\"extra\":0"),
        format!("{valid}{{}}"),
        "[]".to_owned(),
    ] {
        assert!(SignedRecord::parse(bad.as_bytes()).is_err());
    }
}

async fn authenticate(stream: &mut (impl AsyncRead + AsyncWrite + Unpin)) {
    let mut got = [0; PREAMBLE_LEN];
    stream.read_exact(&mut got).await.unwrap();
    assert_eq!(parse_preamble(&got), Ok(TOKEN));
    stream.write_all(ACK).await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn qualification_waits_for_delayed_durable_success() {
    for (verb, request, delay, expected) in [
        (
            Verb::Qualify,
            Request::Qualify.encode().unwrap(),
            QUALIFY_CUTOFF,
            Outcome::Qualified,
        ),
        (
            Verb::Revoke,
            Verb::Revoke
                .request(signed(Purpose::Revoke).as_bytes())
                .unwrap()
                .encode()
                .unwrap(),
            TIMEOUT + Duration::from_secs(1),
            Outcome::Revoked,
        ),
    ] {
        assert!(delay > TIMEOUT && delay < verb.completion_timeout());
        let (mut client, mut server) = tokio::io::duplex(4096);
        let start = tokio::time::Instant::now();
        let (outcome, ()) = tokio::join!(exchange(&mut client, TOKEN, verb, &request), async {
            authenticate(&mut server).await;
            assert_eq!(Request::read(&mut server).await.unwrap().verb(), verb);
            tokio::time::sleep(delay).await;
            expected.send(verb, &mut server).await.unwrap();
        });
        assert_eq!(outcome, Reply::from(expected));
        assert_eq!(start.elapsed(), delay);
    }
}

#[tokio::test(start_paused = true)]
async fn silent_authenticated_peer_expires_at_protected_completion_cutoff_without_redelivery() {
    for (verb, request, expected_cutoff) in [
        (
            Verb::Qualify,
            Request::Qualify.encode().unwrap(),
            QUALIFY_COMPLETION_TIMEOUT,
        ),
        (
            Verb::Activate,
            Verb::Activate
                .request(signed(Purpose::Activate).as_bytes())
                .unwrap()
                .encode()
                .unwrap(),
            RECOVERY_ALLOWANCE,
        ),
        (
            Verb::Revoke,
            Verb::Revoke
                .request(signed(Purpose::Revoke).as_bytes())
                .unwrap()
                .encode()
                .unwrap(),
            RECOVERY_ALLOWANCE,
        ),
    ] {
        assert_eq!(verb.completion_timeout(), expected_cutoff);
        let (mut client, mut server) = tokio::io::duplex(4096);
        let done = tokio::sync::Notify::new();
        let start = tokio::time::Instant::now();
        let (outcome, trailing_bytes) = tokio::join!(
            async {
                let result = tokio::time::timeout(
                    expected_cutoff + Duration::from_secs(1),
                    exchange(&mut client, TOKEN, verb, &request),
                )
                .await;
                done.notify_one();
                result
            },
            async {
                authenticate(&mut server).await;
                assert_eq!(Request::read(&mut server).await.unwrap().verb(), verb);
                // Keep the authenticated peer open past the protected cutoff with zero reply bytes.
                done.notified().await;
                server.read(&mut [0]).await.unwrap()
            }
        );
        assert_eq!(outcome, Ok(Reply::from(Outcome::Unconfirmed)));
        assert_eq!(start.elapsed(), expected_cutoff);
        assert_eq!(trailing_bytes, 0);
    }
}

#[tokio::test(start_paused = true)]
async fn stalled_reply_is_unconfirmed_five_seconds_after_reply_starts() {
    let request = Request::Qualify.encode().unwrap();
    let reply = encode_frame(&Reply::from(Outcome::Qualified)).unwrap();
    let delay = TIMEOUT + Duration::from_secs(1);
    // Stall in the header, in the body, and after the body without EOF.
    for prefix in [&reply[..1], &reply[..5], &reply] {
        let (mut client, mut server) = tokio::io::duplex(128);
        let done = tokio::sync::Notify::new();
        let start = tokio::time::Instant::now();
        let (outcome, ()) = tokio::join!(
            async {
                let result = tokio::time::timeout(
                    delay + TIMEOUT + Duration::from_secs(1),
                    exchange(&mut client, TOKEN, Verb::Qualify, &request),
                )
                .await;
                done.notify_one();
                result
            },
            async {
                authenticate(&mut server).await;
                assert_eq!(
                    Request::read(&mut server).await.unwrap().verb(),
                    Verb::Qualify
                );
                tokio::time::sleep(delay).await;
                server.write_all(prefix).await.unwrap();
                done.notified().await;
            }
        );
        assert_eq!(outcome, Ok(Reply::from(Outcome::Unconfirmed)));
        assert_eq!(start.elapsed(), delay + TIMEOUT);
    }

    // Drip header and body bytes across multiple sleeps without EOF to prove
    // partial progress never resets the shared five-second frame deadline.
    let (mut client, mut server) = tokio::io::duplex(128);
    let done = tokio::sync::Notify::new();
    let start = tokio::time::Instant::now();
    let (outcome, ()) = tokio::join!(
        async {
            let result = tokio::time::timeout(
                delay + TIMEOUT + Duration::from_secs(1),
                exchange(&mut client, TOKEN, Verb::Qualify, &request),
            )
            .await;
            done.notify_one();
            result
        },
        async {
            authenticate(&mut server).await;
            assert_eq!(
                Request::read(&mut server).await.unwrap().verb(),
                Verb::Qualify
            );
            tokio::time::sleep(delay).await;
            server.write_all(&reply[..1]).await.unwrap();
            tokio::time::sleep(Duration::from_secs(2)).await;
            server.write_all(&reply[1..5]).await.unwrap();
            tokio::time::sleep(Duration::from_secs(2)).await;
            server.write_all(&reply[5..]).await.unwrap();
            done.notified().await;
        }
    );
    assert_eq!(outcome, Ok(Reply::from(Outcome::Unconfirmed)));
    assert_eq!(start.elapsed(), delay + TIMEOUT);
}

mod readback;
#[cfg(target_os = "linux")]
mod unix;
