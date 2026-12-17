//! Recovery-owner readback on the wire: the signed request, the `read` reply that alone carries
//! data, and the client's challenge binding.
#![forbid(unsafe_code)]

use super::*;

fn readback_payload(challenge: u8, ttl: u64) -> String {
    json!({
        "purpose": "readback",
        "version": 1,
        "challenge": hex::encode([challenge; 32]),
        "expires_utc_ms": NOW.utc_ms + ttl,
        "expires_monotonic_ms": NOW.monotonic_ms + ttl,
    })
    .to_string()
}

fn readback_wire(payload: &str, key: &Ed25519KeyPair) -> String {
    let message = ReadbackRequest::signing_bytes(payload.as_bytes()).unwrap();
    let signature = hex::encode(key.sign(&message).as_ref());
    format!(r#"{{"verb":"readback","payload":{payload},"signature":"{signature}"}}"#)
}

fn data(challenge: u8) -> Readback {
    Readback {
        challenge: NonzeroHex::from_bytes([challenge; 32]).unwrap(),
        transaction_id: NonzeroHex::from_bytes([1; 16]).unwrap(),
        phase: ReadbackPhase::Published,
        candidate_digest: NonzeroHex::from_bytes([3; 32]),
        service_invocation_id: None,
        host_boot_id: None,
        lh02_receipt_id: NonzeroHex::from_bytes([8; 16]),
        lh03_receipt_id: NonzeroHex::from_bytes([9; 16]),
        receipts_expire_utc_ms: Some(NOW.utc_ms + 1),
        receipts_expire_monotonic_ms: Some(NOW.monotonic_ms + 1),
        activation_digest: NonzeroHex::from_bytes([0xb; 32]),
    }
}

#[test]
fn readback_request_verifies_only_the_pinned_key_within_a_short_fresh_window() {
    let wire = readback_wire(&readback_payload(0xc1, 30_000), &key(1));
    let request = Verb::Readback.request(wire.as_bytes()).unwrap();
    let Request::Readback { request } = request else {
        panic!("readback verb");
    };
    assert_eq!(request.challenge().as_bytes(), &[0xc1; 32]);
    assert_eq!(request.verify(public_key(&key(1)), NOW), Ok(()));
    assert_eq!(
        request.verify(public_key(&key(2)), NOW),
        Err(Error::Invalid)
    );
    let at = |utc_ms, monotonic_ms| ClockReading {
        utc_ms,
        monotonic_ms,
    };
    let (utc, mono) = (NOW.utc_ms + 30_000, NOW.monotonic_ms + 30_000);
    assert_eq!(
        request.verify(public_key(&key(1)), at(utc, NOW.monotonic_ms)),
        Err(Error::Invalid)
    );
    assert_eq!(
        request.verify(public_key(&key(1)), at(NOW.utc_ms, mono)),
        Err(Error::Invalid)
    );
    let long = readback_wire(
        &readback_payload(0xc2, super::super::readback::WINDOW_MS + 1),
        &key(1),
    );
    let long = ReadbackRequest::parse(long.as_bytes()).unwrap();
    assert_eq!(long.verify(public_key(&key(1)), NOW), Err(Error::Invalid));
    // Another purpose's domain or a release record never passes as a readback.
    let payload = readback_payload(0xc3, 30_000);
    let foreign = envelope(
        &payload,
        Purpose::Activate,
        &Purpose::Activate.signing_bytes(payload.as_bytes()).unwrap(),
        &key(1),
    );
    assert!(ReadbackRequest::parse(foreign.as_bytes()).is_err());
    let swapped =
        readback_wire(&payload, &key(1)).replace("readback\",\"payload", "revoke\",\"payload");
    assert!(SignedRecord::parse(swapped.as_bytes()).is_err());
    for bad in [
        readback_payload(0, 30_000),
        readback_payload(0xc4, 30_000).replace("\"version\":1", "\"version\":2"),
        readback_payload(0xc4, 30_000).replace("readback", "activate"),
        readback_payload(0xc4, 30_000).replace('}', ",\"path\":\"/etc\"}"),
    ] {
        assert!(
            ReadbackRequest::parse(readback_wire(&bad, &key(1)).as_bytes()).is_err(),
            "{bad}"
        );
    }
}

#[tokio::test]
async fn read_reply_alone_carries_data_and_must_echo_the_request_challenge() {
    let mut frame = Vec::new();
    Outcome::send_readback(data(0xc1), &mut frame)
        .await
        .unwrap();
    let reply = Outcome::read(Verb::Readback, &mut frame.as_slice())
        .await
        .unwrap();
    let answer = |challenge| Reply {
        outcome: Outcome::Read,
        readback: Some(data(challenge)),
        evidence: None,
    };
    assert_eq!(reply, answer(0xc1));
    assert_eq!(
        Outcome::Read.send(Verb::Readback, &mut Vec::new()).await,
        Err(Error::Invalid)
    );
    assert_eq!(
        Outcome::read(Verb::Qualify, &mut frame.as_slice()).await,
        Err(Error::Invalid),
        "read never answers another verb"
    );
    for payload in [
        br#"{"outcome":"read"}"#.as_slice(),
        br#"{"outcome":"refused","readback":null}"#,
    ] {
        assert_eq!(
            Outcome::read(Verb::Readback, &mut super::frame(payload).as_slice()).await,
            Err(Error::Invalid)
        );
    }
    let wire = readback_wire(&readback_payload(0xc1, 30_000), &key(1));
    let request = Verb::Readback.request(wire.as_bytes()).unwrap();
    let bound = bind_answer(&request, answer(0xc1));
    assert_eq!(bound, answer(0xc1));
    let stale = bind_answer(&request, answer(0xc2));
    assert_eq!(
        stale,
        Reply::from(Outcome::Unconfirmed),
        "another challenge's reply"
    );
    assert_eq!(Outcome::Read.exit_code(), 0);
    assert_eq!(Verb::Readback.completion_timeout(), RECOVERY_ALLOWANCE);
}
