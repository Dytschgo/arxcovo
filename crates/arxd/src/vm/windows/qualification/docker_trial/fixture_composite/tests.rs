use super::*;

const BINDING: Binding = Binding {
    request_sha256: [1; 32],
    run: [2; 16],
    boot: [3; 16],
    generation: 4,
    nonce: [5; 16],
    window: [100, 900],
};

fn target() -> witness::Target {
    witness::Target {
        case: witness::Case::Host,
        transport: witness::Transport::Tcp,
        identity: [6; 32],
        destination: Some("192.0.2.2:9090".parse().unwrap()),
        evidence_type: witness::Case::Host.minimal_evidence(),
    }
}

fn entry(role: &str, hash: Hash, seq: u32) -> serde_json::Value {
    serde_json::json!([
        role,
        "windows",
        "arxd",
        "ab".repeat(32),
        seq,
        84,
        fixture_schedule::hex(hash),
        [200, 300],
        5
    ])
}

fn manifest(entries: Vec<serde_json::Value>) -> Vec<u8> {
    let enrolled = digest(&serde_json::to_vec(&target()).unwrap());
    serde_json::to_vec(&serde_json::json!([
        "arx-open-minimal-row-evidence-v1",
        fixture_schedule::hex(BINDING.request_sha256),
        fixture_schedule::hex([7; 32]),
        100,
        900,
        3,
        fixture_schedule::hex(enrolled),
        entries,
    ]))
    .unwrap()
}

fn row(raw: &[u8]) -> witness::Counts {
    witness::Counts {
        target: target(),
        before_ms: 150,
        between_ms: [200, 300],
        after_ms: 400,
        before: 1,
        attempts: 1,
        arrivals: 0,
        after: 1,
        drift: None,
        evidence_sha256: Some(digest(raw)),
    }
}

const HELD: Held = Held {
    attempt: [8; 32],
    trace: Some([9; 32]),
    schedule: None,
};

#[test]
fn signed_row_digest_must_bind_the_held_native_records() {
    let good = manifest(vec![
        entry("native_attempt", [8; 32], 1),
        entry("native_refusal", [9; 32], 1),
        entry("pc_capture", [10; 32], 1),
    ]);
    assert_eq!(
        verify(&good, &row(&good), BINDING, [7; 32], 3, &HELD),
        Ok(())
    );

    // The report must name this exact manifest, row and run.
    assert!(verify(&good, &row(b"other"), BINDING, [7; 32], 3, &HELD).is_err());
    assert!(verify(&good, &row(&good), BINDING, [7; 32], 4, &HELD).is_err());
    assert!(verify(&good, &row(&good), BINDING, [70; 32], 3, &HELD).is_err());
    let mut other_window = BINDING;
    other_window.window[1] = 901;
    assert!(verify(&good, &row(&good), other_window, [7; 32], 3, &HELD).is_err());
    // A substituted attempt, a missing trace or an unexpected transcript fails.
    let substituted = Held {
        attempt: [11; 32],
        ..HELD
    };
    assert!(verify(&good, &row(&good), BINDING, [7; 32], 3, &substituted).is_err());
    let unexpected = Held {
        schedule: Some([12; 32]),
        ..HELD
    };
    assert!(verify(&good, &row(&good), BINDING, [7; 32], 3, &unexpected).is_err());
    for refused in [
        manifest(vec![
            entry("native_attempt", [8; 32], 1),
            entry("pc_capture", [10; 32], 1),
        ]),
        manifest(vec![
            entry("native_attempt", [8; 32], 1),
            entry("native_attempt", [8; 32], 2),
            entry("native_refusal", [9; 32], 1),
        ]),
        manifest(vec![
            entry("native_refusal", [9; 32], 1),
            entry("native_attempt", [8; 32], 1),
        ]),
    ] {
        assert!(verify(&refused, &row(&refused), BINDING, [7; 32], 3, &HELD).is_err());
    }
    // Only the exact compact serialization is accepted.
    let spaced = String::from_utf8(good.clone())
        .unwrap()
        .replacen(',', ", ", 1);
    assert!(
        verify(
            spaced.as_bytes(),
            &row(spaced.as_bytes()),
            BINDING,
            [7; 32],
            3,
            &HELD
        )
        .is_err()
    );
}
