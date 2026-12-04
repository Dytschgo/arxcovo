use super::*;
use std::error::Error;

fn distinct_cluster() -> ClusterId {
    [
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e,
        0x1f,
    ]
}

fn distinct_code_id() -> CodeId {
    [
        0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e,
        0x2f,
    ]
}

fn distinct_secret() -> [u8; 32] {
    [
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e,
        0x3f, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d,
        0x4e, 0x4f,
    ]
}

fn distinct_ca_fp() -> CaFingerprint {
    [
        0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e,
        0x5f, 0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d,
        0x6e, 0x6f,
    ]
}

fn distinct_anchor() -> JoinAnchor {
    JoinAnchor([
        0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x7b, 0x7c, 0x7d, 0x7e,
        0x7f, 0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d,
        0x8e, 0x8f,
    ])
}

fn sample_code() -> JoinCode {
    let code_id = distinct_code_id();
    let secret = distinct_secret();
    let mut call = 0_usize;
    JoinCode::generate(
        distinct_cluster(),
        distinct_ca_fp(),
        distinct_anchor(),
        |buf| {
            call += 1;
            match call {
                1 => {
                    assert_eq!(buf.len(), 16);
                    buf.copy_from_slice(&code_id);
                }
                2 => {
                    assert_eq!(buf.len(), 32);
                    buf.copy_from_slice(&secret);
                }
                other => panic!("unexpected fill call {other}"),
            }
            Ok::<_, ()>(())
        },
    )
    .expect("sample join code generation must succeed")
}

#[test]
fn code_error_display_debug_and_error_impls() {
    assert_eq!(CodeError::Malformed.to_string(), "malformed join code");
    assert_eq!(CodeError::Rng.to_string(), "join code randomness failed");
    assert_eq!(format!("{:?}", CodeError::Malformed), "Malformed");
    assert_eq!(format!("{:?}", CodeError::Rng), "Rng");
    assert!(CodeError::Malformed.source().is_none());
    assert!(CodeError::Rng.source().is_none());
}

#[test]
fn generate_fills_code_then_secret_and_propagates_rng_failures() {
    let code = sample_code();
    assert_eq!(code.cluster(), distinct_cluster());
    assert_eq!(code.code_id(), distinct_code_id());
    assert_eq!(code.ca_fingerprint(), distinct_ca_fp());
    assert_eq!(code.anchor(), distinct_anchor());

    let mut first_calls = 0_usize;
    let first_err = JoinCode::generate(
        distinct_cluster(),
        distinct_ca_fp(),
        distinct_anchor(),
        |buf| {
            first_calls += 1;
            assert_eq!(buf.len(), 16);
            Err("rng unavailable")
        },
    );
    assert_eq!(first_err, Err(CodeError::Rng));
    assert_eq!(first_calls, 1);

    let mut second_calls = 0_usize;
    let second_err = JoinCode::generate(
        distinct_cluster(),
        distinct_ca_fp(),
        distinct_anchor(),
        |buf| {
            second_calls += 1;
            if second_calls == 1 {
                assert_eq!(buf.len(), 16);
                buf.fill(0xaa);
                Ok(())
            } else {
                assert_eq!(buf.len(), 32);
                Err("entropy exhausted")
            }
        },
    );
    assert_eq!(second_err, Err(CodeError::Rng));
    assert_eq!(second_calls, 2);
}

#[test]
fn debug_impls_redact_secret_proof_and_join_code() {
    let code = sample_code();
    let proof = code.proof();
    let (secret, proof_bytes) = privacy_fixture(&code);
    assert_eq!(proof.bytes(), &proof_bytes);

    for rendered in [
        format!("{code:?}"),
        format!("{code:#?}"),
        format!("{proof:?}"),
        format!("{proof:#?}"),
        format!("{secret:?}"),
        format!("{secret:#?}"),
    ] {
        assert_eq!(rendered, "<redacted>");
    }
}

fn build_code(
    cluster: ClusterId,
    code_id: CodeId,
    secret: [u8; 32],
    ca_fp: CaFingerprint,
    anchor: JoinAnchor,
) -> JoinCode {
    let mut call = 0_usize;
    JoinCode::generate(cluster, ca_fp, anchor, |buf| {
        call += 1;
        if call == 1 {
            buf.copy_from_slice(&code_id);
        } else {
            buf.copy_from_slice(&secret);
        }
        Ok::<_, ()>(())
    })
    .expect("variant generation must succeed")
}

#[test]
fn proof_and_verifier_use_exact_domain_separated_sha256() {
    let code = sample_code();
    let expected_proof: [u8; 32] = Sha256::new()
        .chain_update(b"arxcovo/join/proof/v2")
        .chain_update(distinct_cluster())
        .chain_update(distinct_code_id())
        .chain_update(distinct_secret())
        .chain_update(distinct_anchor().as_bytes())
        .finalize()
        .into();
    let expected_verifier: [u8; 32] = Sha256::new()
        .chain_update(b"arxcovo/join/verifier/v1")
        .chain_update(expected_proof)
        .finalize()
        .into();

    let proof = code.proof();
    assert_eq!(proof.bytes(), &expected_proof);
    assert_eq!(RedeemProof::from_wire(expected_proof), proof);
    assert_eq!(
        RedeemProof::from_wire(expected_proof).bytes(),
        &expected_proof
    );

    let verifier = code.verifier();
    assert_eq!(verifier, CodeVerifier::of_proof(&proof));
    assert_eq!(verifier.bytes(), &expected_verifier);
    assert_eq!(CodeVerifier::from_bytes(expected_verifier), verifier);
    assert_eq!(
        CodeVerifier::from_bytes(expected_verifier).bytes(),
        &expected_verifier
    );

    let unseparated_verifier: [u8; 32] = Sha256::digest(expected_proof).into();
    assert_ne!(verifier.bytes(), &unseparated_verifier);
}

#[test]
fn proof_binds_cluster_code_secret_and_anchor_but_not_ca_fingerprint() {
    let code = sample_code();
    let proof = code.proof();
    let verifier = code.verifier();

    let mut alt_cluster = distinct_cluster();
    alt_cluster[15] ^= 1;
    let mut alt_code_id = distinct_code_id();
    alt_code_id[15] ^= 1;
    let mut alt_secret = distinct_secret();
    alt_secret[31] ^= 1;
    let mut alt_ca_fp = distinct_ca_fp();
    alt_ca_fp[31] ^= 1;
    let mut alt_anchor_bytes = *distinct_anchor().as_bytes();
    alt_anchor_bytes[31] ^= 1;

    for changed in [
        build_code(
            alt_cluster,
            distinct_code_id(),
            distinct_secret(),
            distinct_ca_fp(),
            distinct_anchor(),
        ),
        build_code(
            distinct_cluster(),
            alt_code_id,
            distinct_secret(),
            distinct_ca_fp(),
            distinct_anchor(),
        ),
        build_code(
            distinct_cluster(),
            distinct_code_id(),
            alt_secret,
            distinct_ca_fp(),
            distinct_anchor(),
        ),
        build_code(
            distinct_cluster(),
            distinct_code_id(),
            distinct_secret(),
            distinct_ca_fp(),
            JoinAnchor(alt_anchor_bytes),
        ),
    ] {
        assert_ne!(changed.proof(), proof);
        assert_ne!(changed.verifier(), verifier);
    }

    // CA fingerprint is transferred and checksum-protected, but excluded from proof/v2.
    let ca_only_changed = build_code(
        distinct_cluster(),
        distinct_code_id(),
        distinct_secret(),
        alt_ca_fp,
        distinct_anchor(),
    );
    assert_eq!(ca_only_changed.proof(), proof);
    assert_ne!(
        ca_only_changed.expose_for_owner_transfer(),
        code.expose_for_owner_transfer()
    );
}

#[test]
fn transfer_encoding_matches_exact_layout_and_checksum() {
    let code = sample_code();
    let encoded = code.expose_for_owner_transfer();
    assert!(encoded.starts_with("arxj2-"));
    assert_eq!(encoded.len(), 270);

    let mut expected_raw = [0_u8; 132];
    expected_raw[..16].copy_from_slice(&distinct_cluster());
    expected_raw[16..32].copy_from_slice(&distinct_code_id());
    expected_raw[32..64].copy_from_slice(&distinct_secret());
    expected_raw[64..96].copy_from_slice(&distinct_ca_fp());
    expected_raw[96..128].copy_from_slice(distinct_anchor().as_bytes());
    let digest = Sha256::new()
        .chain_update(b"arxcovo/join/check/v2")
        .chain_update(&expected_raw[..128])
        .finalize();
    expected_raw[128..].copy_from_slice(&digest[..4]);

    assert_eq!(encoded, format!("arxj2-{}", hex::encode(expected_raw)));
    assert_eq!(JoinCode::parse(&encoded), Ok(code.clone()));

    let upper = format!("arxj2-{}", hex::encode_upper(expected_raw));
    assert_eq!(JoinCode::parse(&upper), Ok(code.clone()));

    let mixed: String = format!(
        "arxj2-{}",
        encoded[6..]
            .chars()
            .enumerate()
            .map(|(i, c)| if i % 2 == 0 {
                c.to_ascii_uppercase()
            } else {
                c.to_ascii_lowercase()
            })
            .collect::<String>()
    );
    assert_eq!(JoinCode::parse(&mixed), Ok(code));
}

#[test]
fn parse_enforces_exact_max_code_text_boundary_and_ascii_whitespace_trimming() {
    let code = sample_code();
    let text = code.expose_for_owner_transfer();
    assert_eq!(text.len(), 270);

    // Exact MAX_CODE_TEXT (4096 bytes) padded with all five ASCII whitespace chars must succeed.
    let pad_total = MAX_CODE_TEXT - text.len();
    let lead_len = pad_total / 2;
    let trail_len = pad_total - lead_len;
    let ascii_ws = [' ', '\t', '\n', '\r', '\x0c'];
    let lead: String = (0..lead_len)
        .map(|i| ascii_ws[i % ascii_ws.len()])
        .collect();
    let trail: String = (0..trail_len)
        .map(|i| ascii_ws[(i + 2) % ascii_ws.len()])
        .collect();
    let exact_max = format!("{lead}{text}{trail}");
    assert_eq!(exact_max.len(), MAX_CODE_TEXT);
    assert_eq!(JoinCode::parse(&exact_max), Ok(code.clone()));

    // MAX_CODE_TEXT + 1 (4097 bytes) must be rejected before trimming.
    let over_by_one = format!("{exact_max} ");
    assert_eq!(over_by_one.len(), MAX_CODE_TEXT + 1);
    assert_eq!(JoinCode::parse(&over_by_one), Err(CodeError::Malformed));

    // Leading/trailing non-ASCII or vertical-tab whitespace must be rejected.
    for rejected in [
        format!("\x0b{text}"),
        format!("{text}\x0b"),
        format!("\u{00a0}{text}"),
        format!("{text}\u{2003}"),
        format!("arxj2- {}", &text[6..]),
        format!("{} {}", &text[..100], &text[100..]),
    ] {
        assert_eq!(JoinCode::parse(&rejected), Err(CodeError::Malformed));
    }
}

#[test]
fn parse_rejects_bad_prefix_length_hex_and_corrupted_payload_or_checksum() {
    let code = sample_code();
    let text = code.expose_for_owner_transfer();
    let payload = &text[6..];
    assert_eq!(payload.len(), 264);

    // Bad prefixes.
    for bad_prefix in [
        String::new(),
        payload.to_owned(),
        format!("ARXJ2-{payload}"),
        format!("arxj1-{payload}"),
        format!("arxj3-{payload}"),
        format!("arxj2-arxj2-{payload}"),
    ] {
        assert_eq!(JoinCode::parse(&bad_prefix), Err(CodeError::Malformed));
    }

    // Wrong payload lengths (even/odd, shorter/longer) and combined length + non-hex.
    for bad_len in [
        format!("arxj2-{}", &payload[..262]),
        format!("arxj2-{}", &payload[..263]),
        format!("arxj2-{payload}0"),
        format!("arxj2-{payload}00"),
        format!("arxj2-z{}", &payload[..262]),
    ] {
        assert_eq!(JoinCode::parse(&bad_len), Err(CodeError::Malformed));
    }

    // Exact length 264 with ASCII boundary non-hex bytes and multi-byte UTF-8.
    for bad_char in ['/', ':', '@', 'G', '`', 'g'] {
        let mutated = format!("arxj2-{bad_char}{}", &payload[1..]);
        assert_eq!(mutated.len(), 270);
        assert_eq!(JoinCode::parse(&mutated), Err(CodeError::Malformed));
    }
    let utf8_264 = format!("arxj2-é{}", &payload[2..]);
    assert_eq!(utf8_264.len(), 270);
    assert_eq!(JoinCode::parse(&utf8_264), Err(CodeError::Malformed));

    // Flipping any byte across cluster, code_id, secret, ca_fp, anchor, or checksum must fail.
    let original_raw = hex::decode(payload).expect("valid hex");
    assert_eq!(original_raw.len(), 132);
    for idx in [
        0_usize, 15, 16, 31, 32, 63, 64, 95, 96, 127, 128, 129, 130, 131,
    ] {
        let mut tampered = original_raw.clone();
        tampered[idx] ^= 0x01;
        let candidate = format!("arxj2-{}", hex::encode(&tampered));
        assert_eq!(
            JoinCode::parse(&candidate),
            Err(CodeError::Malformed),
            "tampered byte at index {idx} must fail checksum"
        );
    }

    // Constant or wrong-domain checksums must be rejected.
    let v1_check = Sha256::new()
        .chain_update(b"arxcovo/join/check/v1")
        .chain_update(&original_raw[..128])
        .finalize();
    let raw_check = Sha256::digest(&original_raw[..128]);
    for wrong_check in [
        [0_u8; 4],
        [1_u8; 4],
        [v1_check[0], v1_check[1], v1_check[2], v1_check[3]],
        [raw_check[0], raw_check[1], raw_check[2], raw_check[3]],
    ] {
        let mut tampered = original_raw.clone();
        tampered[128..].copy_from_slice(&wrong_check);
        let candidate = format!("arxj2-{}", hex::encode(&tampered));
        assert_eq!(JoinCode::parse(&candidate), Err(CodeError::Malformed));
    }
}
