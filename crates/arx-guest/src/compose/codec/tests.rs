use super::{
    ALPHABET, SecretText, base64_len, decode_base64, decode_secret, encode_base64, is_base64_text,
    is_lower_hex, sextet, sha256_hex,
};

#[test]
fn base64_alphabet_has_sixty_four_symbols() {
    assert_eq!(ALPHABET.len(), 64);
}

#[test]
fn encoder_matches_rfc_4648_vectors() {
    // RFC 4648 section 10 exercises both sides of the three-byte boundary.
    let vectors: &[(&[u8], &str)] = &[
        (b"", ""),
        (b"f", "Zg=="),
        (b"fo", "Zm8="),
        (b"foo", "Zm9v"),
        (b"foob", "Zm9vYg=="),
        (b"fooba", "Zm9vYmE="),
        (b"foobar", "Zm9vYmFy"),
    ];
    for &(input, expected) in vectors {
        assert_eq!(encode_base64(input), expected, "input: {input:?}");
    }
}

#[test]
fn encoder_emits_the_full_standard_alphabet_across_blocks() {
    // Expected output verified with Python's standard Base64 encoder.
    let input = [
        0x00, 0x10, 0x83, 0x10, 0x51, 0x87, 0x20, 0x92, 0x8b, 0x30, 0xd3, 0x8f, 0x41, 0x14, 0x93,
        0x51, 0x55, 0x97, 0x61, 0x96, 0x9b, 0x71, 0xd7, 0x9f, 0x82, 0x18, 0xa3, 0x92, 0x59, 0xa7,
        0xa2, 0x9a, 0xab, 0xb2, 0xdb, 0xaf, 0xc3, 0x1c, 0xb3, 0xd3, 0x5d, 0xb7, 0xe3, 0x9e, 0xbb,
        0xf3, 0xdf, 0xbf,
    ];
    assert_eq!(
        encode_base64(&input),
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    );
}

/// The 48 bytes whose standard Base64 encoding is the alphabet in order.
const ALPHABET_BYTES: [u8; 48] = [
    0x00, 0x10, 0x83, 0x10, 0x51, 0x87, 0x20, 0x92, 0x8b, 0x30, 0xd3, 0x8f, 0x41, 0x14, 0x93, 0x51,
    0x55, 0x97, 0x61, 0x96, 0x9b, 0x71, 0xd7, 0x9f, 0x82, 0x18, 0xa3, 0x92, 0x59, 0xa7, 0xa2, 0x9a,
    0xab, 0xb2, 0xdb, 0xaf, 0xc3, 0x1c, 0xb3, 0xd3, 0x5d, 0xb7, 0xe3, 0x9e, 0xbb, 0xf3, 0xdf, 0xbf,
];

#[test]
fn sextet_maps_each_alphabet_symbol_to_its_index_and_rejects_every_other_byte() {
    for byte in 0..=u8::MAX {
        let expected = ALPHABET
            .iter()
            .position(|&symbol| symbol == byte)
            .map_or(0xff, |index| u8::try_from(index).unwrap());
        assert_eq!(sextet(byte), expected, "byte: {byte:#04x}");
    }
}

#[test]
fn base64_len_rounds_up_to_whole_padded_quanta() {
    for (len, expected) in [
        (0, 0),
        (1, 4),
        (2, 4),
        (3, 4),
        (4, 8),
        (6, 8),
        (7, 12),
        (48, 64),
    ] {
        assert_eq!(base64_len(len), expected, "len: {len}");
    }
}

#[test]
fn decoder_matches_rfc_4648_vectors() {
    let vectors: &[(&str, &[u8])] = &[
        ("Zg==", b"f"),
        ("Zm8=", b"fo"),
        ("Zm9v", b"foo"),
        ("Zm9vYg==", b"foob"),
        ("Zm9vYmE=", b"fooba"),
        ("Zm9vYmFy", b"foobar"),
        ("AAAA", &[0, 0, 0]),
        ("////", &[0xff, 0xff, 0xff]),
    ];
    for &(text, expected) in vectors {
        assert_eq!(
            decode_base64(text, 64).as_deref(),
            Some(expected),
            "text: {text}"
        );
    }
}

#[test]
fn decoder_reads_the_full_standard_alphabet_across_blocks() {
    let text = std::str::from_utf8(ALPHABET).unwrap();
    assert_eq!(
        decode_base64(text, 48).as_deref(),
        Some(&ALPHABET_BYTES[..])
    );
}

#[test]
fn decoder_round_trips_every_byte_value_at_each_padding_length() {
    let bytes: Vec<u8> = (0..=u8::MAX).collect();
    for len in 1..=bytes.len() {
        let text = encode_base64(&bytes[..len]);
        assert_eq!(
            decode_base64(&text, len).as_deref(),
            Some(&bytes[..len]),
            "len: {len}"
        );
    }
}

#[test]
fn decoder_accepts_exactly_max_bytes_and_shorter_payloads() {
    // Each payload is accepted at its exact size and under a larger bound.
    assert_eq!(decode_base64("Zm9v", 3).as_deref(), Some(&b"foo"[..]));
    assert_eq!(decode_base64("Zm8=", 2).as_deref(), Some(&b"fo"[..]));
    assert_eq!(decode_base64("Zg==", 1).as_deref(), Some(&b"f"[..]));
    assert_eq!(decode_base64("Zg==", 6).as_deref(), Some(&b"f"[..]));
    assert_eq!(
        decode_base64("Zm9vYmFy", 6).as_deref(),
        Some(&b"foobar"[..])
    );
}

#[test]
fn decoder_rejects_payloads_longer_than_max() {
    // Within the encoded-length bound, but decoding to more than `max` bytes.
    assert_eq!(decode_base64("Zm9v", 1), None);
    assert_eq!(decode_base64("Zm9v", 2), None);
    assert_eq!(decode_base64("Zm8=", 1), None);
    // Beyond the encoded-length bound.
    assert_eq!(decode_base64("Zm9vYmFy", 3), None);
    assert_eq!(decode_base64("Zm9vYg==", 3), None);
    assert_eq!(decode_base64("Zg==", 0), None);
}

#[test]
fn decoder_rejects_empty_and_unquantized_text() {
    for text in [
        "", "A", "AA", "AAA", "AAAAA", "Zm9vY", "Zm9vYmF", "Zg=", "Zg",
    ] {
        assert_eq!(decode_base64(text, 64), None, "text: {text:?}");
    }
}

#[test]
fn decoder_rejects_symbols_outside_the_standard_alphabet() {
    for text in [
        "Zm9-", "Zm9_", "Zm9 ", " Zm9", "Zm9\n", "Zm=v", "=Zm9", "Zm9.", "Zm9:", "Zm9@", "Zm9[",
        "Zm9`", "Zm9{", "Zm\u{e9}",
    ] {
        assert_eq!(decode_base64(text, 64), None, "text: {text:?}");
    }
}

#[test]
fn decoder_rejects_misplaced_or_excess_padding() {
    for text in [
        "====", "A===", "Z===", "Zg=A", "Z=g=", "Zg==Zg==", "Zm8=Zm8=",
    ] {
        assert_eq!(decode_base64(text, 64), None, "text: {text:?}");
    }
}

#[test]
fn decoder_rejects_nonzero_trailing_bits() {
    // Each differs from a canonical encoding ("Zg==", "Zm8=", "Zm9vYg==",
    // "Zm9vYmE=") only in the unused low bits of its last symbol.
    for text in ["Zh==", "Zv==", "Zm9=", "Zm/=", "Zm9vYh==", "Zm9vYmF="] {
        assert_eq!(decode_base64(text, 64), None, "text: {text:?}");
    }
}

#[test]
fn secret_decoding_yields_the_decoded_bytes_within_the_bound() {
    let secret = SecretText::new("c2VjcmV0".to_owned());
    let decoded = decode_secret(&secret, 6).unwrap();
    assert_eq!(decoded.as_slice(), b"secret");
    assert!(decode_secret(&secret, 5).is_none());
    assert!(decode_secret(&SecretText::new("c2VjcmV0!".to_owned()), 64).is_none());
    assert!(decode_secret(&SecretText::new(String::new()), 64).is_none());
}

#[test]
fn sha256_hex_is_lowercase_hex_of_the_digest() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn lower_hex_requires_the_exact_length() {
    let digest = sha256_hex(b"abc");
    assert!(is_lower_hex(&digest, 64));
    assert!(!is_lower_hex(&digest, 63));
    assert!(!is_lower_hex(&digest, 65));
    assert!(!is_lower_hex(&digest[..63], 64));
    assert!(is_lower_hex("", 0));
    assert!(!is_lower_hex("", 1));
}

#[test]
fn lower_hex_accepts_only_digits_and_lowercase_a_to_f() {
    assert!(is_lower_hex("0123456789abcdef", 16));
    // Neighbours of each accepted range, uppercase, and non-ASCII.
    for text in ["/", ":", "`", "g", "A", "F", " ", "\u{e9}"] {
        assert!(!is_lower_hex(text, text.len()), "text: {text:?}");
        let padded = format!("00{text}0");
        assert!(!is_lower_hex(&padded, padded.len()), "text: {padded:?}");
    }
}

#[test]
fn base64_text_accepts_quantized_alphabet_and_padding_within_the_bound() {
    let alphabet = std::str::from_utf8(ALPHABET).unwrap();
    assert!(is_base64_text(alphabet, 48));
    for (text, max) in [
        ("Zg==", 1),
        ("Zg==", 3),
        ("Zm9v", 3),
        ("Zm8=", 64),
        ("Zm9vYmFy", 6),
    ] {
        assert!(is_base64_text(text, max), "text: {text}, max: {max}");
    }
}

#[test]
fn base64_text_rejects_empty_unquantized_or_oversized_text() {
    assert!(!is_base64_text("", 64));
    for text in ["A", "AAAAA", "Zm9vY", "Zm9vYmF"] {
        assert!(!is_base64_text(text, 64), "text: {text:?}");
    }
    // One whole quantum beyond the bound for the decoded size.
    assert!(!is_base64_text("Zm9vYmFy", 3));
    assert!(!is_base64_text("Zg==", 0));
}

#[test]
fn base64_text_rejects_symbols_outside_the_alphabet_and_padding() {
    for text in ["Zm9-", "Zm9_", "Zm9 ", "Zm9\n", "Zm9.", "Zm9!", "\u{e9}Zm"] {
        assert!(!is_base64_text(text, 64), "text: {text:?}");
    }
}
